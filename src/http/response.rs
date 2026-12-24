//! What a route answers with when it writes its own reply, and what the rest
//! of the server hands back to the socket.

use std::io::Read;

use axum::body::{ Body as AxumBody , Bytes };
use axum::http::{ HeaderMap , HeaderName , HeaderValue , StatusCode , header };
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

/// How much of a reader is sent at a time.
const CHUNK: usize = 64 * 1024;

/// A conversation over a WebSocket.
pub type Talk = Box<
	dyn FnOnce(
			axum::extract::ws::WebSocket,
		) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
		+ Send,
>;

pub enum Body {
	Empty,
	Bytes( Bytes ),
	/// Read on a worker thread as the client takes it.
	Reader( Box<dyn Read + Send> ),
	/// Pieces sent as they come: an event stream.
	Stream( mpsc::Receiver<Bytes> ),
	/// What to do with the socket once the client has switched to it.
	Socket( Talk ),
}

pub struct Response {
	pub status: u16,
	pub headers: HeaderMap,
	pub body: Body,
}

impl Response {
	pub fn new( status: u16 ) -> Response {
		Response { status , headers: HeaderMap::new() , body: Body::Empty }
	}

	pub fn bytes( status: u16 , kind: &str , body: impl Into<Bytes> ) -> Response {
		let mut response = Response::new( status ).header( header::CONTENT_TYPE , kind );
		response.body = Body::Bytes( body.into() );
		response
	}

	pub fn json( status: u16 , value: &Value ) -> Response {
		Response::bytes( status , "application/json; charset=utf-8" , value.to_string() )
	}

	pub fn reader( kind: &str , reader: impl Read + Send + 'static ) -> Response {
		let mut response = Response::new( 200 ).header( header::CONTENT_TYPE , kind );
		response.body = Body::Reader( Box::new( reader ) );
		response
	}

	/// An event stream (LIVE-3).
	pub fn events( events: mpsc::Receiver<Bytes> ) -> Response {
		let mut response = Response::new( 200 )
			.header( header::CONTENT_TYPE , "text/event-stream" )
			.header( HeaderName::from_static( "x-accel-buffering" ) , "no" );
		response.body = Body::Stream( events );
		response
	}

	/// Sets a header. A value HTTP cannot carry is left out.
	pub fn header( mut self , name: HeaderName , value: impl AsRef<str> ) -> Response {
		if let Ok( value ) = HeaderValue::from_str( value.as_ref() ) {
			self.headers.insert( name , value );
		}
		self
	}

	pub fn into_axum( self ) -> axum::response::Response {
		let body = match self.body {
			Body::Empty | Body::Socket( _ ) => AxumBody::empty(),
			Body::Bytes( bytes ) => AxumBody::from( bytes ),
			Body::Reader( reader ) => AxumBody::from_stream( ReceiverStream::new( pump( reader ) ) ),
			Body::Stream( events ) => {
				use tokio_stream::StreamExt;
				AxumBody::from_stream(
					ReceiverStream::new( events ).map( Ok::<_ , std::convert::Infallible> ),
				)
			}
		};
		let mut response = axum::response::Response::new( body );
		*response.status_mut() =
			StatusCode::from_u16( self.status ).unwrap_or( StatusCode::INTERNAL_SERVER_ERROR );
		*response.headers_mut() = self.headers;
		response
	}
}

/// Reads on a worker thread, one piece ahead of the client. A read that fails
/// breaks the connection off, so a cut download never looks complete.
fn pump( mut reader: Box<dyn Read + Send> ) -> mpsc::Receiver<std::io::Result<Bytes>> {
	let ( sender , receiver ) = mpsc::channel( 1 );
	tokio::task::spawn_blocking( move || {
		loop {
			let mut piece = vec![ 0; CHUNK ];
			let read = match reader.read( &mut piece ) {
				Ok( 0 ) => return,
				Ok( read ) => read,
				Err( err ) if err.kind() == std::io::ErrorKind::Interrupted => continue,
				Err( err ) => {
					let _ = sender.blocking_send( Err( err ) );
					return;
				}
			};
			piece.truncate( read );
			if sender.blocking_send( Ok( piece.into() ) ).is_err() {
				return; // the client left
			}
		}
	} );
	receiver
}
