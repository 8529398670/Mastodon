use axum::body::Bytes;
use axum::http::{ HeaderName , header };
use futures_util::StreamExt;
use macros::{ route , schema };
use tokio::sync::mpsc;

use crate::errors::{ Result , invalid };
use crate::http::{ Ctx , Response };
use crate::live::changes::parse_topics;
use crate::live::hub::{ self , Subscription , WRITE_DEADLINE };
use crate::security;

#[schema]
pub struct StreamChangesIn {
	/// The topics this page watches, comma-separated: lower-case words like jobs or files, at most
	/// 32.
	#[field( query )]
	pub topics: Option<String>,
}

#[route(
	"GET /api/changes",
	summary = "Hear when what a page shows has changed",
	tag = "Account",
	access = SESSION_ONLY,
	reply_type = "text/event-stream",
)]
fn stream_changes( c: &Ctx , input: StreamChangesIn ) -> Result<Response> {
	let list: Vec<&str> =
		input.topics.as_deref().unwrap_or_default().split( ',' ).map( str::trim ).collect();
	let topics = parse_topics( &list.join( "," ) ).map_err( |_| invalid( "bad_topics" ) )?;
	let scope = c.scope()?;
	if c.method == "HEAD" {
		return Ok( stream_headers() );
	}
	let Ok( subscription ) = c.app.changes.subscribe( &scope.id , topics ) else {
		return Ok( too_many_streams() );
	};
	// The check runs after this request has ended, so it holds what it needs.
	let ( app , whole ) = ( c.app.clone() , format!( "{}.{}" , scope.id , c.credential ) );
	Ok( serve_events(
		subscription,
		|change| hub::event_frame( "change" , &change.0 ),
		move || security::still_signed_in( &app , &whole ),
	) )
}

/// What a stream's reply says before its first frame (LIVE-3).
pub( super ) fn stream_headers() -> Response {
	Response::new( 200 )
		.header( header::CONTENT_TYPE , "text/event-stream" )
		.header( header::CACHE_CONTROL , "no-store" )
		.header( HeaderName::from_static( "x-accel-buffering" ) , "no" )
}

/// A hub with no room for another page (LIVE-2).
pub( super ) fn too_many_streams() -> Response {
	Response::bytes( 503 , "application/json; charset=utf-8" , hub::TOO_MANY_BODY )
}

/// Sends a subscription's frames to a client (LIVE-3, LIVE-4). Each frame has
/// the write deadline: a reader that takes none for that long loses its place.
/// `still_allowed` is asked at every heartbeat, off the async threads, and the
/// stream ends when it says no. A client that leaves, or a hub that closes,
/// ends it too.
pub( super ) fn serve_events<T: Clone + Send + 'static>(
	subscription: Subscription<T>,
	frame: impl Fn( &T ) -> Bytes + Send + 'static,
	mut still_allowed: impl FnMut() -> bool + Send + 'static,
) -> Response {
	let ( sender , receiver ) = mpsc::channel::<Bytes>( 4 );
	let check = move || off_the_async_threads( &mut still_allowed );
	tokio::spawn( async move {
		let frames = hub::frames( subscription , frame , check );
		tokio::pin!( frames );
		loop {
			let next = tokio::select! {
				next = frames.next() => next,
				() = sender.closed() => return,
			};
			let Some( Ok( bytes ) ) = next else { return };
			match tokio::time::timeout( WRITE_DEADLINE , sender.send( bytes ) ).await {
				Ok( Ok( () ) ) => {}
				_ => return,
			}
		}
	} );
	Response::events( receiver ).header( header::CACHE_CONTROL , "no-store" )
}

/// Runs a check that reads the database where it does not hold up the other
/// tasks of the runtime.
pub( crate ) fn off_the_async_threads<R>( work: impl FnOnce() -> R ) -> R {
	use tokio::runtime::{ Handle , RuntimeFlavor };
	match Handle::try_current().map( |handle| handle.runtime_flavor() ) {
		Ok( RuntimeFlavor::MultiThread ) => tokio::task::block_in_place( work ),
		_ => work(),
	}
}
