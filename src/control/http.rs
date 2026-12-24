//! The little HTTP the control socket speaks: JSON bodies, one request per
//! connection, `Connection: close` (CLI-20). Both ends live here so they cannot
//! disagree about a byte.

use std::io::{ self , Read , Write };
use std::time::Duration;

use serde::Serialize;
use tokio::io::{ AsyncRead , AsyncReadExt , AsyncWrite , AsyncWriteExt };

/// Largest request body (CLI-20).
pub const MAX_BODY: usize = 64 * 1024;
/// Brings in posts with their pictures, so it alone may be larger.
pub const IMPORT: &str = "/v1/posts/import";
pub const MAX_IMPORT: usize = 96 * 1024 * 1024;
/// How long the server waits for a request to arrive (CLI-20).
pub const READ_PATIENCE: Duration = Duration::from_secs( 5 );
/// Names the database an operation acts on: an instance id, `c`, or nothing.
pub const SCOPE_HEADER: &str = "x-instance";

const MAX_HEAD: usize = 16 * 1024;
/// A reply is never larger than this; the biggest is a user list.
const MAX_REPLY: usize = 16 * 1024 * 1024;

/// A request, once read.
#[derive( Debug , Clone , PartialEq , Eq )]
pub struct Request {
	pub method: String,
	pub path: String,
	pub query: String,
	pub scope: String,
	pub body: Vec<u8>,
}

/// A request that cannot be read, and what to say about it.
#[derive( Debug , Clone , PartialEq , Eq )]
pub struct Rejected {
	pub status: u16,
	pub message: String,
}

fn rejected( status: u16 , message: &str ) -> Rejected {
	Rejected { status , message: message.to_string() }
}

/// An answer: a status and a JSON body.
#[derive( Debug , Clone , PartialEq , Eq )]
pub struct Reply {
	pub status: u16,
	pub body: Vec<u8>,
}

impl Reply {
	pub fn json( status: u16 , value: &impl Serialize ) -> Reply {
		match serde_json::to_vec( value ) {
			Ok( body ) => Reply { status , body },
			Err( err ) => Reply::error( 500 , &format!( "could not encode the answer: {err}" ) ),
		}
	}

	/// `{"error": "<message>"}`.
	pub fn error( status: u16 , message: &str ) -> Reply {
		Reply { status , body: serde_json::json!( { "error": message } ).to_string().into_bytes() }
	}
}

impl From<Rejected> for Reply {
	fn from( rejected: Rejected ) -> Reply {
		Reply::error( rejected.status , &rejected.message )
	}
}

fn reason( status: u16 ) -> &'static str {
	match status {
		200 => "OK",
		400 => "Bad Request",
		403 => "Forbidden",
		404 => "Not Found",
		405 => "Method Not Allowed",
		408 => "Request Timeout",
		409 => "Conflict",
		410 => "Gone",
		413 => "Payload Too Large",
		500 => "Internal Server Error",
		503 => "Service Unavailable",
		_ => "Status",
	}
}

/// Reads one request: the head (to the blank line), then exactly
/// `Content-Length` bytes of body. Nothing is trusted: a head or body that is
/// too large, a chunked body and a non-UTF-8 head are refused.
pub async fn read_request( mut stream: impl AsyncRead + Unpin ) -> Result<Request , Rejected> {
	let mut buffer: Vec<u8> = Vec::with_capacity( 1024 );
	let mut chunk = [ 0u8; 4096 ];
	let head_end = loop {
		if let Some( at ) = find_blank_line( &buffer ) {
			break at;
		}
		if buffer.len() > MAX_HEAD {
			return Err( rejected( 400 , "the request head is too large" ) );
		}
		let count =
			stream.read( &mut chunk ).await.map_err( |_| rejected( 400 , "unreadable request" ) )?;
		if count == 0 {
			return Err( rejected( 400 , "the request ended before its head did" ) );
		}
		buffer.extend_from_slice( &chunk[ ..count ] );
	};
	let head = std::str::from_utf8( &buffer[ ..head_end ] )
		.map_err( |_| rejected( 400 , "the request head is not text" ) )?;
	let parsed = parse_head( head )?;
	let mut body = buffer[ head_end + 4.. ].to_vec();
	let most = if parsed.path == IMPORT { MAX_IMPORT } else { MAX_BODY };
	if parsed.length > most {
		return Err( rejected( 413 , "request body too large" ) );
	}
	if body.len() > parsed.length {
		return Err( rejected( 400 , "more bytes than the request said it holds" ) );
	}
	while body.len() < parsed.length {
		let want = ( parsed.length - body.len() ).min( chunk.len() );
		let count = stream
			.read( &mut chunk[ ..want ] )
			.await
			.map_err( |_| rejected( 400 , "unreadable request" ) )?;
		if count == 0 {
			return Err( rejected( 400 , "the request ended before its body did" ) );
		}
		body.extend_from_slice( &chunk[ ..count ] );
	}
	Ok( Request {
		method: parsed.method,
		path: parsed.path,
		query: parsed.query,
		scope: parsed.scope,
		body,
	} )
}

fn find_blank_line( buffer: &[ u8 ] ) -> Option<usize> {
	buffer.windows( 4 ).position( |window| window == b"\r\n\r\n" )
}

struct Head {
	method: String,
	path: String,
	query: String,
	scope: String,
	length: usize,
}

fn parse_head( head: &str ) -> Result<Head , Rejected> {
	let mut lines = head.split( "\r\n" );
	let line = lines.next().unwrap_or_default();
	let mut words = line.split( ' ' );
	let ( Some( method ) , Some( target ) , Some( version ) , None ) =
		( words.next() , words.next() , words.next() , words.next() )
	else {
		return Err( rejected( 400 , "malformed request line" ) );
	};
	if !matches!( version , "HTTP/1.1" | "HTTP/1.0" ) || method.is_empty() {
		return Err( rejected( 400 , "malformed request line" ) );
	}
	if !target.starts_with( '/' ) {
		return Err( rejected( 400 , "the target must be a path" ) );
	}
	let ( path , query ) = target.split_once( '?' ).unwrap_or( ( target , "" ) );
	let mut length = None;
	let mut scope = String::new();
	for line in lines {
		let Some( ( name , value ) ) = line.split_once( ':' ) else {
			return Err( rejected( 400 , "malformed header" ) );
		};
		let ( name , value ) = ( name.trim().to_ascii_lowercase() , value.trim() );
		match name.as_str() {
			"content-length" => {
				let parsed: usize =
					value.parse().map_err( |_| rejected( 400 , "Content-Length is not a number" ) )?;
				if length.is_some_and( |earlier| earlier != parsed ) {
					return Err( rejected( 400 , "two different Content-Length headers" ) );
				}
				length = Some( parsed );
			}
			"transfer-encoding" => {
				return Err( rejected( 400 , "send the body with Content-Length, not chunked" ) );
			}
			SCOPE_HEADER => scope = value.to_string(),
			_ => {}
		}
	}
	Ok( Head {
		method: method.to_string(),
		path: path.to_string(),
		query: query.to_string(),
		scope,
		length: length.unwrap_or( 0 ),
	} )
}

/// Writes the answer and ends the connection.
pub async fn write_reply( mut stream: impl AsyncWrite + Unpin , reply: &Reply ) -> io::Result<()> {
	let head = format!(
		"HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
		reply.status,
		reason( reply.status ),
		reply.body.len()
	);
	stream.write_all( head.as_bytes() ).await?;
	stream.write_all( &reply.body ).await?;
	stream.flush().await?;
	stream.shutdown().await
}

/// The client's side: sends one request and reads the whole answer. `scope`
/// goes in the `X-Instance` header when it is not empty.
pub fn exchange<S: Read + Write>(
	stream: &mut S,
	method: &str,
	target: &str,
	scope: &str,
	body: Option<&[ u8 ]>,
) -> io::Result<( u16 , Vec<u8> )> {
	let mut head = format!( "{method} {target} HTTP/1.1\r\nHost: control\r\nConnection: close\r\n" );
	if !scope.is_empty() {
		head.push_str( &format!( "X-Instance: {scope}\r\n" ) );
	}
	if let Some( body ) = body {
		head.push_str( &format!(
			"Content-Type: application/json\r\nContent-Length: {}\r\n",
			body.len()
		) );
	}
	head.push_str( "\r\n" );
	stream.write_all( head.as_bytes() )?;
	if let Some( body ) = body {
		stream.write_all( body )?;
	}
	stream.flush()?;
	let mut raw = Vec::new();
	stream.take( MAX_REPLY as u64 ).read_to_end( &mut raw )?;
	parse_reply( &raw )
}

fn parse_reply( raw: &[ u8 ] ) -> io::Result<( u16 , Vec<u8> )> {
	let bad = |what: &str| io::Error::new( io::ErrorKind::InvalidData , what.to_string() );
	let end = find_blank_line( raw ).ok_or_else( || bad( "the server's answer has no head" ) )?;
	let head =
		std::str::from_utf8( &raw[ ..end ] ).map_err( |_| bad( "the answer's head is not text" ) )?;
	let status = head
		.lines()
		.next()
		.and_then( |line| line.split( ' ' ).nth( 1 ) )
		.and_then( |word| word.parse::<u16>().ok() )
		.ok_or_else( || bad( "the answer has no status" ) )?;
	let body = &raw[ end + 4.. ];
	let declared = head.lines().skip( 1 ).find_map( |line| {
		let ( name , value ) = line.split_once( ':' )?;
		name.trim()
			.eq_ignore_ascii_case( "content-length" )
			.then( || value.trim().parse::<usize>().ok() )?
	} );
	if let Some( length ) = declared
		&& body.len() < length
	{
		return Err( bad( "the answer was cut short" ) );
	}
	Ok( ( status , body[ ..declared.unwrap_or( body.len() ).min( body.len() ) ].to_vec() ) )
}

#[cfg( test )]
mod tests {
	use super::*;

	async fn read( bytes: &[ u8 ] ) -> Result<Request , Rejected> {
		read_request( bytes ).await
	}

	#[tokio::test]
	async fn reads_a_get_with_a_query_and_a_scope() {
		let request = read( b"GET /v1/api-keys?user_id=3 HTTP/1.1\r\nHost: control\r\nX-Instance: abcDEF123_-x\r\n\r\n" )
			.await
			.unwrap();
		assert_eq!( request.method , "GET" );
		assert_eq!( request.path , "/v1/api-keys" );
		assert_eq!( request.query , "user_id=3" );
		assert_eq!( request.scope , "abcDEF123_-x" );
		assert!( request.body.is_empty() );
	}

	#[tokio::test]
	async fn reads_a_body_of_the_declared_length() {
		let request = read( b"POST /v1/owner HTTP/1.1\r\ncontent-length: 13\r\n\r\n{\"user_id\":2}" )
			.await
			.unwrap();
		assert_eq!( request.body , br#"{"user_id":2}"# );
	}

	#[tokio::test]
	async fn header_names_are_case_blind() {
		let request = read( b"GET /v1/health HTTP/1.1\r\nx-INSTANCE: c\r\n\r\n" ).await.unwrap();
		assert_eq!( request.scope , "c" );
	}

	#[tokio::test]
	async fn a_body_over_the_limit_is_refused_before_it_is_read() {
		let head = format!( "POST /v1/backup HTTP/1.1\r\nContent-Length: {}\r\n\r\n" , MAX_BODY + 1 );
		let refused = read( head.as_bytes() ).await.unwrap_err();
		assert_eq!( refused.status , 413 );
		let exactly = format!( "POST /v1/x HTTP/1.1\r\nContent-Length: {MAX_BODY}\r\n\r\n" );
		let import = format!( "POST {IMPORT} HTTP/1.1\r\nContent-Length: {}\r\n\r\n" , MAX_IMPORT + 1 );
		assert_eq!( read( import.as_bytes() ).await.unwrap_err().status , 413 );
		// Declared right, but the bytes never come.
		assert_eq!( read( exactly.as_bytes() ).await.unwrap_err().status , 400 );
	}

	#[tokio::test]
	async fn a_chunked_body_is_refused() {
		let refused = read( b"POST /v1/users HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" )
			.await
			.unwrap_err();
		assert_eq!( refused.status , 400 );
	}

	#[tokio::test]
	async fn a_malformed_request_is_refused() {
		for bytes in [
			&b"GET\r\n\r\n"[ .. ],
			b"GET /x HTTP/2\r\n\r\n",
			b"GET x HTTP/1.1\r\n\r\n",
			b"GET /x HTTP/1.1\r\nnocolon\r\n\r\n",
			b"GET /x HTTP/1.1\r\nContent-Length: ten\r\n\r\n",
			b"GET /x HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
			b"GET /x HTTP/1.1\r\n",
			b"",
		] {
			assert_eq!( read( bytes ).await.unwrap_err().status , 400 , "{bytes:?}" );
		}
	}

	#[tokio::test]
	async fn more_bytes_than_declared_are_refused() {
		let refused = read( b"POST /x HTTP/1.1\r\nContent-Length: 1\r\n\r\nabc" ).await.unwrap_err();
		assert_eq!( refused.status , 400 );
	}

	#[tokio::test]
	async fn a_head_that_never_ends_is_refused() {
		let mut bytes = b"GET /x HTTP/1.1\r\nX: ".to_vec();
		bytes.extend( std::iter::repeat_n( b'a' , MAX_HEAD + 100 ) );
		assert_eq!( read( &bytes ).await.unwrap_err().status , 400 );
	}

	#[tokio::test]
	async fn a_reply_is_json_with_its_length() {
		let mut out = Vec::new();
		write_reply( &mut out , &Reply::error( 409 , "no" ) ).await.unwrap();
		let text = String::from_utf8( out ).unwrap();
		assert!( text.starts_with( "HTTP/1.1 409 Conflict\r\n" ) , "{text}" );
		assert!( text.contains( "Content-Type: application/json\r\n" ) );
		assert!( text.contains( "Connection: close\r\n" ) );
		assert!( text.ends_with( "\r\n\r\n{\"error\":\"no\"}" ) );
		assert!( text.contains( "Content-Length: 14\r\n" ) );
	}

	#[test]
	fn the_client_reads_what_the_server_writes() {
		let ( status , body ) =
			parse_reply( b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}" )
				.unwrap();
		assert_eq!( ( status , body.as_slice() ) , ( 200 , &b"{}"[ .. ] ) );
		assert!( parse_reply( b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}" ).is_err() );
		assert!( parse_reply( b"nonsense" ).is_err() );
		assert!( parse_reply( b"HTTP/1.1 abc\r\n\r\n" ).is_err() );
	}

	#[test]
	fn the_client_sends_the_scope_and_the_body() {
		struct Capture {
			sent: Vec<u8>,
			answer: io::Cursor<&'static [ u8 ]>,
		}
		impl Read for Capture {
			fn read( &mut self , buffer: &mut [ u8 ] ) -> io::Result<usize> {
				Read::read( &mut self.answer , buffer )
			}
		}
		impl Write for Capture {
			fn write( &mut self , bytes: &[ u8 ] ) -> io::Result<usize> {
				self.sent.extend_from_slice( bytes );
				Ok( bytes.len() )
			}
			fn flush( &mut self ) -> io::Result<()> {
				Ok( () )
			}
		}
		let answer: &'static [ u8 ] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]";
		let mut stream = Capture { sent: Vec::new() , answer: io::Cursor::new( answer ) };
		let ( status , body ) =
			exchange( &mut stream , "POST" , "/v1/owner" , "abc" , Some( b"{}" ) ).unwrap();
		assert_eq!( ( status , body.as_slice() ) , ( 200 , &b"[]"[ .. ] ) );
		let sent = String::from_utf8( stream.sent ).unwrap();
		assert!( sent.starts_with( "POST /v1/owner HTTP/1.1\r\n" ) , "{sent}" );
		assert!( sent.contains( "X-Instance: abc\r\n" ) && sent.contains( "Content-Length: 2\r\n" ) );
		assert!( sent.ends_with( "\r\n\r\n{}" ) );
	}
}
