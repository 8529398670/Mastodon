//! `GET /api/live`: the frontend's reload poll (LIVE-7). It is not in the
//! reference files, because it exists only while someone works on the
//! frontend (LIVE-10), so it is answered from `pages::serve`, and only while
//! the watcher is there.

use axum::http::header;

use crate::errors::Result;
use crate::http::{ Ctx , Response };

/// The answer for `/api/live`, or `None` when this is not that request or no
/// watcher runs (the path is then as unknown as any other).
pub fn answer( c: &Ctx ) -> Option<Result<Response>> {
	let reload = c.app.reload.as_ref()?;
	if c.normal_path != "/api/live" || !matches!( c.method.as_str() , "GET" | "HEAD" ) {
		return None;
	}
	let boot = c.query( "boot" );
	let since = c.query( "since" ).and_then( |since| since.parse::<i64>().ok() );
	// A poll holds for up to 25 seconds: this thread may wait for it, and the
	// watcher ends the wait when the server stops.
	let reply = tokio::runtime::Handle::current().block_on( reload.poll( boot , since ) );
	Some( Ok( Response::json( 200 , &serde_json::to_value( &reply ).unwrap_or_default() )
		.header( header::CACHE_CONTROL , "no-store" ) ) )
}
