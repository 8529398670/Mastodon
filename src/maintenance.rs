//! Maintenance mode (MAINT-1 to MAINT-6): the server says it is closed, to
//! everyone but the owner.

use crate::errors::{ Result , code , refuse };
use crate::http::Ctx;
use crate::http::limits::is_static_asset;

const ALWAYS_OPEN: &[ &str ] = &[
	"/api/health",
	"/api/ready",
	"/metrics",
	"/api/language",
	"/api/me",
	"/api/logout",
	"/api/login",
	"/api/login/options",
	"/api/login/two-factor",
	"/api/login/password",
	"/login",
];

/// Whether a request goes through in `mode`. `path` is normalised, so another
/// spelling of a closed path is as closed.
fn is_open( mode: &str , method: &str , path: &str ) -> bool {
	if mode == "none" || ALWAYS_OPEN.contains( &path ) || path.starts_with( "/login/" ) {
		return true;
	}
	// What a page loads, but no page: /index.html is the app itself.
	if is_static_asset( method , path ) && !path.ends_with( ".html" ) {
		return true;
	}
	let is_joining =
		path == "/join" || path.starts_with( "/join/" ) || path.starts_with( "/api/join/" );
	mode == "read_only" && !is_joining && matches!( method , "GET" | "HEAD" )
}

pub fn check( c: &Ctx ) -> Result<()> {
	let config = c.config();
	let mode = config.server.maintenance.as_str();
	let is_owner = c.actor.borrow().as_ref().is_some_and( |actor| actor.is_owner );
	if is_owner || is_open( mode , &c.method , &c.normal_path ) {
		return Ok( () );
	}
	let refusal = refuse( 503 , "this app is in maintenance mode" )
		.code( code::MAINTENANCE )
		.with( "maintenance" , mode )
		.retry_after( 300 );
	Err( refusal.into() )
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn reading_goes_on_while_read_only() {
		assert!( is_open( "read_only" , "GET" , "/api/files" ) );
		assert!( !is_open( "read_only" , "POST" , "/api/files" ) );
		assert!( !is_open( "read_only" , "GET" , "/join/abc" ) );
		assert!( !is_open( "read_only" , "POST" , "/mcp" ) );
	}

	#[test]
	fn full_leaves_only_what_signing_in_needs() {
		for path in [ "/api/health" , "/login/x.y.z" , "/js/app.js" , "/api/me" ] {
			assert!( is_open( "full" , "GET" , path ) , "{path}" );
		}
		for path in [ "/" , "/index.html" , "/api/files" , "/api/join/info" , "/api/view" ] {
			assert!( !is_open( "full" , "GET" , path ) , "{path}" );
		}
		assert!( is_open( "full" , "POST" , "/api/login/password" ) );
		assert!( is_open( "none" , "POST" , "/api/files" ) );
	}
}
