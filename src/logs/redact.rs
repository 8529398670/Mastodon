//! What a logged path or referer may keep (LOG-8).

use super::entry::cut;

const HIDDEN: &str = "…";
/// Paths whose next segment is a login, invite or view credential.
const CREDENTIAL_PREFIXES: [ &str; 3 ] = [ "/login/" , "/join/" , "/view/" ];
const PATH_LIMIT: usize = 300;

/// Query keys whose value is never logged, compared without case.
const SECRET_KEYS: [ &str; 15 ] = [
	"access_token",
	"refresh_token",
	"client_secret",
	"code_verifier",
	"token",
	"key",
	"secret",
	"code",
	"credential",
	"csrf_token",
	"pin",
	"password",
	"password_digest",
	"challenge",
	"recovery_code",
];

/// A request target (path and query) as it may be logged: the segment after
/// `/login/` or `/join/` hidden, secret query values hidden, 300 characters.
pub fn clean_target( target: &str ) -> String {
	let ( path , query ) = match target.split_once( '?' ) {
		Some( ( path , query ) ) => ( path , Some( query ) ),
		None => ( target , None ),
	};
	let mut result = hide_credential_segment( path );
	if let Some( query ) = query {
		result.push( '?' );
		result.push_str( &hide_secret_values( query ) );
	}
	cut( &result , PATH_LIMIT )
}

/// A referer, redacted the same way and capped at 300. It is a whole address,
/// so the path starts after the host.
pub fn clean_referer( referer: &str ) -> String {
	let host = referer.find( "://" ).map_or( 0 , |at| at + 3 );
	let path = referer[ host.. ].find( '/' ).map_or( referer.len() , |at| host + at );
	if host == 0 {
		return clean_target( referer );
	}
	cut( &format!( "{}{}" , &referer[ ..path ] , clean_target( &referer[ path.. ] ) ) , PATH_LIMIT )
}

#[cfg( test )]
mod referer_tests {
	use super::*;

	#[test]
	fn a_link_in_a_referer_is_hidden() {
		let cleaned = clean_referer( "https://app.example.com/login/c.abc.secret?token=x" );
		assert!( !cleaned.contains( "secret" ) && !cleaned.contains( "=x" ) , "{cleaned}" );
		assert!( cleaned.starts_with( "https://app.example.com/login/" ) );
		assert_eq!( clean_referer( "https://app.example.com" ) , "https://app.example.com" );
	}
}

/// The segment after a credential prefix, whatever its case, as the router
/// matches it.
fn hide_credential_segment( path: &str ) -> String {
	let lower = path.to_ascii_lowercase();
	for prefix in CREDENTIAL_PREFIXES {
		if lower.starts_with( prefix ) && path.len() > prefix.len() {
			return format!( "{}{HIDDEN}" , &path[ ..prefix.len() ] );
		}
	}
	path.to_string()
}

fn hide_secret_values( query: &str ) -> String {
	query
		.split( '&' )
		.map( |pair| match pair.split_once( '=' ) {
			Some( ( name , _ ) ) if SECRET_KEYS.contains( &name.to_ascii_lowercase().as_str() ) => {
				format!( "{name}={HIDDEN}" )
			}
			_ => pair.to_string(),
		} )
		.collect::<Vec<_>>()
		.join( "&" )
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn hides_the_credential_after_login_and_join() {
		assert_eq!( clean_target( "/login/abc.def" ) , "/login/…" );
		assert_eq!( clean_target( "/join/x.y.z" ) , "/join/…" );
		assert_eq!( clean_target( "/LOGIN/abc" ) , "/LOGIN/…" );
		assert_eq!( clean_target( "/api/login/options" ) , "/api/login/options" );
	}

	#[test]
	fn hides_secret_query_values_whatever_their_case() {
		assert_eq!( clean_target( "/a?Token=1&q=2&PIN=3" ) , "/a?Token=…&q=2&PIN=…" );
	}

	#[test]
	fn caps_the_path_at_300_characters() {
		assert_eq!( clean_target( &"a".repeat( 500 ) ).chars().count() , 300 );
	}
}
