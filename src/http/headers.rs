//! The headers every reply carries (HTTP-13, HTTP-22).

use axum::http::{ HeaderMap , HeaderName , HeaderValue , header };

const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
    img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; \
    base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

const EVERY_REPLY: &[ ( &str , &str ) ] = &[
	( "content-security-policy" , CONTENT_SECURITY_POLICY ),
	( "x-frame-options" , "DENY" ),
	( "x-content-type-options" , "nosniff" ),
	( "referrer-policy" , "same-origin" ),
	( "permissions-policy" , "geolocation=(), microphone=(), camera=(), payment=(), usb=()" ),
	( "cross-origin-opener-policy" , "same-origin" ),
	( "cross-origin-resource-policy" , "same-origin" ),
	( "x-dns-prefetch-control" , "off" ),
	( "cross-origin-embedder-policy" , "require-corp" ),
	( "origin-agent-cluster" , "?1" ),
	( "x-download-options" , "noopen" ),
	( "x-permitted-cross-domain-policies" , "none" ),
	( "x-xss-protection" , "0" ),
	( "x-robots-tag" , "noindex, nofollow" ),
	( "cache-control" , "no-store, private" ),
];

/// Adds what a reply does not say itself: a route's own value stands.
pub fn complete( headers: &mut HeaderMap , https_only: bool ) {
	// Vary goes with the default caching. A reply with its own says its own.
	if !headers.contains_key( header::CACHE_CONTROL ) {
		headers.entry( header::VARY ).or_insert( HeaderValue::from_static( "Cookie, Authorization" ) );
	}
	for ( name , value ) in EVERY_REPLY {
		headers.entry( HeaderName::from_static( name ) ).or_insert( HeaderValue::from_static( value ) );
	}
	if https_only {
		headers
			.entry( header::STRICT_TRANSPORT_SECURITY )
			.or_insert( HeaderValue::from_static( "max-age=63072000; includeSubDomains" ) );
	}
}

/// Whether a cache shared by several people may keep the reply (HTTP-32).
pub fn is_shareable( headers: &HeaderMap ) -> bool {
	let Some( value ) = headers.get( header::CACHE_CONTROL ).and_then( |value| value.to_str().ok() )
	else {
		return false; // it gets the default
	};
	!value.split( ',' ).any( |word| {
		let word = word.trim();
		word.eq_ignore_ascii_case( "private" ) || word.eq_ignore_ascii_case( "no-store" )
	} )
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn a_routes_own_value_stands() {
		let mut headers = HeaderMap::new();
		headers.insert( header::REFERRER_POLICY , HeaderValue::from_static( "no-referrer" ) );
		headers.insert( header::CACHE_CONTROL , HeaderValue::from_static( "public, max-age=604800" ) );
		assert!( is_shareable( &headers ) );
		complete( &mut headers , true );
		assert_eq!( headers.get_all( header::REFERRER_POLICY ).iter().count() , 1 );
		assert_eq!( headers[ header::REFERRER_POLICY ] , "no-referrer" );
		assert!( !headers.contains_key( header::VARY ) );
		assert!( headers.contains_key( header::STRICT_TRANSPORT_SECURITY ) );
	}

	#[test]
	fn a_plain_reply_is_never_kept() {
		let mut headers = HeaderMap::new();
		assert!( !is_shareable( &headers ) );
		complete( &mut headers , false );
		assert_eq!( headers[ header::CACHE_CONTROL ] , "no-store, private" );
		assert_eq!( headers[ header::VARY ] , "Cookie, Authorization" );
		assert!( !headers.contains_key( header::STRICT_TRANSPORT_SECURITY ) );
	}
}
