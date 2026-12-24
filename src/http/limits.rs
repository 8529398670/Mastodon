//! Who a request comes from, and how many it may send (HTTP-15, HTTP-16).

use std::collections::HashMap;
use std::net::{ IpAddr , Ipv6Addr };
use std::sync::Mutex;
use std::time::{ Duration , Instant };

/// A block of addresses, such as `172.17.0.0/16`. One address is a block too.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub struct Network {
	address: IpAddr,
	bits: u8,
}

impl Network {
	pub fn parse( text: &str ) -> Option<Network> {
		let ( address , bits ) = match text.split_once( '/' ) {
			Some( ( address , bits ) ) => ( address , Some( bits.parse::<u8>().ok()? ) ),
			None => ( text , None ),
		};
		let address = address.trim().parse::<IpAddr>().ok()?.to_canonical();
		let most = if address.is_ipv4() { 32 } else { 128 };
		let bits = bits.unwrap_or( most );
		( bits <= most ).then_some( Network { address , bits } )
	}

	pub fn contains( &self , address: IpAddr ) -> bool {
		match ( self.address , address.to_canonical() ) {
			( IpAddr::V4( own ) , IpAddr::V4( other ) ) => {
				let shift = 32 - u32::from( self.bits );
				own.to_bits().checked_shr( shift ) == other.to_bits().checked_shr( shift )
			}
			( IpAddr::V6( own ) , IpAddr::V6( other ) ) => {
				let shift = 128 - u32::from( self.bits );
				own.to_bits().checked_shr( shift ) == other.to_bits().checked_shr( shift )
			}
			_ => false,
		}
	}
}

/// The visitor's address: the last one in the proxy's header that is not a
/// trusted proxy, when the peer is one; otherwise the peer itself.
pub fn client_address( peer: IpAddr , trusted: &[ Network ] , forwarded: Option<&str> ) -> IpAddr {
	let is_trusted = |address| trusted.iter().any( |network| network.contains( address ) );
	let peer = peer.to_canonical();
	if !is_trusted( peer ) {
		return peer;
	}
	forwarded
		.unwrap_or_default()
		.rsplit( ',' )
		.filter_map( |hop| hop.trim().parse::<IpAddr>().ok() )
		.map( |hop| hop.to_canonical() )
		.find( |hop| !is_trusted( *hop ) )
		.unwrap_or( peer )
}

/// What a budget counts by: an IPv4 address, or an IPv6 /64, which is what one
/// household gets.
pub fn budget_key( address: IpAddr ) -> String {
	match address.to_canonical() {
		IpAddr::V4( address ) => address.to_string(),
		IpAddr::V6( address ) => {
			let network = Ipv6Addr::from_bits( address.to_bits() >> 64 << 64 );
			format!( "{network}/64" )
		}
	}
}

#[derive( Debug , Clone , Copy , PartialEq , Eq , Hash )]
pub enum Budget {
	General,
	/// The API that Mastodon apps use.
	Client,
	/// What other servers send and fetch.
	Federation,
	SignIn,
	Upload,
	/// Searches by someone who is not signed in, counted by the route.
	Search,
}

impl Budget {
	pub fn as_str( self ) -> &'static str {
		match self {
			Budget::General => "general",
			Budget::Client => "client",
			Budget::Federation => "federation",
			Budget::SignIn => "sign-in",
			Budget::Upload => "upload",
			Budget::Search => "search",
		}
	}
}

const SIGN_IN: &[ &str ] = &[
	"/api/login",
	"/api/login/two-factor",
	"/api/login/password",
	"/oauth/token",
	"/api/v1/apps",
	"/api/join/info",
	"/api/join/match",
	"/api/join/claim",
	"/api/join/create",
];

/// The budget a request counts against, or none for a static asset. `path` is
/// normalised.
pub fn budget_of( method: &str , path: &str ) -> Option<Budget> {
	if method == "POST" && SIGN_IN.contains( &path ) {
		return Some( Budget::SignIn );
	}
	let parts: Vec<_> = path.split( '/' ).collect();
	if method == "POST" && matches!( parts[ .. ] , [ "" , "api" , "files" , _ , "chunks" , _ ] ) {
		return Some( Budget::Upload );
	}
	match super::wire::family( path ) {
		Some( super::wire::Family::Client ) => return Some( Budget::Client ),
		Some( super::wire::Family::Federation ) => return Some( Budget::Federation ),
		None => {}
	}
	( !is_static_asset( method , path ) ).then_some( Budget::General )
}

/// Whether a request is for a file of the frontend.
pub fn is_static_asset( method: &str , path: &str ) -> bool {
	let named_like_a_file = path.rsplit( '/' ).next().is_some_and( |last| last.contains( '.' ) );
	matches!( method , "GET" | "HEAD" )
		&& named_like_a_file
		&& ![ "/api/" , "/login/" , "/join/" , "/view/" , "/mcp" ]
			.iter()
			.any( |prefix| path.starts_with( prefix ) )
}

/// The path as rules compare it: lowercase, without a trailing slash.
pub fn normalise( path: &str ) -> String {
	let path = path.to_lowercase();
	match path.trim_end_matches( '/' ) {
		"" => "/".to_string(),
		trimmed => trimmed.to_string(),
	}
}

/// Why a request was refused.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub struct OverBudget {
	pub retry_after: u64,
	/// The first refusal of this window: the one that is logged.
	pub first: bool,
}

struct Window {
	start: Instant,
	current: u32,
	previous: u32,
	reported: bool,
}

/// Sliding-window counters. The window before counts for as much of it as the
/// sliding window still covers.
pub struct Limiter<K = ( Budget , String )> {
	windows: Mutex<( HashMap<K , Window> , Option<Instant> )>,
}

impl<K> Default for Limiter<K> {
	fn default() -> Limiter<K> {
		Limiter { windows: Mutex::new( ( HashMap::new() , None ) ) }
	}
}

impl<K: Eq + std::hash::Hash> Limiter<K> {
	/// Counts one request. `max` 0 is no limit.
	pub fn take( &self , key: K , max: i64 , length: Duration ) -> Result<() , OverBudget> {
		self.take_at( key , max , length , Instant::now() )
	}

	fn take_at( &self , key: K , max: i64 , length: Duration , now: Instant ) -> Result<() , OverBudget> {
		if max <= 0 || length.is_zero() {
			return Ok( () );
		}
		let mut guard = self.windows.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
		let ( windows , swept ) = &mut *guard;
		if swept.is_none_or( |at| now.saturating_duration_since( at ) > length ) {
			windows.retain( |_ , window| now.saturating_duration_since( window.start ) < length * 2 );
			*swept = Some( now );
		}
		let window = windows.entry( key ).or_insert( Window {
			start: now,
			current: 0,
			previous: 0,
			reported: false,
		} );
		let age = now.saturating_duration_since( window.start );
		if age >= length {
			let whole = ( age.as_nanos() / length.as_nanos() ) as u32;
			window.previous = if whole == 1 { window.current } else { 0 };
			window.current = 0;
			window.start += length * whole;
			window.reported = false;
		}
		let age = now.saturating_duration_since( window.start );
		let left = 1.0 - age.as_secs_f64() / length.as_secs_f64();
		if f64::from( window.previous ) * left + f64::from( window.current + 1 ) > max as f64 {
			let first = !std::mem::replace( &mut window.reported , true );
			return Err( OverBudget {
				retry_after: ( length - age ).as_secs_f64().ceil().max( 1.0 ) as u64,
				first,
			} );
		}
		window.current += 1;
		Ok( () )
	}
}

#[cfg( test )]
mod tests {
	use super::*;

	fn ip( text: &str ) -> IpAddr {
		text.parse().unwrap()
	}

	#[test]
	fn a_proxy_header_counts_only_from_a_trusted_peer() {
		let trusted =
			[ Network::parse( "172.17.0.1" ).unwrap() , Network::parse( "10.0.0.0/8" ).unwrap() ];
		let address = |peer , header| client_address( ip( peer ) , &trusted , header ).to_string();
		assert_eq!( address( "9.9.9.9" , Some( "1.2.3.4" ) ) , "9.9.9.9" );
		assert_eq!( address( "172.17.0.1" , Some( "1.2.3.4" ) ) , "1.2.3.4" );
		assert_eq!( address( "172.17.0.1" , Some( "6.6.6.6, 1.2.3.4, 10.1.1.1" ) ) , "1.2.3.4" );
		assert_eq!( address( "::ffff:172.17.0.1" , Some( "1.2.3.4" ) ) , "1.2.3.4" );
		assert_eq!( address( "172.17.0.1" , None ) , "172.17.0.1" );
	}

	#[test]
	fn networks_match_by_their_bits() {
		assert!( Network::parse( "0.0.0.0/0" ).unwrap().contains( ip( "8.8.8.8" ) ) );
		assert!( !Network::parse( "::1" ).unwrap().contains( ip( "::2" ) ) );
		assert!( !Network::parse( "10.0.0.0/8" ).unwrap().contains( ip( "11.0.0.1" ) ) );
		assert_eq!( Network::parse( "10.0.0.0/33" ) , None );
	}

	#[test]
	fn ipv6_is_counted_by_its_network() {
		assert_eq!( budget_key( ip( "2001:db8:1:2:3:4:5:6" ) ) , "2001:db8:1:2::/64" );
		assert_eq!( budget_key( ip( "::ffff:1.2.3.4" ) ) , "1.2.3.4" );
	}

	#[test]
	fn requests_have_the_budget_of_their_path() {
		assert_eq!( budget_of( "POST" , &normalise( "/API/Login/" ) ) , Some( Budget::SignIn ) );
		assert_eq!( budget_of( "GET" , "/api/login" ) , Some( Budget::General ) );
		assert_eq!( budget_of( "GET" , "/js/app.js" ) , None );
		assert_eq!( budget_of( "GET" , "/api/api.json" ) , Some( Budget::General ) );
		assert_eq!( budget_of( "POST" , "/api/files/x/chunks/0" ) , Some( Budget::Upload ) );
	}

	#[test]
	fn the_window_slides() {
		let limiter = Limiter::default();
		let ( minute , start ) = ( Duration::from_secs( 60 ) , Instant::now() );
		let take = |seconds| limiter.take_at( "a" , 2 , minute , start + Duration::from_secs( seconds ) );
		assert_eq!( ( take( 0 ) , take( 1 ) ) , ( Ok( () ) , Ok( () ) ) );
		assert_eq!( take( 10 ) , Err( OverBudget { retry_after: 50 , first: true } ) );
		assert_eq!( take( 20 ) , Err( OverBudget { retry_after: 40 , first: false } ) );
		assert!( take( 61 ).is_err() ); // most of the last minute's two still count
		assert_eq!( take( 100 ) , Ok( () ) );
		assert_eq!( limiter.take_at( "b" , 2 , minute , start ) , Ok( () ) );
	}
}
