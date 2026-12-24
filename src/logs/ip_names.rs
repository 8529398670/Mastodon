//! Names for addresses (LOG-19). They are kept in the database and added as
//! the log is read, never written into a file.

use std::net::{ IpAddr , Ipv6Addr };

pub const NAME_LIMIT: usize = 80;

/// An address or a range that is not one.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub struct BadTarget;

/// An empty name, or one over 80 characters.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub struct BadName;

/// A target as it is stored: IPv4-mapped IPv6 unwrapped, any zone dropped, a
/// range masked to its network, and a range of one address stored as that
/// address.
pub fn normalize_target( text: &str ) -> Result<String , BadTarget> {
	let text = text.trim();
	let ( address , prefix ) = match text.split_once( '/' ) {
		Some( ( address , prefix ) ) => ( address , Some( prefix ) ),
		None => ( text , None ),
	};
	let address = parse_address( address ).ok_or( BadTarget )?;
	let Some( prefix ) = prefix else {
		return Ok( address.to_string() );
	};
	if prefix.is_empty() || !prefix.bytes().all( |byte| byte.is_ascii_digit() ) {
		return Err( BadTarget );
	}
	let bits: u32 = prefix.parse().map_err( |_| BadTarget )?;
	let width = if address.is_ipv4() { 32 } else { 128 };
	if bits > width {
		return Err( BadTarget );
	}
	if bits == width {
		return Ok( address.to_string() );
	}
	Ok( format!( "{}/{bits}" , mask( address , bits ) ) )
}

/// A name trimmed, 1 to 80 characters.
pub fn clean_name( name: &str ) -> Result<String , BadName> {
	let name = name.trim();
	if name.is_empty() || name.chars().count() > NAME_LIMIT {
		return Err( BadName );
	}
	Ok( name.to_string() )
}

/// An address with its zone dropped and an IPv4-mapped IPv6 address unwrapped.
fn parse_address( text: &str ) -> Option<IpAddr> {
	let without_zone = text.split( '%' ).next().unwrap_or( text );
	let address: IpAddr = without_zone.parse().ok()?;
	Some( match address {
		IpAddr::V6( v6 ) => v6.to_ipv4_mapped().map( IpAddr::V4 ).unwrap_or( IpAddr::V6( v6 ) ),
		v4 => v4,
	} )
}

fn mask( address: IpAddr , bits: u32 ) -> IpAddr {
	match address {
		IpAddr::V4( v4 ) => {
			let keep = if bits == 0 { 0 } else { u32::MAX << ( 32 - bits ) };
			IpAddr::V4( ( u32::from( v4 ) & keep ).into() )
		}
		IpAddr::V6( v6 ) => {
			let keep = if bits == 0 { 0 } else { u128::MAX << ( 128 - bits ) };
			IpAddr::V6( Ipv6Addr::from( u128::from( v6 ) & keep ) )
		}
	}
}

#[derive( Debug , Clone )]
struct Range {
	network: IpAddr,
	bits: u32,
	name: String,
}

/// The names the owner gave, ready to look addresses up.
#[derive( Debug , Clone , Default )]
pub struct IpNames {
	exact: std::collections::HashMap<IpAddr , String>,
	/// Narrowest first.
	ranges: Vec<Range>,
}

impl IpNames {
	/// From stored `(target, name)` rows. A row whose target does not read is
	/// ignored.
	pub fn new( rows: &[ ( String , String ) ] ) -> IpNames {
		let mut names = IpNames::default();
		for ( target , name ) in rows {
			match target.split_once( '/' ) {
				None => {
					if let Some( address ) = parse_address( target ) {
						names.exact.insert( address , name.clone() );
					}
				}
				Some( ( network , bits ) ) => {
					if let ( Some( network ) , Ok( bits ) ) = ( parse_address( network ) , bits.parse() ) {
						names.ranges.push( Range { network , bits , name: name.clone() } );
					}
				}
			}
		}
		names.ranges.sort_by_key( |range| std::cmp::Reverse( range.bits ) );
		names
	}

	/// What the address is called: the exact address, else the narrowest
	/// range holding it, else the wider ones.
	pub fn name_of( &self , ip: &str ) -> Option<&str> {
		if self.exact.is_empty() && self.ranges.is_empty() {
			return None;
		}
		let address = parse_address( ip.trim() )?;
		if let Some( name ) = self.exact.get( &address ) {
			return Some( name );
		}
		self.ranges
			.iter()
			.find( |range| {
				range.network.is_ipv4() == address.is_ipv4()
					&& mask( address , range.bits ) == range.network
			} )
			.map( |range| range.name.as_str() )
	}
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn normalizes_what_is_stored() {
		assert_eq!( normalize_target( "::ffff:10.0.0.5" ).as_deref() , Ok( "10.0.0.5" ) );
		assert_eq!( normalize_target( "fe80::1%eth0" ).as_deref() , Ok( "fe80::1" ) );
		assert_eq!( normalize_target( "10.1.2.3/24" ).as_deref() , Ok( "10.1.2.0/24" ) );
		assert_eq!( normalize_target( "10.1.2.3/32" ).as_deref() , Ok( "10.1.2.3" ) );
		assert_eq!( normalize_target( "2001:db8::1/128" ).as_deref() , Ok( "2001:db8::1" ) );
	}

	#[test]
	fn refuses_what_is_not_an_address_or_range() {
		for text in [ "" , "banana" , "10.0.0.5/33" , "10.0.0.5/" , "10.0.0.5/-1" , "10.0.0/24" ] {
			assert_eq!( normalize_target( text ) , Err( BadTarget ) , "{text:?}" );
		}
	}

	#[test]
	fn a_name_is_one_to_eighty_characters_after_trim() {
		assert_eq!( clean_name( "  Office " ) , Ok( "Office".to_string() ) );
		assert_eq!( clean_name( "   " ) , Err( BadName ) );
		assert!( clean_name( &"x".repeat( 80 ) ).is_ok() );
		assert_eq!( clean_name( &"x".repeat( 81 ) ) , Err( BadName ) );
	}

	#[test]
	fn the_most_specific_match_wins() {
		let names = IpNames::new( &[
			( "10.0.0.0/8".into() , "Company".into() ),
			( "10.1.0.0/16".into() , "Floor".into() ),
			( "10.1.2.3".into() , "Desk".into() ),
		] );
		assert_eq!( names.name_of( "10.1.2.3" ) , Some( "Desk" ) );
		assert_eq!( names.name_of( "10.1.9.9" ) , Some( "Floor" ) );
		assert_eq!( names.name_of( "10.9.9.9" ) , Some( "Company" ) );
		assert_eq!( names.name_of( "11.0.0.1" ) , None );
		assert_eq!( names.name_of( "::ffff:10.1.2.3" ) , Some( "Desk" ) );
	}
}
