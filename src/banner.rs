//! What is printed when a link or key is made on the server's own console.
//! scripts/login.sh and the portal look for these headings (OPS-18).

use crate::config::layout::Address;
use crate::models::login_tokens::LoginToken;
use crate::time::Time;

const RULE: &str = "------------------------------------------------------------------------";

pub fn login_link( address: &Address , label: &str , credential: &str , link: &LoginToken ) {
	let slug = crate::config::slug();
	println!( "{RULE}\n  LOGIN LINK -- {label}\n{RULE}" );
	println!( "  {}/login/{credential}" , address.url );
	println!( "{RULE}\n  {}" , describe( link.allowed_uses() , link.expires_at ) );
	from( address );
	println!( "  It is not stored anywhere and cannot be shown again -- if you lose" );
	println!( "  it, mint another with scripts/login.sh (or: {slug} manage" );
	println!( "  reissue-login --user-id <id>).\n{RULE}" );
}

pub fn invite_link( address: &Address , label: &str , credential: &str , ends: Option<Time> ) {
	println!( "{RULE}\n  INVITE LINK -- {label}\n{RULE}" );
	println!( "  {}/join/{credential}" , address.url );
	println!( "{RULE}\n  Works until {}." , ends.map_or( "you switch it off".into() , local ) );
	from( address );
	println!( "  Anyone holding it can join, so share it only where you mean to." );
	println!( "  It cannot be shown again; switch it off in the admin panel.\n{RULE}" );
}

pub fn api_key( address: &Address , label: &str , credential: &str , ends: Option<Time> ) {
	println!( "{RULE}\n  API KEY -- {label}\n{RULE}" );
	println!( "  {credential}" );
	println!( "{RULE}\n  Expires: {}" , ends.map_or( "never".into() , local ) );
	println!( "  Send it as a header:" );
	println!( "    curl -H \"Authorization: Bearer {credential}\" {}/api/me" , address.url );
	from( address );
	println!( "  It is not stored anywhere and cannot be shown again. If it leaks," );
	println!( "  revoke it: {} manage revoke-key --key-id <id>\n{RULE}" , crate::config::slug() );
}

fn from( address: &Address ) {
	println!( "  Address from {}." , address.source );
}

/// `Works once, until 2026-01-02 15:04.`
pub fn describe( uses: Option<u32> , ends: Option<Time> ) -> String {
	let uses = match uses {
		None => "Works any number of times".to_string(),
		Some( 1 ) => "Works once".to_string(),
		Some( count ) => format!( "Works up to {count} times" ),
	};
	match ends {
		Some( ends ) => format!( "{uses}, until {}." , local( ends ) ),
		None => format!( "{uses} and never expires." ),
	}
}

/// A time on this machine's clock.
pub fn local( time: Time ) -> String {
	let time = time.timestamp().to_zoned_datetime( jiff::tz::TimeZone::system() );
	time.strftime( "%Y-%m-%d %H:%M" ).to_string()
}
