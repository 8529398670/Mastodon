//! Talking to other servers of the fediverse (ActivityPub). Off unless
//! `federation.mode` says otherwise: then nothing here is reached, sent or
//! queued.
//!
//! - `signature`, `keys`: proving who sent a request, both ways
//! - `client`: asking another server for something
//! - `actors`, `notes`: what it answered, made into accounts and posts
//! - `inbox`: what other servers tell this one
//! - `objects`, `outbox`, `sender`: what this one tells them
//! - `servers`: who may talk to whom

pub mod actors;
pub mod client;
pub mod fetch;
pub mod inbox;
pub mod keys;
pub mod notes;
pub mod objects;
pub mod outbox;
pub mod sender;
pub mod servers;
pub mod signature;

use std::sync::LazyLock;

use serde_json::Value;
use tokio::sync::Notify;

use crate::db::{ FED_SEEN , Tx };
use crate::errors::Result;
use crate::time::Time;

/// What stands for everyone.
pub const PUBLIC: &str = "https://www.w3.org/ns/activitystreams#Public";
pub const KIND: &str = "application/activity+json; charset=utf-8";
/// An activity that came is known for this long: well past the time in which
/// its signature is good.
const SEEN_DAYS: i64 = 14;
/// A post its author deleted does not come back in this time.
const DELETED_DAYS: i64 = 90;

static QUEUED: LazyLock<Notify> = LazyLock::new( Notify::new );

/// Something may be waiting to be sent.
pub fn wake() {
	QUEUED.notify_one();
}

pub async fn queued() {
	QUEUED.notified().await;
}

/// The address of a thing: itself, or its `id`.
pub fn id_of( value: &Value ) -> Option<&str> {
	value.as_str().or_else( || value.get( "id" )?.as_str() ).filter( |id| !id.is_empty() && id.len() <= 2048 )
}

/// One thing, or a list of them, as a list.
pub fn many( value: Option<&Value> ) -> Vec<&Value> {
	match value {
		None | Some( Value::Null ) => Vec::new(),
		Some( Value::Array( list ) ) => list.iter().collect(),
		Some( one ) => vec![ one ],
	}
}

pub fn text_of<'v>( value: &'v Value , name: &str ) -> &'v str {
	value.get( name ).and_then( Value::as_str ).unwrap_or_default()
}

/// Whether a thing is of one of these types. It may have several.
pub fn is_a( value: &Value , types: &[ &str ] ) -> bool {
	many( value.get( "type" ) ).iter().filter_map( |own| own.as_str() ).any( |own| types.contains( &own ) )
}

/// The server in an address, as `servers` names it. `None` for an address
/// nothing is fetched from: no https, a bare IP address, a password in it.
pub fn host_of( address: &str , for_tests: bool ) -> Option<String> {
	let parsed = url::Url::parse( address ).ok()?;
	let is_good = parsed.scheme() == "https" || ( for_tests && parsed.scheme() == "http" );
	if !is_good || !parsed.username().is_empty() || parsed.password().is_some() {
		return None;
	}
	let Some( url::Host::Domain( name ) ) = parsed.host() else { return None };
	// With a dot at its end it is the same server under a name no rule knows.
	if name.ends_with( '.' ) {
		return None;
	}
	Some( match parsed.port() {
		Some( port ) => format!( "{name}:{port}" ),
		None => name.to_string(),
	} )
}

fn seen_key( kind: &str , address: &str ) -> String {
	crate::encryption::sha256_hex( format!( "{kind} {address}" ).as_bytes() )
}

/// Notes an activity. Answers whether it came before.
pub fn seen_before( tx: &Tx , address: &str ) -> Result<bool> {
	let key = seen_key( "activity" , address );
	let is_known = tx.has( FED_SEEN , &key )?;
	if !is_known {
		tx.put( FED_SEEN , &key , &Time::now().plus_days( SEEN_DAYS ) )?;
	}
	Ok( is_known )
}

pub fn has_seen( tx: &Tx , address: &str ) -> Result<bool> {
	tx.has( FED_SEEN , seen_key( "activity" , address ) )
}

pub fn note_deleted( tx: &Tx , address: &str ) -> Result<()> {
	tx.put( FED_SEEN , seen_key( "deleted" , address ) , &Time::now().plus_days( DELETED_DAYS ) )
}

pub fn was_deleted( tx: &Tx , address: &str ) -> Result<bool> {
	tx.has( FED_SEEN , seen_key( "deleted" , address ) )
}

/// Forgets what is no longer worth knowing.
pub fn purge( tx: &Tx ) -> Result<usize> {
	tx.delete_where::<Time>( FED_SEEN , |until| until.is_past() )
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn an_address_names_its_server() {
		assert_eq!( host_of( "https://A.example/x" , false ).as_deref() , Some( "a.example" ) );
		assert_eq!( host_of( "https://a.example:444/x" , false ).as_deref() , Some( "a.example:444" ) );
		assert_eq!( host_of( "http://a.localhost:81/x" , true ).as_deref() , Some( "a.localhost:81" ) );
		for bad in [
			"http://a.example/x",
			"https://127.0.0.1/x",
			"https://[::1]/x",
			"https://a.example./x",
			"https://me:pw@a.example/",
			"ftp://a.example",
			"/x",
			"",
		] {
			assert_eq!( host_of( bad , false ) , None , "{bad}" );
		}
	}
}
