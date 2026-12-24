//! The servers this one knows: which may talk to it, and how sending to each
//! is going.

use serde::{ Deserialize , Serialize };

use crate::db::{ FED_SERVERS , Tx };
use crate::errors::{ Refusal , Result , invalid };
use crate::models::social::{ Cx , Mode , accounts , graph };
use crate::time::Time;

/// What the owner decided about a server.
#[derive( Debug , Clone , Copy , Default , PartialEq , Eq , Serialize , Deserialize )]
#[serde( rename_all = "lowercase" )]
pub enum Rule {
	/// Nothing: `federation.mode` decides.
	#[default]
	None,
	Allowed,
	Blocked,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Server {
	pub domain: String,
	pub rule: Rule,
	pub note: String,
	pub first_seen_at: Option<Time>,
	/// The last time something from it was taken in.
	pub last_heard_at: Option<Time>,
	/// The last time something reached it.
	pub last_reached_at: Option<Time>,
	/// Since when nothing has reached it.
	pub failing_since: Option<Time>,
	/// Nothing is sent to it before then.
	pub retry_at: Option<Time>,
	/// Tries that failed one after the other.
	pub failures: u32,
	pub last_error: String,
}

/// A domain as it is compared: lowercase, in ASCII, with its port if it has
/// one. Refuses what is none.
pub fn clean( text: &str ) -> Result<String , Refusal> {
	let bad = || invalid( "bad_domain" );
	let text = text.trim().trim_start_matches( '@' ).to_lowercase();
	if text.is_empty() || text.len() > 253 || text.contains( [ '/' , '@' , '?' , '#' , '\\' , '%' ] ) {
		return Err( bad() );
	}
	let parsed = url::Url::parse( &format!( "https://{text}/" ) ).map_err( |_| bad() )?;
	let host = match parsed.host() {
		Some( url::Host::Domain( name ) ) if !name.ends_with( '.' ) => name.to_string(),
		_ => return Err( bad() ),
	};
	Ok( match parsed.port() {
		Some( port ) => format!( "{host}:{port}" ),
		None => host,
	} )
}

pub fn get( tx: &Tx , domain: &str ) -> Result<Option<Server>> {
	tx.get( FED_SERVERS , domain )
}

pub fn list( tx: &Tx ) -> Result<Vec<Server>> {
	tx.list( FED_SERVERS )
}

/// Whether anything may pass between that server and this one. A block of
/// `example.com` covers everything under it, at any port; an allowance covers
/// itself only.
pub fn may_talk( tx: &Tx , mode: Mode , domain: &str ) -> Result<bool> {
	if mode == Mode::Off || domain.is_empty() {
		return Ok( false );
	}
	if is_blocked( tx , domain )? {
		return Ok( false );
	}
	let is_allowed = get( tx , domain )?.is_some_and( |server| server.rule == Rule::Allowed );
	Ok( mode == Mode::Open || is_allowed )
}

fn is_blocked( tx: &Tx , domain: &str ) -> Result<bool> {
	let without_port = domain.split( ':' ).next().unwrap_or_default();
	for start in [ domain , without_port ] {
		let mut parent = Some( start );
		while let Some( name ) = parent {
			if get( tx , name )?.is_some_and( |server| server.rule == Rule::Blocked ) {
				return Ok( true );
			}
			parent = name.split_once( '.' ).map( |( _ , rest )| rest );
		}
	}
	Ok( false )
}

/// What the owner decides about a server. Blocking one hides its people and
/// ends their follows; letting it back shows them again.
pub fn decide( cx: &Cx , domain: &str , rule: Rule , note: &str ) -> Result<Server> {
	if domain == cx.env.domain {
		return Err( invalid( "own_domain" ).into() );
	}
	let server = change( cx.tx , domain , |server| {
		server.rule = rule;
		server.note = note.trim().chars().take( 500 ).collect();
	} )?;
	for account in accounts::list( cx.tx )?.into_iter().filter( |account| !account.is_local() ) {
		let is_blocked = is_blocked( cx.tx , &account.domain )?;
		if is_blocked == account.server_blocked {
			continue;
		}
		if is_blocked {
			graph::end_follows( cx , &account )?;
		}
		accounts::update( cx.tx , account.id , |account| {
			account.server_blocked = is_blocked;
			Ok( () )
		} )?;
	}
	Ok( server )
}

/// Changes a server's record, making it if this is the first time.
pub fn change( tx: &Tx , domain: &str , work: impl FnOnce( &mut Server ) ) -> Result<Server> {
	let mut server = get( tx , domain )?.unwrap_or_else( || Server {
		domain: domain.to_string(),
		first_seen_at: Some( Time::now() ),
		..Server::default()
	} );
	work( &mut server );
	tx.put( FED_SERVERS , domain , &server )?;
	Ok( server )
}

/// Whether the record says anything the owner decided or has to know.
pub fn forget( tx: &Tx , domain: &str ) -> Result<()> {
	tx.delete( FED_SERVERS , domain )?;
	Ok( () )
}

pub fn count( tx: &Tx ) -> Result<usize> {
	Ok( known( tx )?.len() )
}

/// The servers something came from or went to.
pub fn known( tx: &Tx ) -> Result<Vec<String>> {
	Ok( list( tx )?
		.into_iter()
		.filter( |server| {
			server.rule != Rule::Blocked
				&& ( server.last_heard_at.is_some() || server.last_reached_at.is_some() )
		} )
		.map( |server| server.domain )
		.collect() )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::credentials::test_support::store;

	#[test]
	fn a_domain_is_a_name_and_nothing_more() {
		assert_eq!( clean( " @Social.Example " ).unwrap() , "social.example" );
		assert_eq!( clean( "a.localhost:3000" ).unwrap() , "a.localhost:3000" );
		assert_eq!( clean( "bücher.example" ).unwrap() , "xn--bcher-kva.example" );
		for bad in [ "" , "a/b" , "me@a.example" , "127.0.0.1" , "[::1]" , "a b" , "a.example." ] {
			assert!( clean( bad ).is_err() , "{bad}" );
		}
	}

	#[test]
	fn the_mode_and_the_rules_decide_who_may_talk() {
		let ( _folder , store ) = store();
		store
			.write( |tx| {
				change( tx , "good.example" , |server| server.rule = Rule::Allowed )?;
				change( tx , "bad.example" , |server| server.rule = Rule::Blocked )?;
				change( tx , "seen.example" , |_| {} )?;
				let may = |mode , domain| may_talk( tx , mode , domain ).unwrap();
				for domain in [ "good.example" , "bad.example" , "seen.example" , "new.example" ] {
					assert!( !may( Mode::Off , domain ) );
				}
				assert!( may( Mode::Allowlist , "good.example" ) );
				for domain in [ "bad.example" , "seen.example" , "new.example" , "sub.good.example" ] {
					assert!( !may( Mode::Allowlist , domain ) , "{domain}" );
				}
				assert!( may( Mode::Open , "new.example" ) );
				assert!( !may( Mode::Open , "bad.example" ) );
				assert!( !may( Mode::Open , "sub.bad.example" ) );
				assert!( !may( Mode::Open , "sub.bad.example:8443" ) );
				assert!( may( Mode::Open , "notbad.example" ) );
				Ok( () )
			} )
			.unwrap();
	}
}
