//! Sending what is queued. A server that is down is left alone for longer and
//! longer, and what waits for it goes out in order once it answers.

use std::collections::{ BTreeMap , HashSet };
use std::sync::Arc;

use futures_util::future::BoxFuture;
use futures_util::{ FutureExt , StreamExt };
use serde::{ Deserialize , Serialize };
use serde_json::Value;

use super::{ KIND , client , host_of , keys , servers };
use crate::app::App;
use crate::db::{ FED_QUEUE , Tx };
use crate::errors::Result;
use crate::instances::Scope;
use crate::jobs::scopes::{ each_async , joined };
use crate::models::social::{ Account , Cx , Env , accounts , new_id };
use crate::models::webhooks::{ cause_of , check_url };
use crate::social;
use crate::time::Time;

/// What could not be sent in this time is dropped.
const KEPT_DAYS: i64 = 3;
/// Nothing more is queued for a server nothing has reached for this long.
/// Hearing from it changes that.
const DEAD_DAYS: i64 = 14;
const MOST_TRIES: u32 = 8;
const HOSTS_AT_ONCE: usize = 16;
const PER_HOST: usize = 100;
/// Rounds in one run, so that new things do not wait for the next.
const MOST_ROUNDS: usize = 20;
const REACHED_SECONDS: i64 = 3600;

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Delivery {
	pub id: u64,
	/// The account whose key signs it. 0 for the server.
	pub by: u64,
	pub inbox: String,
	/// The server, as `servers` names it.
	pub host: String,
	pub body: String,
	pub tries: u32,
	pub next_at: Option<Time>,
	pub created_at: Option<Time>,
}

/// Queues an activity once for each inbox its readers share.
pub fn queue( cx: &Cx , by: u64 , activity: &Value , to: &[ Account ] ) -> Result<()> {
	let body = activity.to_string();
	let mut inboxes = HashSet::new();
	for reader in to {
		let inbox = if reader.shared_inbox.is_empty() { &reader.inbox } else { &reader.shared_inbox };
		// Whether plain http will do is for the sender to say.
		let Some( host ) = host_of( inbox , true ).filter( |_| inboxes.insert( inbox.clone() ) ) else { continue };
		if !servers::may_talk( cx.tx , cx.env.mode , &host )? {
			continue;
		}
		let is_dead = servers::get( cx.tx , &host )?
			.and_then( |server| server.failing_since )
			.is_some_and( |since| since.plus_days( DEAD_DAYS ).is_past() );
		if is_dead {
			continue;
		}
		let delivery = Delivery {
			id: new_id(),
			by,
			inbox: inbox.clone(),
			host,
			body: body.clone(),
			created_at: Some( Time::now() ),
			..Delivery::default()
		};
		cx.tx.put( FED_QUEUE , delivery.id , &delivery )?;
	}
	Ok( () )
}

/// How many wait for each server.
pub fn waiting( tx: &Tx ) -> Result<BTreeMap<String , usize>> {
	let mut counts = BTreeMap::new();
	for row in tx.list::<Delivery>( FED_QUEUE )? {
		*counts.entry( row.host ).or_default() += 1;
	}
	Ok( counts )
}

/// How long a server is left alone after so many failures.
fn wait_seconds( failures: u32 ) -> i64 {
	( 60 * 3_i64.pow( failures.saturating_sub( 1 ).min( 8 ) ) ).min( 12 * 3600 )
}

pub fn send_due( app: Arc<App> ) -> BoxFuture<'static , Result<String>> {
	async move {
		let gathered = each_async( &app , "federation" , |scope| {
			let app = app.clone();
			async move { run( &app , &scope ).await }
		} )
		.await;
		gathered.into_result( joined )
	}
	.boxed()
}

async fn run( app: &Arc<App> , scope: &Scope ) -> Result<String> {
	if scope.is_control() {
		return Ok( String::new() );
	}
	let env = scope.store.read( |tx| social::env( app , scope , tx , "" ) )?;
	if !env.federates() {
		return Ok( String::new() );
	}
	let ( mut sent , mut failed ) = ( 0 , 0 );
	for _ in 0..MOST_ROUNDS {
		let due = due( scope )?;
		if due.is_empty() {
			break;
		}
		let mut hosts = futures_util::stream::iter( due.into_iter().map( |( host , rows )| {
			let ( app , env ) = ( app.clone() , env.clone() );
			async move { to_host( &app , scope , &env , &host , rows ).await }
		} ) )
		.buffer_unordered( HOSTS_AT_ONCE );
		while let Some( done ) = hosts.next().await {
			let ( own_sent , own_failed ) = done?;
			sent += own_sent;
			failed += own_failed;
		}
	}
	Ok( if sent + failed == 0 { String::new() } else { format!( "sent {sent}, failed {failed}" ) } )
}

/// What can go now, by server, oldest first. What waited too long goes.
fn due( scope: &Scope ) -> Result<BTreeMap<String , Vec<Delivery>>> {
	let mut due: BTreeMap<String , Vec<Delivery>> = BTreeMap::new();
	let mut expired = Vec::new();
	scope.store.read( |tx| {
		for row in tx.list::<Delivery>( FED_QUEUE )? {
			if row.created_at.is_none_or( |at| at.plus_days( KEPT_DAYS ).is_past() ) {
				expired.push( row.id );
			} else if row.next_at.is_none_or( Time::is_past ) {
				let rows = due.entry( row.host.clone() ).or_default();
				if rows.len() < PER_HOST {
					rows.push( row );
				}
			}
		}
		let mut resting = Vec::new();
		for host in due.keys() {
			if servers::get( tx , host )?.and_then( |server| server.retry_at ).is_some_and( |at| !at.is_past() ) {
				resting.push( host.clone() );
			}
		}
		resting.iter().for_each( |host| {
			due.remove( host );
		} );
		Ok( () )
	} )?;
	if !expired.is_empty() {
		scope.store.write( |tx| {
			expired.iter().try_for_each( |id| tx.delete( FED_QUEUE , *id ).map( |_| () ) )
		} )?;
	}
	Ok( due )
}

#[derive( Debug , PartialEq , Eq )]
enum Outcome {
	Sent,
	/// It will never be taken.
	Refused( String ),
	/// It may be taken later.
	Later( String ),
	/// The server is not there, or wants to be left alone.
	Down( String ),
}

fn outcome_of( status: u16 ) -> Outcome {
	let why = format!( "status {status}" );
	match status {
		200..300 => Outcome::Sent,
		408 | 429 | 502..=504 | 521..=530 => Outcome::Down( why ),
		// It may not have been able to ask for our key.
		401 | 403 | 500..600 => Outcome::Later( why ),
		_ => Outcome::Refused( why ),
	}
}

/// Sends to one server, one after the other, until it fails.
async fn to_host(
	app: &Arc<App>,
	scope: &Scope,
	env: &Env,
	host: &str,
	rows: Vec<Delivery>,
) -> Result<( usize , usize )> {
	let ( mut sent , mut failed ) = ( 0 , 0 );
	for row in rows {
		let outcome = if scope.store.read( |tx| servers::may_talk( tx , env.mode , host ) )? {
			post( app , scope , env , &row ).await?
		} else {
			Outcome::Refused( "this server does not talk to it".into() )
		};
		let is_down = matches!( outcome , Outcome::Down( _ ) );
		if outcome == Outcome::Sent { sent += 1 } else { failed += 1 }
		scope.store.write( |tx| record( tx , &row , &outcome ) )?;
		if is_down {
			break;
		}
	}
	Ok( ( sent , failed ) )
}

async fn post( app: &Arc<App> , scope: &Scope , env: &Env , row: &Delivery ) -> Result<Outcome> {
	let for_tests = app.config().federation.allow_private_targets;
	if let Err( refusal ) = check_url( &row.inbox , for_tests ) {
		return Ok( Outcome::Refused( refusal.message ) );
	}
	let url = url::Url::parse( &row.inbox )?;
	// Making and reading keys is work for another thread.
	let ( store , origin , by ) = ( scope.store.clone() , env.origin.clone() , row.by );
	let body = row.body.clone();
	let to = url.clone();
	let signed = tokio::task::spawn_blocking( move || -> Result<_> {
		let actor = if by == keys::SERVER {
			format!( "{origin}/actor" )
		} else {
			let Some( account ) = store.read( |tx| accounts::get( tx , by ) )? else { return Ok( None ) };
			format!( "{origin}/users/{}" , account.username )
		};
		let signer = keys::signer( &store , by , &actor )?;
		Ok( Some( ( signer.sign( "POST" , &to , Some( body.as_bytes() ) )? , body ) ) )
	} )
	.await??;
	let Some( ( headers , body ) ) = signed else { return Ok( Outcome::Refused( "nobody to sign it".into() ) ) };
	let mut request = client::http( for_tests )?
		.post( url )
		.header( "user-agent" , client::agent( env ) )
		.header( "accept" , KIND )
		.body( body );
	for ( name , value ) in headers {
		request = request.header( name , value );
	}
	Ok( match request.send().await {
		Ok( response ) => outcome_of( response.status().as_u16() ),
		Err( err ) => Outcome::Down( cause_of( err ) ),
	} )
}

fn record( tx: &Tx , row: &Delivery , outcome: &Outcome ) -> Result<()> {
	let now = Time::now();
	let note = match outcome {
		Outcome::Sent => {
			tx.delete( FED_QUEUE , row.id )?;
			let is_recent = servers::get( tx , &row.host )?.is_some_and( |server| {
				server.failing_since.is_none()
					&& server.last_error.is_empty()
					&& server.last_reached_at.is_some_and( |at| now.seconds_since( at ) < REACHED_SECONDS )
			} );
			if !is_recent {
				servers::change( tx , &row.host , |server| {
					server.last_reached_at = Some( now );
					server.failing_since = None;
					server.retry_at = None;
					server.failures = 0;
					server.last_error.clear();
				} )?;
			}
			return Ok( () );
		}
		Outcome::Refused( why ) => {
			tx.delete( FED_QUEUE , row.id )?;
			why
		}
		Outcome::Later( why ) => {
			if row.tries + 1 >= MOST_TRIES {
				tx.delete( FED_QUEUE , row.id )?;
			} else {
				tx.update::<Delivery>( FED_QUEUE , row.id , |row| {
					row.tries += 1;
					row.next_at = Some( now.plus_seconds( wait_seconds( row.tries ) ) );
					Ok( () )
				} )?;
			}
			why
		}
		Outcome::Down( why ) => {
			servers::change( tx , &row.host , |server| {
				server.failures += 1;
				server.failing_since = server.failing_since.or( Some( now ) );
				server.retry_at = Some( now.plus_seconds( wait_seconds( server.failures ) ) );
			} )?;
			why
		}
	};
	servers::change( tx , &row.host , |server| server.last_error = note.chars().take( 300 ).collect() )?;
	Ok( () )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::credentials::test_support::store;

	#[test]
	fn a_server_that_is_down_is_left_alone_for_longer() {
		assert_eq!( [ 1 , 2 , 3 ].map( wait_seconds ) , [ 60 , 180 , 540 ] );
		assert_eq!( wait_seconds( 50 ) , 12 * 3600 );
		assert_eq!( outcome_of( 202 ) , Outcome::Sent );
		assert!( matches!( outcome_of( 503 ) , Outcome::Down( _ ) ) );
		assert!( matches!( outcome_of( 500 ) , Outcome::Later( _ ) ) );
		assert!( matches!( outcome_of( 410 ) , Outcome::Refused( _ ) ) );

		let ( _folder , store ) = store();
		let row = Delivery { id: 5 , host: "a.example".into() , ..Delivery::default() };
		store
			.write( |tx| {
				tx.put( FED_QUEUE , 5_u64 , &row )?;
				record( tx , &row , &Outcome::Down( "no".into() ) )?;
				let server = servers::get( tx , "a.example" )?.unwrap();
				assert!( server.failing_since.is_some() && server.retry_at.is_some_and( |at| !at.is_past() ) );
				assert!( tx.has( FED_QUEUE , 5_u64 )? );
				record( tx , &row , &Outcome::Sent )?;
				let server = servers::get( tx , "a.example" )?.unwrap();
				assert!( server.failing_since.is_none() && server.last_error.is_empty() );
				assert!( !tx.has( FED_QUEUE , 5_u64 )? );
				Ok( () )
			} )
			.unwrap();
	}
}
