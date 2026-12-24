//! What other servers are told. Each function is called where the change is
//! made, in its transaction, and queues nothing while federation is off, or
//! when the one who did it is on another server: that is for theirs to tell.

use std::collections::HashSet;

use serde_json::{ Value , json };

use super::objects::{ self , alone , server_uri , uri_of };
use super::{ PUBLIC , keys , sender };
use crate::errors::Result;
use crate::models::social::entities::{ account_uri , status_uri };
use crate::models::social::graph::{ self , Follow };
use crate::models::social::reports::Report;
use crate::models::social::statuses::{ self , Mark };
use crate::models::social::{ Account , Cx , Env , Status , Visibility , accounts , new_id };

/// Runs `work` if there is anything to tell, with every address as other
/// servers know it: the request that made the change may have come by another.
fn telling( cx: &Cx , by: &Account , work: impl FnOnce( &Cx ) -> Result<()> ) -> Result<()> {
	if !cx.env.federates() || !by.is_local() {
		return Ok( () );
	}
	let env = Env { base: cx.env.origin.clone() , ..cx.env.clone() };
	work( &Cx { env: &env , ..*cx } )
}

/// An address for something done once.
fn once( cx: &Cx , by: &Account , what: &str ) -> String {
	format!( "{}#{what}/{}" , account_uri( cx , by ) , new_id() )
}

fn follow_uri( cx: &Cx , from: &Account , follow: &Follow ) -> String {
	if follow.uri.is_empty() {
		format!( "{}#follows/{}" , account_uri( cx , from ) , follow.id )
	} else {
		follow.uri.clone()
	}
}

fn undo( cx: &Cx , by: &Account , object: Value ) -> Value {
	json!( { "id": once( cx , by , "undo" ) , "type": "Undo" , "actor": account_uri( cx , by ) , "object": object } )
}

fn is_elsewhere( account: &Account ) -> bool {
	!account.is_local() && account.is_shown()
}

/// Everyone on other servers in a list of ids.
fn elsewhere( cx: &Cx , ids: impl IntoIterator<Item = u64> ) -> Result<Vec<Account>> {
	let mut found = Vec::new();
	let mut seen = HashSet::new();
	for id in ids {
		if seen.insert( id ) {
			found.extend( accounts::get( cx.tx , id )?.filter( is_elsewhere ) );
		}
	}
	Ok( found )
}

/// Who gets a post: the followers, unless it is direct, and those it is about.
fn readers( cx: &Cx , author: &Account , status: &Status ) -> Result<Vec<Account>> {
	let mut ids = status.mentions.clone();
	if status.visibility != Visibility::Direct {
		ids.extend( graph::follower_ids( cx.tx , author.id )? );
	}
	if status.is_open() {
		ids.extend( status.in_reply_to_account );
	}
	elsewhere( cx , ids )
}

/// The readers of a post, and those who passed it on or marked it.
fn holders( cx: &Cx , author: &Account , status: &Status ) -> Result<Vec<Account>> {
	let mut ids: Vec<u64> = readers( cx , author , status )?.iter().map( |reader| reader.id ).collect();
	for mark in [ Mark::Reblog , Mark::Favourite ] {
		ids.extend( statuses::marked_by( cx.tx , mark , status.id )?.into_iter().map( |( _ , who )| who ) );
	}
	elsewhere( cx , ids )
}

fn send( cx: &Cx , by: &Account , activity: Value , to: &[ Account ] ) -> Result<()> {
	sender::queue( cx , by.id , &alone( activity ) , to )
}

pub fn profile_changed( cx: &Cx , account: &Account ) -> Result<()> {
	telling( cx , account , |cx| {
		// Without a key nobody elsewhere has met them.
		let Some( pem ) = keys::known_pem( cx.tx , account.id )? else { return Ok( () ) };
		let update = json!( {
			"id": once( cx , account , "updates" ),
			"type": "Update",
			"actor": account_uri( cx , account ),
			"to": [ PUBLIC ],
			"object": objects::actor( cx , account , &pem )?,
		} );
		send( cx , account , update , &elsewhere( cx , graph::follower_ids( cx.tx , account.id )? )? )
	} )
}

/// An account here is being deleted for good.
pub fn account_removed( cx: &Cx , account: &Account ) -> Result<()> {
	telling( cx , account , |cx| {
		let uri = account_uri( cx , account );
		let delete = json!( {
			"id": format!( "{uri}#delete" ),
			"type": "Delete",
			"actor": uri,
			"to": [ PUBLIC ],
			"object": uri,
		} );
		let known = accounts::list( cx.tx )?;
		let mut told = elsewhere( cx , graph::follower_ids( cx.tx , account.id )? )?;
		// Their posts may be anywhere, so one account of each server is told.
		let mut servers: HashSet<String> = told.iter().map( |one| one.domain.clone() ).collect();
		told.extend( known.into_iter().filter( is_elsewhere ).filter( |one| servers.insert( one.domain.clone() ) ) );
		send( cx , account , delete , &told )
	} )
}

fn follow_of( cx: &Cx , from: &Account , to: &Account , follow: &Follow ) -> Value {
	json!( {
		"id": follow_uri( cx , from , follow ),
		"type": "Follow",
		"actor": account_uri( cx , from ),
		"object": account_uri( cx , to ),
	} )
}

pub fn follow_asked( cx: &Cx , from: &Account , to: &Account , follow: &Follow ) -> Result<()> {
	telling( cx , from , |cx| send( cx , from , follow_of( cx , from , to , follow ) , std::slice::from_ref( to ) ) )
}

pub fn follow_answered( cx: &Cx , from: &Account , to: &Account , follow: &Follow , yes: bool ) -> Result<()> {
	if from.is_local() {
		return Ok( () );
	}
	telling( cx , to , |cx| {
		let answer = json!( {
			"id": once( cx , to , if yes { "accepts" } else { "rejects" } ),
			"type": if yes { "Accept" } else { "Reject" },
			"actor": account_uri( cx , to ),
			"object": follow_of( cx , from , to , follow ),
		} );
		send( cx , to , answer , std::slice::from_ref( from ) )
	} )
}

pub fn follow_undone( cx: &Cx , from: &Account , to: &Account , follow: &Follow ) -> Result<()> {
	if to.is_local() {
		return Ok( () );
	}
	telling( cx , from , |cx| {
		send( cx , from , undo( cx , from , follow_of( cx , from , to , follow ) ) , std::slice::from_ref( to ) )
	} )
}

pub fn blocked( cx: &Cx , from: &Account , to: &Account , on: bool ) -> Result<()> {
	if to.is_local() {
		return Ok( () );
	}
	telling( cx , from , |cx| {
		let block = json!( {
			"id": once( cx , from , "blocks" ),
			"type": "Block",
			"actor": account_uri( cx , from ),
			"object": account_uri( cx , to ),
		} );
		let block = if on { block } else { undo( cx , from , block ) };
		send( cx , from , block , std::slice::from_ref( to ) )
	} )
}

pub fn status_made( cx: &Cx , author: &Account , status: &Status ) -> Result<()> {
	telling( cx , author , |cx| {
		send( cx , author , objects::made( cx , author , status )? , &readers( cx , author , status )? )
	} )
}

pub fn status_changed( cx: &Cx , author: &Account , status: &Status ) -> Result<()> {
	telling( cx , author , |cx| {
		let note = objects::note( cx , author , status )?;
		let update = json!( {
			"id": once( cx , author , "updates" ),
			"type": "Update",
			"actor": account_uri( cx , author ),
			"to": note[ "to" ],
			"cc": note[ "cc" ],
			"object": note,
		} );
		send( cx , author , update , &holders( cx , author , status )? )
	} )
}

pub fn status_removed( cx: &Cx , author: &Account , status: &Status ) -> Result<()> {
	// Of a deleted account one message says that everything is gone.
	if author.gone {
		return Ok( () );
	}
	telling( cx , author , |cx| {
		let uri = status_uri( cx , author , status );
		if status.reblog_of.is_some() {
			let boost = objects::made( cx , author , status )?;
			return send( cx , author , undo( cx , author , boost ) , &readers( cx , author , status )? );
		}
		let delete = json!( {
			"id": format!( "{uri}#delete" ),
			"type": "Delete",
			"actor": account_uri( cx , author ),
			"to": [ PUBLIC ],
			"object": { "id": uri , "type": "Tombstone" },
		} );
		send( cx , author , delete , &holders( cx , author , status )? )
	} )
}

pub fn favourited( cx: &Cx , who: &Account , status: &Status , on: bool ) -> Result<()> {
	telling( cx , who , |cx| {
		let author = elsewhere( cx , [ status.account_id ] )?;
		let like = json!( {
			"id": once( cx , who , "likes" ),
			"type": "Like",
			"actor": account_uri( cx , who ),
			"object": uri_of( cx , status )?,
		} );
		send( cx , who , if on { like } else { undo( cx , who , like ) } , &author )
	} )
}

pub fn boosted( cx: &Cx , who: &Account , original: &Status , boost: &Status , on: bool ) -> Result<()> {
	telling( cx , who , |cx| {
		let activity = objects::made( cx , who , boost )?;
		let mut told = readers( cx , who , boost )?;
		told.extend( elsewhere( cx , [ original.account_id ] )? );
		send( cx , who , if on { activity } else { undo( cx , who , activity ) } , &told )
	} )
}

/// Each choice goes on its own, to the author alone.
pub fn voted( cx: &Cx , who: &Account , status: &Status , choices: &[ usize ] ) -> Result<()> {
	telling( cx , who , |cx| {
		let author = elsewhere( cx , [ status.account_id ] )?;
		let ( Some( first ) , Some( poll ) ) = ( author.first() , &status.poll ) else { return Ok( () ) };
		let ( me , them ) = ( account_uri( cx , who ) , account_uri( cx , first ) );
		for option in choices.iter().filter_map( |choice| poll.options.get( *choice ) ) {
			let id = once( cx , who , "votes" );
			let vote = json!( {
				"id": format!( "{id}/activity" ),
				"type": "Create",
				"actor": me,
				"to": them,
				"object": {
					"id": id,
					"type": "Note",
					"name": option.title,
					"attributedTo": me,
					"inReplyTo": uri_of( cx , status )?,
					"to": them,
				},
			} );
			send( cx , who , vote , &author )?;
		}
		Ok( () )
	} )
}

/// Sent by the server, so that nobody learns who reported them.
pub fn reported( cx: &Cx , target: &Account , report: &Report ) -> Result<()> {
	if !cx.env.federates() || target.is_local() {
		return Ok( () );
	}
	let actor = server_uri( cx );
	let mut about = vec![ account_uri( cx , target ) ];
	for id in &report.statuses {
		if let Some( status ) = statuses::get( cx.tx , *id )? {
			about.extend( uri_of( cx , &status )? );
		}
	}
	let flag = json!( {
		"id": format!( "{actor}#reports/{}" , report.id ),
		"type": "Flag",
		"actor": actor,
		"content": report.comment,
		"object": about,
	} );
	sender::queue( cx , keys::SERVER , &alone( flag ) , std::slice::from_ref( target ) )
}

#[cfg( test )]
mod tests {
	use super::super::sender::Delivery;
	use super::*;
	use crate::db::FED_QUEUE;
	use crate::federation::servers::{ self , Rule };
	use crate::models::social::Mode;
	use crate::models::social::test_support::Town;

	fn queue( town: &Town ) -> Vec<( String , String )> {
		town.write( |cx| {
			let rows = cx.tx.list::<Delivery>( FED_QUEUE )?;
			cx.tx.delete_where::<Delivery>( FED_QUEUE , |_| true )?;
			Ok( rows
				.into_iter()
				.map( |row| {
					let body: Value = serde_json::from_str( &row.body ).unwrap();
					( body[ "type" ].as_str().unwrap().to_string() , row.inbox )
				} )
				.collect() )
		} )
		.unwrap()
	}

	#[test]
	fn nothing_is_queued_unless_it_may_go() {
		let mut town = Town::new();
		let ann = town.person( "ann" );
		let far = town.stranger( "far" , "there.example" );
		town.write( |cx| graph::add_follow( cx , &far , &ann , graph::Wishes::default() , "" ).map( |_| () ) ).unwrap();
		town.post( &ann , "one" , Visibility::Public );
		assert!( queue( &town ).is_empty() , "federation is off" );

		town.env.mode = Mode::Allowlist;
		town.post( &ann , "two" , Visibility::Public );
		assert!( queue( &town ).is_empty() , "the server is not on the list" );

		town.write( |cx| servers::decide( cx , "there.example" , Rule::Allowed , "" ).map( |_| () ) ).unwrap();
		let status = town.post( &ann , "three" , Visibility::Private );
		town.post( &ann , "four" , Visibility::Direct );
		let inbox = "https://there.example/users/far/inbox".to_string();
		assert_eq!( queue( &town ) , [ ( "Create".to_string() , inbox.clone() ) ] );
		town.write( |cx| statuses::delete( cx , &ann , status.id ).map( |_| () ) ).unwrap();
		assert_eq!( queue( &town ) , [ ( "Delete".to_string() , inbox ) ] );
	}
}
