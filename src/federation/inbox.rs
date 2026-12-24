//! What other servers tell this one. Nothing in an activity is believed but
//! what its signer may say: things about themselves, and about what is theirs.
//! Anything passed on by a third party is asked for where it came from.

use serde_json::Value;

use super::client::Remote;
use super::signature::Request;
use super::{ actors , id_of , is_a , many , note_deleted , notes , objects , outbox , seen_before , servers , text_of };
use crate::errors::{ Result , as_refusal , invalid , refuse };
use crate::models::social::reports::{ self , Report };
use crate::models::social::visibility::{ Viewer , can_see };
use crate::models::social::{ Account , Cx , Status , accounts , graph , polls , statuses };
use crate::social;
use crate::time::Time;

/// A server's record is written at most this often for hearing from it.
const HEARD_SECONDS: i64 = 3600;

fn write<R>( remote: &Remote , work: impl FnOnce( &Cx ) -> Result<R> ) -> Result<R> {
	social::write( remote.app , remote.scope , "" , work )
}

fn read<R>( remote: &Remote , work: impl FnOnce( &Cx ) -> Result<R> ) -> Result<R> {
	social::read( remote.app , remote.scope , "" , work )
}

/// Takes one activity in.
pub fn receive( remote: &Remote , request: &Request ) -> Result<()> {
	let activity: Value = serde_json::from_slice( request.body )
		.ok()
		.filter( Value::is_object )
		.ok_or_else( || invalid( "that is not an activity" ) )?;
	let actor = activity.get( "actor" ).and_then( id_of ).ok_or_else( || invalid( "the activity has no actor" ) )?;
	let object = activity.get( "object" ).and_then( id_of ).unwrap_or_default();

	// A deleted account's key is gone with it. Of someone never heard of there
	// is nothing to delete.
	let is_unknown = |address| remote.scope.store.read( |tx| Ok( accounts::by_uri( tx , address )?.is_none() ) );
	if is_a( &activity , &[ "Delete" ] ) && actor == object && is_unknown( actor )? {
		return Ok( () );
	}
	let signer = actors::signer( remote , request )?;
	if signer.uri != actor {
		return passed_on( remote , &activity );
	}
	let id = match activity.get( "id" ).and_then( id_of ) {
		Some( id ) if remote.host( id ) == remote.host( actor ) => id.to_string(),
		Some( _ ) => return Err( refuse( 403 , "the activity is not its actor's" ).into() ),
		None => crate::encryption::sha256_hex( request.body ),
	};
	let has_seen = remote.scope.store.read( |tx| super::has_seen( tx , &id ) )?;
	if has_seen {
		return Ok( () );
	}
	take( remote , &signer , &activity )?;
	remote.scope.store.write( |tx| {
		seen_before( tx , &id )?;
		let known = servers::get( tx , &signer.domain )?;
		let is_recent = known.is_some_and( |server| {
			server.failing_since.is_none()
				&& server.last_heard_at.is_some_and( |at| Time::now().seconds_since( at ) < HEARD_SECONDS )
		} );
		if !is_recent {
			servers::change( tx , &signer.domain , |server| {
				server.last_heard_at = Some( Time::now() );
				// It is up again: what waits for it can go.
				server.failing_since = None;
				server.retry_at = None;
				server.failures = 0;
			} )?;
		}
		Ok( () )
	} )
}

fn take( remote: &Remote , signer: &Account , activity: &Value ) -> Result<()> {
	let Some( object ) = activity.get( "object" ) else { return Ok( () ) };
	match text_of( activity , "type" ) {
		"Create" => create( remote , signer , object ),
		"Update" => update( remote , signer , object ),
		"Delete" => delete( remote , signer , object ),
		"Follow" => follow( remote , signer , activity , object ),
		"Accept" => answer( remote , signer , object , true ),
		"Reject" => answer( remote , signer , object , false ),
		"Undo" => undo( remote , signer , object ),
		"Like" => write( remote , |cx| {
			if let Some( status ) = open_to( cx , signer , object )?
				&& status.uri.is_empty()
			{
				statuses::add_favourite( cx , signer , &status )?;
			}
			Ok( () )
		} ),
		"Announce" => announce( remote , signer , activity , object ),
		"Block" => write( remote , |cx| match id_of( object ) {
			Some( address ) => match objects::local_account( cx , address )? {
				Some( target ) => graph::block( cx , signer , &target ),
				None => Ok( () ),
			},
			None => Ok( () ),
		} ),
		"Flag" => flag( remote , signer , activity , object ),
		// Nothing here has a use for it.
		_ => Ok( () ),
	}
}

/// The post an activity is about, if whoever sent it may see it.
fn open_to( cx: &Cx , who: &Account , object: &Value ) -> Result<Option<Status>> {
	let Some( address ) = id_of( object ) else { return Ok( None ) };
	let Some( status ) = objects::status_at( cx , address )?.filter( |status| status.reblog_of.is_none() ) else {
		return Ok( None );
	};
	Ok( can_see( cx.tx , Viewer::Account( who.id ) , &status )?.then_some( status ) )
}

fn create( remote: &Remote , signer: &Account , object: &Value ) -> Result<()> {
	let fetched;
	let object = if object.is_string() {
		fetched = remote.object( id_of( object ).unwrap_or_default() )?;
		&fetched
	} else {
		object
	};
	if many( object.get( "attributedTo" ) ).into_iter().filter_map( id_of ).all( |author| author != signer.uri ) {
		return Err( refuse( 403 , "the post is not its sender's" ).into() );
	}
	if vote( remote , signer , object )? {
		return Ok( () );
	}
	if notes::TYPES.contains( &text_of( object , "type" ) )
		&& read( remote , |cx| notes::concerns_us( cx , Some( signer ) , object ) )?
	{
		unless_refused( notes::take( remote , object , notes::THREAD ).map( |_| () ) )?;
	}
	Ok( () )
}

/// What cannot be used here is not worth sending again.
fn unless_refused( done: Result<()> ) -> Result<()> {
	match done {
		Err( err ) if as_refusal( &err ).is_some_and( |refusal| refusal.status < 500 ) => Ok( () ),
		other => other,
	}
}

/// A vote is a post with a name and no text, answering a poll. Answers whether
/// this was one.
fn vote( remote: &Remote , signer: &Account , object: &Value ) -> Result<bool> {
	let ( title , parent ) = ( text_of( object , "name" ) , object.get( "inReplyTo" ).and_then( id_of ) );
	let has_text = object.get( "content" ).and_then( Value::as_str ).is_some_and( |text| !text.is_empty() );
	let Some( parent ) = parent.filter( |_| !title.is_empty() && !has_text ) else { return Ok( false ) };
	write( remote , |cx| {
		let Some( poll ) = objects::status_at( cx , parent )?.filter( |status| status.poll.is_some() ) else {
			return Ok( false );
		};
		if poll.uri.is_empty()
			&& poll.account_id != signer.id
			&& can_see( cx.tx , Viewer::Account( signer.id ) , &poll )?
		{
			polls::vote_one( cx , signer.id , &poll , title )?;
		}
		Ok( true )
	} )
}

fn update( remote: &Remote , signer: &Account , object: &Value ) -> Result<()> {
	let Some( address ) = id_of( object ) else { return Ok( () ) };
	if address == signer.uri {
		let fetched;
		let own = if object.is_string() {
			fetched = remote.object( address )?;
			&fetched
		} else {
			object
		};
		return unless_refused( actors::keep( remote , own ).map( |_| () ) );
	}
	if object.is_string() {
		return unless_refused( notes::change( remote , signer , &remote.object( address )? ) );
	}
	unless_refused( notes::change( remote , signer , object ) )
}

fn delete( remote: &Remote , signer: &Account , object: &Value ) -> Result<()> {
	let Some( address ) = id_of( object ) else { return Ok( () ) };
	if remote.host( address ) != remote.host( &signer.uri ) {
		return Err( refuse( 403 , "that is not theirs to delete" ).into() );
	}
	write( remote , |cx| {
		if address == signer.uri {
			// The hourly job takes their posts away.
			accounts::update( cx.tx , signer.id , |account| {
				account.gone = true;
				Ok( () )
			} )?;
			return Ok( () );
		}
		match statuses::by_uri( cx.tx , address )? {
			Some( status ) if status.account_id != signer.id => {
				Err( refuse( 403 , "that is not theirs to delete" ).into() )
			}
			Some( status ) => {
				note_deleted( cx.tx , address )?;
				statuses::remove( cx , &status )
			}
			// It may still be on its way here.
			None => note_deleted( cx.tx , address ),
		}
	} )
}

fn follow( remote: &Remote , signer: &Account , activity: &Value , object: &Value ) -> Result<()> {
	let uri = activity.get( "id" ).and_then( id_of ).unwrap_or_default();
	write( remote , |cx| {
		let Some( address ) = id_of( object ) else { return Ok( () ) };
		let Some( target ) = objects::local_account( cx , address )?.filter( Account::is_shown ) else {
			return Ok( () );
		};
		let asked = graph::Follow { uri: uri.to_string() , ..graph::Follow::default() };
		if graph::blocks( cx.tx , target.id , signer.id )? || graph::blocks_domain( cx.tx , target.id , signer )? {
			return outbox::follow_answered( cx , signer , &target , &asked , false );
		}
		if graph::follows( cx.tx , signer.id , target.id )? {
			// They may have missed the answer.
			return outbox::follow_answered( cx , signer , &target , &asked , true );
		}
		if target.locked {
			if graph::request_of( cx.tx , signer.id , target.id )?.is_none() {
				graph::ask( cx , signer , &target , graph::Wishes::default() , uri )?;
			}
			return Ok( () );
		}
		graph::add_follow( cx , signer , &target , graph::Wishes::default() , uri )?;
		outbox::follow_answered( cx , signer , &target , &asked , true )
	} )
}

/// An answer to a follow from here.
fn answer( remote: &Remote , signer: &Account , object: &Value , yes: bool ) -> Result<()> {
	let follower = object.get( "actor" ).and_then( id_of ).or_else( || id_of( object ) ).unwrap_or_default();
	let follower = follower.split( '#' ).next().unwrap_or_default();
	let about = object.get( "object" ).and_then( id_of );
	if about.is_some_and( |about| about != signer.uri ) {
		return Ok( () );
	}
	write( remote , |cx| {
		if let Some( follower ) = objects::local_account( cx , follower )? {
			if yes {
				graph::accept( cx , &follower , signer )?;
			} else {
				graph::reject( cx , &follower , signer )?;
			}
		}
		Ok( () )
	} )
}

fn undo( remote: &Remote , signer: &Account , object: &Value ) -> Result<()> {
	if object.get( "actor" ).and_then( id_of ).is_some_and( |actor| actor != signer.uri ) {
		return Err( refuse( 403 , "that is not theirs to take back" ).into() );
	}
	let about = object.get( "object" ).and_then( id_of );
	write( remote , |cx| {
		match ( text_of( object , "type" ) , about ) {
			( "Follow" , Some( about ) ) => {
				if let Some( target ) = objects::local_account( cx , about )? {
					graph::drop_follow( cx , signer , &target )?;
				}
			}
			( "Block" , Some( about ) ) => {
				if let Some( target ) = objects::local_account( cx , about )? {
					graph::unblock( cx , signer , &target )?;
				}
			}
			( "Like" , Some( about ) ) => {
				if let Some( status ) = objects::status_at( cx , about )? {
					statuses::drop_favourite( cx , signer , &status )?;
				}
			}
			_ => {
				let mut boost = match id_of( object ) {
					Some( address ) => statuses::by_uri( cx.tx , address )?,
					None => None,
				};
				if boost.is_none()
					&& let Some( about ) = about
					&& let Some( original ) = objects::status_at( cx , about )?
					&& let Some( id ) = statuses::boost_of( cx.tx , signer.id , original.id )?
				{
					boost = statuses::get( cx.tx , id )?;
				}
				if let Some( boost ) =
					boost.filter( |boost| boost.account_id == signer.id && boost.reblog_of.is_some() )
				{
					statuses::remove( cx , &boost )?;
				}
			}
		}
		Ok( () )
	} )
}

fn announce( remote: &Remote , signer: &Account , activity: &Value , object: &Value ) -> Result<()> {
	let ( Some( uri ) , Some( address ) ) = ( activity.get( "id" ).and_then( id_of ) , id_of( object ) ) else {
		return Ok( () );
	};
	let has_reader = remote.scope.store.read( |tx| Ok( !graph::follower_ids( tx , signer.id )?.is_empty() ) )?;
	if !remote.is_here( address ) && !has_reader {
		return Ok( () );
	}
	// One from a server that this one does not talk to is not shown.
	let Ok( original ) = notes::fetch( remote , address , 0 ) else { return Ok( () ) };
	write( remote , |cx| {
		let Some( original ) = statuses::get( cx.tx , original.id )? else { return Ok( () ) };
		let is_own_private = original.account_id == signer.id
			&& original.visibility == crate::models::social::Visibility::Private;
		let may_boost = ( original.is_open() || is_own_private )
			&& original.reblog_of.is_none()
			&& can_see( cx.tx , Viewer::Account( signer.id ) , &original )?;
		if !may_boost
			|| statuses::boost_of( cx.tx , signer.id , original.id )?.is_some()
			|| super::was_deleted( cx.tx , uri )?
		{
			return Ok( () );
		}
		let made = actors::published( activity );
		let boost = Status {
			id: notes::free_id( cx , made )?,
			account_id: signer.id,
			created_at: Some( made ),
			visibility: notes::visibility_of( activity , signer ).max( original.visibility ),
			reblog_of: Some( original.id ),
			uri: uri.to_string(),
			..Status::default()
		};
		statuses::add_reblog( cx , signer , &original , &boost )
	} )
}

fn flag( remote: &Remote , signer: &Account , activity: &Value , object: &Value ) -> Result<()> {
	write( remote , |cx| {
		let ( mut target , mut posts ) = ( None , Vec::new() );
		for address in many( Some( object ) ).into_iter().filter_map( id_of ).take( 100 ) {
			if let Some( account ) = objects::local_account( cx , address )? {
				target = target.or( Some( account.id ) );
			} else if let Some( status ) = objects::status_at( cx , address )?.filter( |status| status.uri.is_empty() ) {
				posts.push( status );
			}
		}
		let Some( target ) = target.or_else( || posts.first().map( |status| status.account_id ) ) else {
			return Ok( () );
		};
		reports::create( cx , signer , Report {
			target,
			statuses: posts.iter().map( |status| status.id ).collect(),
			comment: text_of( activity , "content" ).chars().take( 1000 ).collect(),
			..Report::default()
		} )?;
		Ok( () )
	} )
}

/// An activity its sender did not make: a server passes on the answers to its
/// people's posts. What it says is only a hint to ask the server it is from.
fn passed_on( remote: &Remote , activity: &Value ) -> Result<()> {
	let Some( address ) = activity.get( "object" ).and_then( id_of ) else { return Ok( () ) };
	if remote.check( address ).is_err() {
		return Ok( () );
	}
	let known = remote.scope.store.read( |tx| statuses::by_uri( tx , address ) )?;
	match ( text_of( activity , "type" ) , known ) {
		( "Create" , None ) => {
			let object = remote.object( address )?;
			if read( remote , |cx| notes::concerns_us( cx , None , &object ) )? {
				unless_refused( notes::take( remote , &object , notes::THREAD ).map( |_| () ) )?;
			}
		}
		( "Update" , Some( known ) ) => {
			let author = remote.scope.store.read( |tx| accounts::require( tx , known.account_id ) )?;
			unless_refused( notes::change( remote , &author , &remote.object( address )? ) )?;
		}
		( "Delete" , Some( known ) ) => {
			let is_gone = match remote.object( address ) {
				Ok( object ) => is_a( &object , &[ "Tombstone" ] ),
				Err( err ) => as_refusal( &err ).is_some_and( |refusal| refusal.status == 404 ),
			};
			if is_gone {
				write( remote , |cx| {
					note_deleted( cx.tx , address )?;
					match statuses::get( cx.tx , known.id )? {
						Some( status ) => statuses::remove( cx , &status ),
						None => Ok( () ),
					}
				} )?;
			}
		}
		_ => {}
	}
	Ok( () )
}
