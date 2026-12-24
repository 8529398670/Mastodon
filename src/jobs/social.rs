//! What the social server does on its own: posts that were waiting, polls that
//! have ended, and what nobody needs any more.

use crate::app::App;
use crate::db::{ IDEMPOTENCY , Page , REPLIES , SCHEDULED , STATUSES , Tx };
use crate::errors::Result;
use crate::federation::{ self , outbox };
use crate::instances::Scope;
use crate::models::social::statuses::Mark;
use crate::models::social::{ Cx , Status , accounts , graph , media , notifications , oauth , polls , statuses , timelines };
use crate::routes::social::{ Scheduled , publish_due };
use crate::social;
use crate::time::Time;

use super::scopes::{ each , joined };

/// A repeated request is known for this long.
const REMEMBERED_HOURS: i64 = 24;
/// Posts of a deleted account removed in one transaction.
const AT_ONCE: usize = 200;

/// Every minute: what is due.
pub fn due( app: &App ) -> Result<String> {
	each( app , "social" , |scope| {
		if scope.is_control() {
			return Ok( String::new() );
		}
		let ( posted , ended ) =
			social::write( app , scope , "" , |cx| Ok( ( publish_due( cx )? , end_polls( cx )? ) ) )?;
		Ok( if posted + ended == 0 {
			String::new()
		} else {
			format!( "published {posted} posts, closed {ended} polls" )
		} )
	} )
	.into_result( joined )
}

/// Tells the author and everyone who voted that a poll is over.
fn end_polls( cx: &Cx ) -> Result<usize> {
	let mut done = 0;
	for ( key , at ) in cx.tx.entries_from::<Time>( SCHEDULED , &0_u64.to_be_bytes() )? {
		if !at.is_past() {
			continue;
		}
		cx.tx.delete( SCHEDULED , &key )?;
		let Some( id ) = key.get( 8..16 ).and_then( |id| id.try_into().ok() ).map( u64::from_be_bytes ) else {
			continue;
		};
		let Some( status ) = statuses::get( cx.tx , id )?.filter( |status| status.poll.is_some() ) else {
			continue;
		};
		let author = accounts::require( cx.tx , status.account_id )?;
		// Other servers hear how it ended.
		if author.is_local() {
			outbox::status_changed( cx , &author , &status )?;
		}
		let mut told = polls::voter_ids( cx.tx , id )?;
		told.push( author.id );
		told.sort_unstable();
		told.dedup();
		for id in told {
			if let Some( reader ) = accounts::get( cx.tx , id )?.filter( accounts::Account::is_local ) {
				notifications::tell( cx , &reader , notifications::Kind::Poll , &author , Some( status.id ) )?;
			}
		}
		done += 1;
	}
	Ok( done )
}

/// Every hour: what nobody needs any more.
pub fn sweep( app: &App ) -> Result<String> {
	let cache = app.config().federation.media_cache_mb.max( 0 ) as u64 * 1024 * 1024;
	each( app , "social-sweep" , |scope| {
		if scope.is_control() {
			return Ok( String::new() );
		}
		let gone = remove_orphans( app , scope )?;
		let old = scope.store.write( |tx| {
			Ok( oauth::purge( tx )? + timelines::trim( tx )? + notifications::trim( tx )? + forget_requests( tx )? + federation::purge( tx )? )
		} )?;
		let days = app.config().federation.keep_remote_days;
		let stale = forget_remote( app , scope , days )?;
		let files = media::sweep( &scope.store , &social::dirs( scope ) , cache )?;
		Ok( if gone + old + stale + files == 0 {
			String::new()
		} else {
			format!( "removed {gone} accounts, {stale} posts from elsewhere, {old} old records, {files} files" )
		} )
	} )
	.into_result( joined )
}

fn forget_requests( tx: &Tx ) -> Result<usize> {
	tx.delete_where::<( u64 , Time )>( IDEMPOTENCY , |( _ , at )| {
		at.plus_seconds( REMEMBERED_HOURS * 3600 ).is_past()
	} )
}

/// Removes posts from other servers that are older than this many days and that
/// nobody here has anything to do with.
fn forget_remote( app: &App , scope: &Scope , days: i64 ) -> Result<usize> {
	let until = Time::now().plus_days( -days ).unix_millis().max( 0 ) as u64;
	let mut page = Page { min_id: Some( 0 ) , limit: AT_ONCE , ..Page::default() };
	let mut done = 0;
	loop {
		// A page read from its oldest end still has its newest first.
		let rows = scope.store.read( |tx| tx.page::<Status>( STATUSES , b"" , &page ) )?;
		let Some( ( newest , _ ) ) = rows.first() else { return Ok( done ) };
		page.min_id = Some( *newest );
		let is_last = newest >> 16 >= until;
		let old: Vec<u64> = rows
			.iter()
			.filter( |( id , status )| id >> 16 < until && !status.uri.is_empty() )
			.map( |( id , _ )| *id )
			.collect();
		if !old.is_empty() {
			done += social::write( app , scope , "" , |cx| {
				let mut gone = 0;
				for id in old {
					if let Some( status ) = statuses::get( cx.tx , id )?
						&& !is_wanted( cx , &status )?
					{
						statuses::remove( cx , &status )?;
						gone += 1;
					}
				}
				Ok( gone )
			} )?;
		}
		if is_last {
			return Ok( done );
		}
	}
}

/// Whether someone here is named in a post, answered it, marked it, or is
/// answered by it.
fn is_wanted( cx: &Cx , status: &Status ) -> Result<bool> {
	let is_here = |id: u64| -> Result<bool> {
		Ok( accounts::get( cx.tx , id )?.is_some_and( |account| account.is_local() ) )
	};
	let mut people = status.mentions.clone();
	people.extend( status.in_reply_to_account );
	for mark in [ Mark::Favourite , Mark::Bookmark , Mark::Reblog , Mark::Mute ] {
		people.extend( statuses::marked_by( cx.tx , mark , status.id )?.into_iter().map( |( _ , who )| who ) );
	}
	for key in cx.tx.keys_from( REPLIES , &status.id.to_be_bytes() )? {
		people.extend( statuses::get( cx.tx , graph::second( &key ) )?.map( |reply| reply.account_id ) );
	}
	for id in people {
		if is_here( id )? {
			return Ok( true );
		}
	}
	Ok( false )
}

/// Removes what a deleted account posted, a part at a time so nobody waits
/// long for the database. Its name stays taken: other servers may remember it.
fn remove_orphans( app: &App , scope: &Scope ) -> Result<usize> {
	let orphans = scope.store.read( accounts::orphans )?;
	let mut done = 0;
	for account in orphans {
		loop {
			let is_done = social::write( app , scope , "" , |cx| {
				let ids = statuses::ids_of( cx.tx , account.id , AT_ONCE )?;
				for id in &ids {
					if account.is_local() {
						statuses::delete( cx , &account , *id )?;
					} else if let Some( status ) = statuses::get( cx.tx , *id )? {
						statuses::remove( cx , &status )?;
					}
				}
				if ids.len() < AT_ONCE {
					outbox::account_removed( cx , &account )?;
					graph::forget_account( cx , &account )?;
					forget_waiting( cx , account.id )?;
					accounts::bury( cx.tx , account.id )?;
					return Ok( true );
				}
				Ok( false )
			} )?;
			if is_done {
				break;
			}
		}
		done += 1;
	}
	Ok( done )
}

fn forget_waiting( cx: &Cx , account: u64 ) -> Result<()> {
	notifications::clear( cx.tx , account )?;
	for ( key , row ) in cx.tx.entries_from::<Scheduled>( SCHEDULED , &account.to_be_bytes() )? {
		for id in &row.draft.media {
			media::detach( cx.tx , *id )?;
		}
		cx.tx.delete( SCHEDULED , &key )?;
	}
	Ok( () )
}
