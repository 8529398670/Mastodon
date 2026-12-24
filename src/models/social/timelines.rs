//! Timelines. Each is an index written when a post arrives, so reading one
//! never looks at every post. What a reader has hidden since is left out when
//! it is read.

use std::collections::HashSet;

use super::accounts::{ self , Account };
use super::graph::{ self , Follow };
use super::lists::{ self , Replies };
use super::notifications::{ self , Kind };
use super::statuses::{ self , Mark , Status , Visibility };
use super::visibility::{ Viewer , can_see };
use super::{ Cx , Stream , What , fill };
use crate::db::{
	ACCOUNT_STATUSES , HOME , LIST_STATUSES , MARKED , PUBLIC_ALL , PUBLIC_LOCAL , Page , TAG_FOLLOWERS,
	TAG_FOLLOWS , TAG_STATUSES , Tx , pair,
};
use crate::errors::Result;

/// Posts put in a home timeline when someone new is followed.
const BACKFILL: usize = 20;
/// A boost of something this near the top of a timeline is not shown again.
const RECENT: usize = 40;
/// Posts a home or list timeline keeps.
pub const KEPT: usize = 800;

/// What an entry says: who posted it, and the post it boosts.
type Entry = ( u64 , Option<u64> );

fn entry( status: &Status ) -> Entry {
	( status.account_id , status.reblog_of )
}

/// A post if this reader may see it and has not hidden its people.
fn readable( tx: &Tx , viewer: Viewer , id: u64 ) -> Result<Option<Status>> {
	let Some( status ) = statuses::get( tx , id )? else { return Ok( None ) };
	if !can_see( tx , viewer , &status )? {
		return Ok( None );
	}
	if let Some( reader ) = viewer.id() {
		let mut people = vec![ status.account_id ];
		if let Some( original ) = status.reblog_of
			&& let Some( original ) = statuses::get( tx , original )?
		{
			people.push( original.account_id );
		}
		for person in people {
			if let Some( person ) = accounts::get( tx , person )?
				&& graph::hides( tx , reader , &person )?
			{
				return Ok( None );
			}
		}
	}
	Ok( Some( status ) )
}

pub fn home( cx: &Cx , reader: u64 , page: &Page ) -> Result<Vec<Status>> {
	fill( cx.tx , HOME , &reader.to_be_bytes() , page , |id , _: Entry| {
		readable( cx.tx , Viewer::Account( reader ) , id )
	} )
}

pub fn list( cx: &Cx , owner: u64 , list: u64 , page: &Page ) -> Result<Vec<Status>> {
	lists::get( cx.tx , owner , list )?;
	fill( cx.tx , LIST_STATUSES , &list.to_be_bytes() , page , |id , _: Entry| {
		readable( cx.tx , Viewer::Account( owner ) , id )
	} )
}

pub fn public(
	cx: &Cx,
	viewer: Viewer,
	local: bool,
	only_media: bool,
	page: &Page,
) -> Result<Vec<Status>> {
	let bucket = if local { PUBLIC_LOCAL } else { PUBLIC_ALL };
	fill( cx.tx , bucket , b"" , page , |id , _: Entry| {
		Ok( readable( cx.tx , viewer , id )?.filter( |status| !only_media || !status.media.is_empty() ) )
	} )
}

pub fn tag(
	cx: &Cx,
	viewer: Viewer,
	name: &str,
	local: bool,
	only_media: bool,
	page: &Page,
) -> Result<Vec<Status>> {
	let Some( tag ) = statuses::tag( cx.tx , name )? else { return Ok( Vec::new() ) };
	fill( cx.tx , TAG_STATUSES , &tag.id.to_be_bytes() , page , |id , _: u64| {
		let Some( status ) = readable( cx.tx , viewer , id )? else { return Ok( None ) };
		if ( only_media && status.media.is_empty() ) || ( local && !status.uri.is_empty() ) {
			return Ok( None );
		}
		Ok( Some( status ) )
	} )
}

/// Which of someone's posts to show on their profile.
#[derive( Debug , Clone , Default )]
pub struct Wanted {
	pub only_media: bool,
	pub no_replies: bool,
	pub no_reblogs: bool,
	pub tagged: String,
}

/// Someone's own posts. Whoever asks for them sees them, muted or not.
pub fn account(
	cx: &Cx,
	viewer: Viewer,
	author: u64,
	wanted: &Wanted,
	page: &Page,
) -> Result<Vec<Status>> {
	let tagged = wanted.tagged.to_lowercase();
	fill( cx.tx , ACCOUNT_STATUSES , &author.to_be_bytes() , page , |id , reblog_of: Option<u64>| {
		if wanted.no_reblogs && reblog_of.is_some() {
			return Ok( None );
		}
		let Some( status ) = statuses::get( cx.tx , id )? else { return Ok( None ) };
		let answers_other = status.in_reply_to.is_some() && status.in_reply_to_account != Some( author );
		if ( wanted.only_media && status.media.is_empty() )
			|| ( wanted.no_replies && answers_other )
			|| ( !tagged.is_empty() && !status.tags.iter().any( |tag| tag.to_lowercase() == tagged ) )
		{
			return Ok( None );
		}
		Ok( can_see( cx.tx , viewer , &status )?.then_some( status ) )
	} )
}

/// What someone favourited or bookmarked, by when they did: the mark's id and
/// the post.
pub fn marked( cx: &Cx , who: u64 , mark: Mark , page: &Page ) -> Result<Vec<( u64 , Status )>> {
	fill( cx.tx , MARKED , &statuses::mark_prefix( mark , who ) , page , |id , status: u64| {
		let Some( status ) = statuses::get( cx.tx , status )? else { return Ok( None ) };
		Ok( can_see( cx.tx , Viewer::Account( who ) , &status )?.then_some( ( id , status ) ) )
	} )
}

/// Whether a post by someone they follow belongs in a reader's home.
fn belongs( tx: &Tx , reader: u64 , follow: &Follow , author: &Account , status: &Status ) -> Result<bool> {
	if status.visibility == Visibility::Direct || graph::hides( tx , reader , author )? {
		return Ok( false );
	}
	if let Some( original ) = status.reblog_of {
		if !follow.reblogs {
			return Ok( false );
		}
		let Some( original ) = statuses::get( tx , original )? else { return Ok( false ) };
		let Some( person ) = accounts::get( tx , original.account_id )? else { return Ok( false ) };
		if graph::hides( tx , reader , &person )? {
			return Ok( false );
		}
		let recent = Page { limit: RECENT , ..Page::default() };
		let rows = tx.page::<Entry>( HOME , &reader.to_be_bytes() , &recent )?;
		return Ok( !rows
			.iter()
			.any( |( id , ( _ , reblog_of ) )| *id == original.id || *reblog_of == Some( original.id ) ) );
	}
	if !follow.languages.is_empty()
		&& !status.language.is_empty()
		&& !follow.languages.contains( &status.language )
	{
		return Ok( false );
	}
	match status.in_reply_to_account {
		Some( other ) if other != author.id && other != reader => graph::follows( tx , reader , other ),
		_ => Ok( true ),
	}
}

/// Whether a list shows a post by someone on it.
fn listed( tx: &Tx , list: &lists::List , author: u64 , status: &Status ) -> Result<bool> {
	if status.visibility == Visibility::Direct {
		return Ok( false );
	}
	let Some( other ) = status.in_reply_to_account.filter( |other| *other != author ) else {
		return Ok( true );
	};
	match list.replies_policy {
		Replies::None => Ok( false ),
		Replies::Followed => Ok( other == list.account_id || graph::follows( tx , list.account_id , other )? ),
		Replies::List => Ok( other == list.account_id || lists::has_member( tx , list.id , other )? ),
	}
}

fn tag_ids( tx: &Tx , status: &Status ) -> Result<Vec<u64>> {
	let mut ids = Vec::new();
	for tag in &status.tags {
		ids.extend( statuses::tag( tx , tag )?.map( |tag| tag.id ) );
	}
	Ok( ids )
}

/// The people here who follow a tag of a public post.
fn tag_readers( tx: &Tx , status: &Status ) -> Result<Vec<u64>> {
	let mut readers = Vec::new();
	if status.visibility == Visibility::Public && status.reblog_of.is_none() {
		for tag in tag_ids( tx , status )? {
			let keys = tx.keys_from( TAG_FOLLOWERS , &tag.to_be_bytes() )?;
			readers.extend( keys.iter().map( |key| graph::second( key ) ) );
		}
	}
	Ok( readers )
}

/// Whether it goes in the public timelines: an open post that answers nobody
/// else, by someone who is not left out of them.
fn is_public( author: &Account , status: &Status ) -> bool {
	status.visibility == Visibility::Public
		&& status.reblog_of.is_none()
		&& author.silenced_at.is_none()
		&& ( status.in_reply_to.is_none() || status.in_reply_to_account == Some( author.id ) )
}

fn public_streams( author: &Account , status: &Status ) -> Vec<Stream> {
	let mut streams = Vec::new();
	if is_public( author , status ) {
		streams.push( Stream::All );
		if author.is_local() {
			streams.push( Stream::Local );
		}
	}
	if status.visibility == Visibility::Public && status.reblog_of.is_none() {
		for tag in &status.tags {
			streams.push( Stream::Tag( tag.to_lowercase() ) );
			if author.is_local() {
				streams.push( Stream::LocalTag( tag.to_lowercase() ) );
			}
		}
	}
	streams
}

/// Puts a post in every timeline it belongs in, and tells whoever has one
/// open. `is_news` notifies the followers who asked to hear of new posts.
pub fn spread( cx: &Cx , author: &Account , status: &Status , is_news: bool ) -> Result<()> {
	let tx = cx.tx;
	let row = entry( status );
	let mut homes = HashSet::new();
	if author.is_local() {
		homes.insert( author.id );
	}
	let on_lists = lists::holding( tx , author.id )?;
	let mut streams = Vec::new();
	for list in &on_lists {
		if listed( tx , list , author.id , status )? {
			tx.put( LIST_STATUSES , pair( list.id , status.id ) , &row )?;
			streams.push( Stream::List( list.id ) );
		}
	}
	let apart: HashSet<u64> =
		on_lists.iter().filter( |list| list.exclusive ).map( |list| list.account_id ).collect();
	for reader in graph::follower_ids( tx , author.id )? {
		let Some( account ) = accounts::get( tx , reader )?.filter( Account::is_local ) else { continue };
		let Some( follow ) = graph::follow_of( tx , reader , author.id )? else { continue };
		if !belongs( tx , reader , &follow , author , status )? {
			continue;
		}
		if !apart.contains( &reader ) {
			homes.insert( reader );
		}
		if is_news && follow.notify && status.reblog_of.is_none() && !status.mentions.contains( &reader ) {
			notifications::tell( cx , &account , Kind::Status , author , Some( status.id ) )?;
		}
	}
	for reader in tag_readers( tx , status )? {
		if !graph::hides( tx , reader , author )? {
			homes.insert( reader );
		}
	}
	for reader in homes {
		tx.put( HOME , pair( reader , status.id ) , &row )?;
		streams.push( Stream::User( reader ) );
	}
	if is_public( author , status ) {
		tx.put( PUBLIC_ALL , status.id , &row )?;
		if author.is_local() {
			tx.put( PUBLIC_LOCAL , status.id , &row )?;
		}
	}
	streams.extend( public_streams( author , status ) );
	cx.fx.tell( What::New( status.id ) , streams );
	Ok( () )
}

/// Everyone whose home a post may be in.
fn home_readers( tx: &Tx , status: &Status ) -> Result<HashSet<u64>> {
	let mut readers: HashSet<u64> = graph::follower_ids( tx , status.account_id )?.into_iter().collect();
	readers.insert( status.account_id );
	readers.extend( tag_readers( tx , status )? );
	Ok( readers )
}

/// The streams a post is in now.
pub fn streams_of( cx: &Cx , author: &Account , status: &Status ) -> Result<Vec<Stream>> {
	let mut streams = public_streams( author , status );
	for reader in home_readers( cx.tx , status )? {
		if cx.tx.has( HOME , pair( reader , status.id ) )? {
			streams.push( Stream::User( reader ) );
		}
	}
	for list in lists::holding( cx.tx , author.id )? {
		if cx.tx.has( LIST_STATUSES , pair( list.id , status.id ) )? {
			streams.push( Stream::List( list.id ) );
		}
	}
	Ok( streams )
}

/// Takes a post out of every timeline.
pub fn withdraw( tx: &Tx , status: &Status ) -> Result<()> {
	for reader in home_readers( tx , status )? {
		tx.delete( HOME , pair( reader , status.id ) )?;
	}
	for list in lists::holding( tx , status.account_id )? {
		tx.delete( LIST_STATUSES , pair( list.id , status.id ) )?;
	}
	tx.delete( PUBLIC_ALL , status.id )?;
	tx.delete( PUBLIC_LOCAL , status.id )?;
	Ok( () )
}

fn latest( tx: &Tx , author: u64 ) -> Result<Vec<Status>> {
	let page = Page { limit: BACKFILL , ..Page::default() };
	let mut found = Vec::new();
	for ( id , _ ) in tx.page::<Option<u64>>( ACCOUNT_STATUSES , &author.to_be_bytes() , &page )? {
		found.extend( statuses::get( tx , id )? );
	}
	Ok( found )
}

/// Puts the latest posts of someone in the home of a new follower.
pub fn merge_into_home( cx: &Cx , reader: u64 , author: u64 ) -> Result<()> {
	let author = accounts::require( cx.tx , author )?;
	let Some( follow ) = graph::follow_of( cx.tx , reader , author.id )? else { return Ok( () ) };
	for status in latest( cx.tx , author.id )? {
		if belongs( cx.tx , reader , &follow , &author , &status )?
			&& can_see( cx.tx , Viewer::Account( reader ) , &status )?
		{
			cx.tx.put( HOME , pair( reader , status.id ) , &entry( &status ) )?;
		}
	}
	Ok( () )
}

pub fn merge_into_list( cx: &Cx , list: u64 , author: u64 ) -> Result<()> {
	let Some( list ) = lists::holding( cx.tx , author )?.into_iter().find( |own| own.id == list ) else {
		return Ok( () );
	};
	for status in latest( cx.tx , author )? {
		if listed( cx.tx , &list , author , &status )? {
			cx.tx.put( LIST_STATUSES , pair( list.id , status.id ) , &entry( &status ) )?;
		}
	}
	Ok( () )
}

pub fn clear_from_home( tx: &Tx , reader: u64 , author: u64 ) -> Result<()> {
	clear( tx , HOME , reader , author )
}

pub fn clear_from_list( tx: &Tx , list: u64 , author: u64 ) -> Result<()> {
	clear( tx , LIST_STATUSES , list , author )
}

fn clear( tx: &Tx , bucket: crate::db::Bucket , first: u64 , author: u64 ) -> Result<()> {
	for ( key , ( own , _ ) ) in tx.entries_from::<Entry>( bucket , &first.to_be_bytes() )? {
		if own == author {
			tx.delete( bucket , key )?;
		}
	}
	Ok( () )
}

/// Drops the oldest entries of timelines that have grown long. Nothing is
/// lost: the posts stay where they are.
pub fn trim( tx: &Tx ) -> Result<usize> {
	let mut removed = 0;
	for bucket in [ HOME , LIST_STATUSES ] {
		let keys = tx.keys_from( bucket , b"" )?;
		for timeline in keys.chunk_by( |a , b| a[ ..8 ] == b[ ..8 ] ) {
			for key in &timeline[ ..timeline.len().saturating_sub( KEPT ) ] {
				tx.delete( bucket , key )?;
				removed += 1;
			}
		}
	}
	Ok( removed )
}

pub fn follow_tag( tx: &Tx , who: u64 , name: &str , on: bool ) -> Result<statuses::Tag> {
	let id = statuses::tag_id( tx , name )?;
	if on {
		tx.put( TAG_FOLLOWS , pair( who , id ) , &name.trim_start_matches( '#' ).to_lowercase() )?;
		tx.put( TAG_FOLLOWERS , pair( id , who ) , &0_u64 )?;
	} else {
		tx.delete( TAG_FOLLOWS , pair( who , id ) )?;
		tx.delete( TAG_FOLLOWERS , pair( id , who ) )?;
	}
	statuses::tag( tx , name )?.ok_or_else( || super::no_record().into() )
}

pub fn follows_tag( tx: &Tx , who: u64 , tag: u64 ) -> Result<bool> {
	tx.has( TAG_FOLLOWS , pair( who , tag ) )
}

pub fn followed_tags( tx: &Tx , who: u64 ) -> Result<Vec<statuses::Tag>> {
	let mut found = Vec::new();
	for ( _ , name ) in tx.entries_from::<String>( TAG_FOLLOWS , &who.to_be_bytes() )? {
		found.extend( statuses::tag( tx , &name )? );
	}
	Ok( found )
}

#[cfg( test )]
mod tests {
	use super::super::test_support::Town;
	use super::*;

	fn page() -> Page {
		Page { limit: 40 , ..Page::default() }
	}

	fn homes( town: &Town , who: &Account ) -> Vec<u64> {
		town.read( |cx| home( cx , who.id , &page() ) ).iter().map( |status| status.id ).collect()
	}

	#[test]
	fn a_new_follower_finds_earlier_posts_and_an_old_one_loses_them() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let one = town.post( &ann , "one" , Visibility::Public );
		town.post( &ann , "@nobody direct" , Visibility::Direct );
		town.follow( &bob , &ann );
		assert_eq!( homes( &town , &bob ) , [ one.id ] );
		town.write( |cx| graph::unfollow( cx , &bob , &ann ) ).unwrap();
		assert!( homes( &town , &bob ).is_empty() );
	}

	#[test]
	fn a_boost_brings_a_post_home_once() {
		let town = Town::new();
		let [ ann , bob , cat , fan ] = [ "ann" , "bob" , "cat" , "fan" ].map( |name| town.person( name ) );
		town.follow( &fan , &bob );
		town.follow( &fan , &cat );
		let status = town.post( &ann , "good" , Visibility::Public );
		let first = town.write( |cx| statuses::reblog( cx , &bob , status.id , None ) ).unwrap();
		town.write( |cx| statuses::reblog( cx , &cat , status.id , None ) ).unwrap();
		assert_eq!( homes( &town , &fan ) , [ first.id ] );
		// Muting its author hides the boost too.
		town.write( |cx| graph::mute( cx , &fan , &ann , Default::default() ) ).unwrap();
		assert!( homes( &town , &fan ).is_empty() );
	}

	#[test]
	fn a_list_shows_its_people_and_may_keep_them_from_home() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		town.follow( &bob , &ann );
		let made = town
			.write( |cx| {
				let mut list = lists::List {
					account_id: bob.id,
					title: "Close".into(),
					exclusive: true,
					..Default::default()
				};
				lists::save( cx.tx , &mut list )?;
				lists::add( cx , bob.id , list.id , &[ ann.id ] )?;
				Ok( list )
			} )
			.unwrap();
		let status = town.post( &ann , "hi" , Visibility::Private );
		let shown = town.read( |cx| list( cx , bob.id , made.id , &page() ) );
		assert_eq!( shown[ 0 ].id , status.id );
		assert!( homes( &town , &bob ).is_empty() );
		let stranger = town.write( |cx| list( cx , ann.id , made.id , &page() ).map( |_| () ) );
		assert!( stranger.is_err() , "a list is its owner's" );
	}

	#[test]
	fn a_followed_tag_comes_home() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		town.write( |cx| follow_tag( cx.tx , bob.id , "Cats" , true ) ).unwrap();
		let status = town.post( &ann , "look #cats" , Visibility::Public );
		town.post( &ann , "quiet #cats" , Visibility::Unlisted );
		assert_eq!( homes( &town , &bob ) , [ status.id ] );
		assert_eq!( town.read( |cx| followed_tags( cx.tx , bob.id ) ).len() , 1 );
	}

	#[test]
	fn a_long_timeline_is_trimmed_from_its_old_end() {
		let town = Town::new();
		let removed = town
			.write( |cx| {
				for id in 1..=( KEPT as u64 + 5 ) {
					cx.tx.put( HOME , pair( 7 , id ) , &( 1_u64 , None::<u64> ) )?;
				}
				cx.tx.put( HOME , pair( 8 , 1 ) , &( 1_u64 , None::<u64> ) )?;
				trim( cx.tx )
			} )
			.unwrap();
		assert_eq!( removed , 5 );
		assert!( !town.read( |cx| cx.tx.has( HOME , pair( 7 , 5 ) ) ) );
		assert!( town.read( |cx| cx.tx.has( HOME , pair( 7 , 6 ) ) ) );
	}
}
