//! What someone is told about, and their direct conversations.

use serde::{ Deserialize , Serialize };

use super::accounts::{ self , Account };
use super::statuses::{ self , Mark , Status };
use super::visibility::{ Viewer , can_see };
use super::{ Cx , Stream , What , fill , graph , new_id , no_record };
use crate::db::{ CONVERSATIONS , MARKERS , NOTIFICATIONS , Page , Tx , pair };
use crate::errors::Result;
use crate::time::Time;

#[derive( Debug , Clone , Copy , PartialEq , Eq , Default , Serialize , Deserialize )]
#[serde( rename_all = "snake_case" )]
pub enum Kind {
	#[default]
	Mention,
	/// Someone they asked to hear from posted.
	Status,
	Reblog,
	Follow,
	FollowRequest,
	Favourite,
	/// A poll they made or voted in is over.
	Poll,
	/// A post they boosted was changed.
	Update,
	/// For those who moderate.
	Report,
}

impl Kind {
	pub fn as_str( self ) -> &'static str {
		match self {
			Kind::Mention => "mention",
			Kind::Status => "status",
			Kind::Reblog => "reblog",
			Kind::Follow => "follow",
			Kind::FollowRequest => "follow_request",
			Kind::Favourite => "favourite",
			Kind::Poll => "poll",
			Kind::Update => "update",
			Kind::Report => "admin.report",
		}
	}
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Notification {
	pub id: u64,
	pub account_id: u64,
	pub kind: Kind,
	/// Who did it.
	pub from: u64,
	pub status: Option<u64>,
	pub created_at: Option<Time>,
}

/// Tells someone here, unless they do not want to hear of it.
pub fn tell( cx: &Cx , to: &Account , kind: Kind , from: &Account , status: Option<u64> ) -> Result<()> {
	if !to.is_local() || !to.is_shown() || ( to.id == from.id && kind != Kind::Poll ) {
		return Ok( () );
	}
	if kind != Kind::Report && kind != Kind::Poll && !wants( cx.tx , to , from )? {
		return Ok( () );
	}
	if let Some( id ) = status {
		let Some( status ) = statuses::get( cx.tx , id )? else { return Ok( () ) };
		if !can_see( cx.tx , Viewer::Account( to.id ) , &status )? {
			return Ok( () );
		}
		if statuses::is_marked( cx.tx , Mark::Mute , to.id , root_of( cx.tx , &status )? )? {
			return Ok( () );
		}
	}
	let told = Notification {
		id: new_id(),
		account_id: to.id,
		kind,
		from: from.id,
		status,
		created_at: Some( Time::now() ),
	};
	cx.tx.put( NOTIFICATIONS , pair( to.id , told.id ) , &told )?;
	cx.fx.tell( What::Notified( told.id ) , vec![ Stream::User( to.id ) ] );
	Ok( () )
}

fn wants( tx: &Tx , to: &Account , from: &Account ) -> Result<bool> {
	if graph::blocks( tx , to.id , from.id )?
		|| graph::blocks( tx , from.id , to.id )?
		|| graph::blocks_domain( tx , to.id , from )?
		|| graph::mute_of( tx , to.id , from.id )?.is_some_and( |mute| mute.notifications )
	{
		return Ok( false );
	}
	Ok( from.silenced_at.is_none() || graph::follows( tx , to.id , from.id )? )
}

/// Takes back what is no longer so: an undone favourite, say.
pub fn forget( tx: &Tx , to: u64 , kind: Kind , from: u64 , status: Option<u64> ) -> Result<()> {
	drop_where( tx , to , |told| told.kind == kind && told.from == from && told.status == status )
}

pub fn forget_all_from( tx: &Tx , to: u64 , from: u64 ) -> Result<()> {
	drop_where( tx , to , |told| told.from == from )
}

pub fn clear( tx: &Tx , to: u64 ) -> Result<()> {
	drop_where( tx , to , |_| true )
}

pub fn dismiss( tx: &Tx , to: u64 , id: u64 ) -> Result<()> {
	if tx.delete( NOTIFICATIONS , pair( to , id ) )? { Ok( () ) } else { Err( no_record().into() ) }
}

fn drop_where( tx: &Tx , to: u64 , doomed: impl Fn( &Notification ) -> bool ) -> Result<()> {
	for ( key , told ) in tx.entries_from::<Notification>( NOTIFICATIONS , &to.to_be_bytes() )? {
		if doomed( &told ) {
			tx.delete( NOTIFICATIONS , key )?;
		}
	}
	Ok( () )
}

pub fn get( tx: &Tx , to: u64 , id: u64 ) -> Result<Notification> {
	tx.get( NOTIFICATIONS , pair( to , id ) )?.ok_or_else( || no_record().into() )
}

#[derive( Debug , Default )]
pub struct Wanted {
	/// Kinds as the API names them. Empty for all.
	pub kinds: Vec<String>,
	pub but_kinds: Vec<String>,
	pub from: Option<u64>,
}

pub fn list( cx: &Cx , to: u64 , wanted: &Wanted , page: &Page ) -> Result<Vec<Notification>> {
	fill( cx.tx , NOTIFICATIONS , &to.to_be_bytes() , page , |_ , told: Notification| {
		let kind = told.kind.as_str();
		let named = |list: &[ String ]| list.iter().any( |own| own == kind );
		if ( !wanted.kinds.is_empty() && !named( &wanted.kinds ) )
			|| named( &wanted.but_kinds )
			|| wanted.from.is_some_and( |from| from != told.from )
			|| !still_stands( cx.tx , &told )?
		{
			return Ok( None );
		}
		Ok( Some( told ) )
	} )
}

/// Whether who and what it is about can still be shown.
pub fn still_stands( tx: &Tx , told: &Notification ) -> Result<bool> {
	if !accounts::get( tx , told.from )?.is_some_and( |from| from.is_shown() ) {
		return Ok( false );
	}
	match told.status {
		Some( status ) => match statuses::get( tx , status )? {
			Some( status ) => can_see( tx , Viewer::Account( told.account_id ) , &status ),
			None => Ok( false ),
		},
		None => Ok( true ),
	}
}

/// Notifications an account keeps.
const KEPT: usize = 1000;

pub fn trim( tx: &Tx ) -> Result<usize> {
	let mut removed = 0;
	let rows = tx.entries::<Notification>( NOTIFICATIONS )?;
	for own in rows.chunk_by( |a , b| a.0[ ..8 ] == b.0[ ..8 ] ) {
		let too_many = own.len().saturating_sub( KEPT );
		for ( index , ( key , told ) ) in own.iter().enumerate() {
			if index < too_many || !still_stands( tx , told )? {
				tx.delete( NOTIFICATIONS , key )?;
				removed += 1;
			}
		}
	}
	Ok( removed )
}

// ---------------------------------------------------------------------------
// Direct conversations

/// A thread of direct posts, as one of its people has it.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Conversation {
	/// Its first post.
	pub id: u64,
	pub account_id: u64,
	/// The others in it.
	pub people: Vec<u64>,
	/// The latest posts, oldest first.
	pub statuses: Vec<u64>,
	pub unread: bool,
}

const MOST_STATUSES: usize = 50;

/// The post a thread began with, as far as it is known here.
pub fn root_of( tx: &Tx , status: &Status ) -> Result<u64> {
	let mut root = status.reblog_of.unwrap_or( status.id );
	let mut next = status.in_reply_to;
	let mut steps = 0;
	while let Some( id ) = next.filter( |_| steps < 1000 ) {
		let Some( parent ) = statuses::get( tx , id )? else { break };
		root = parent.id;
		next = parent.in_reply_to;
		steps += 1;
	}
	Ok( root )
}

/// Adds a direct post to the conversation of everyone here who is in it.
pub fn converse( cx: &Cx , author: &Account , status: &Status ) -> Result<()> {
	let root = root_of( cx.tx , status )?;
	let mut everyone = status.mentions.clone();
	everyone.push( author.id );
	everyone.sort_unstable();
	everyone.dedup();
	for id in &everyone {
		let Some( person ) = accounts::get( cx.tx , *id )?.filter( Account::is_local ) else { continue };
		if !can_see( cx.tx , Viewer::Account( person.id ) , status )? {
			continue;
		}
		let key = pair( person.id , root );
		let mut own = cx.tx.get::<Conversation>( CONVERSATIONS , &key )?.unwrap_or( Conversation {
			id: root,
			account_id: person.id,
			..Conversation::default()
		} );
		for other in everyone.iter().filter( |other| **other != person.id ) {
			if !own.people.contains( other ) {
				own.people.push( *other );
			}
		}
		own.statuses.push( status.id );
		if own.statuses.len() > MOST_STATUSES {
			own.statuses.remove( 0 );
		}
		own.unread = person.id != author.id;
		cx.tx.put( CONVERSATIONS , &key , &own )?;
		cx.fx.tell( What::Conversation( root ) , vec![ Stream::Direct( person.id ) ] );
	}
	Ok( () )
}

/// The latest post of a conversation that is still there.
pub fn last_of( tx: &Tx , conversation: &Conversation ) -> Result<Option<Status>> {
	for id in conversation.statuses.iter().rev() {
		if let Some( status ) = statuses::get( tx , *id )?
			&& can_see( tx , Viewer::Account( conversation.account_id ) , &status )?
		{
			return Ok( Some( status ) );
		}
	}
	Ok( None )
}

/// Someone's conversations by their latest post, newest first. The page counts
/// in the ids of those posts.
pub fn conversations( tx: &Tx , of: u64 , page: &Page ) -> Result<Vec<( Conversation , Status )>> {
	let mut found = Vec::new();
	for ( _ , own ) in tx.entries_from::<Conversation>( CONVERSATIONS , &of.to_be_bytes() )? {
		if let Some( last ) = last_of( tx , &own )? {
			found.push( ( own , last ) );
		}
	}
	found.sort_by_key( |( _ , last )| std::cmp::Reverse( last.id ) );
	found.retain( |( _ , last )| {
		page.max_id.is_none_or( |id| last.id < id )
			&& page.since_id.max( page.min_id ).is_none_or( |id| last.id > id )
	} );
	if page.min_id.is_some() {
		let spare = found.len().saturating_sub( page.limit );
		found.drain( ..spare );
	}
	found.truncate( page.limit );
	Ok( found )
}

pub fn conversation( tx: &Tx , of: u64 , id: u64 ) -> Result<Conversation> {
	tx.get( CONVERSATIONS , pair( of , id ) )?.ok_or_else( || no_record().into() )
}

pub fn read_conversation( tx: &Tx , of: u64 , id: u64 ) -> Result<Conversation> {
	tx.update::<Conversation>( CONVERSATIONS , pair( of , id ) , |own| {
		own.unread = false;
		Ok( () )
	} )?
	.ok_or_else( || no_record().into() )
}

pub fn drop_conversation( tx: &Tx , of: u64 , id: u64 ) -> Result<()> {
	if tx.delete( CONVERSATIONS , pair( of , id ) )? { Ok( () ) } else { Err( no_record().into() ) }
}

// ---------------------------------------------------------------------------
// How far someone has read

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Marker {
	pub last_read_id: u64,
	pub version: u64,
	pub updated_at: Option<Time>,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Markers {
	pub home: Option<Marker>,
	pub notifications: Option<Marker>,
}

pub fn markers( tx: &Tx , of: u64 ) -> Result<Markers> {
	Ok( tx.get( MARKERS , of )?.unwrap_or_default() )
}

pub fn mark_read( tx: &Tx , of: u64 , home: Option<u64> , notifications: Option<u64> ) -> Result<Markers> {
	let mut own = markers( tx , of )?;
	for ( marker , id ) in [ ( &mut own.home , home ) , ( &mut own.notifications , notifications ) ] {
		if let Some( id ) = id {
			let version = marker.as_ref().map_or( 0 , |marker| marker.version ) + 1;
			*marker = Some( Marker { last_read_id: id , version , updated_at: Some( Time::now() ) } );
		}
	}
	tx.put( MARKERS , of , &own )?;
	Ok( own )
}

/// How many they have not read, up to `most`.
pub fn unread( cx: &Cx , of: u64 , most: usize ) -> Result<usize> {
	let read = markers( cx.tx , of )?.notifications.map( |marker| marker.last_read_id );
	let page = Page { since_id: read , limit: most , ..Page::default() };
	Ok( list( cx , of , &Wanted::default() , &page )?.len() )
}

#[cfg( test )]
mod tests {
	use super::super::Visibility;
	use super::super::test_support::Town;
	use super::*;

	fn told( town: &Town , who: &Account ) -> Vec<&'static str> {
		let page = Page { limit: 40 , ..Page::default() };
		town.read( |cx| list( cx , who.id , &Wanted::default() , &page ) )
			.iter()
			.map( |told| told.kind.as_str() )
			.collect()
	}

	#[test]
	fn people_hear_of_what_concerns_them() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		town.follow( &bob , &ann );
		let status = town.post( &ann , "hi @bob" , Visibility::Public );
		town.write( |cx| statuses::favourite( cx , &bob , status.id ) ).unwrap();
		town.write( |cx| statuses::favourite( cx , &bob , status.id ) ).unwrap();
		town.write( |cx| statuses::reblog( cx , &bob , status.id , None ) ).unwrap();
		assert_eq!( told( &town , &ann ) , [ "reblog" , "favourite" , "follow" ] );
		assert_eq!( told( &town , &bob ) , [ "mention" ] );
		assert_eq!( town.read( |cx| unread( cx , ann.id , 100 ) ) , 3 );
		town.write( |cx| statuses::unfavourite( cx , &bob , status.id ) ).unwrap();
		town.write( |cx| statuses::unreblog( cx , &bob , status.id ) ).unwrap();
		assert_eq!( told( &town , &ann ) , [ "follow" ] );
		town.write( |cx| statuses::delete( cx , &ann , status.id ) ).unwrap();
		assert!( told( &town , &bob ).is_empty() );
	}

	#[test]
	fn nobody_hears_from_who_they_muted_or_from_a_muted_thread() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let root = town.post( &ann , "root" , Visibility::Public );
		town.write( |cx| statuses::mute_thread( cx , &ann , root.id , true ) ).unwrap();
		town.reply( &bob , "@ann again" , Visibility::Public , Some( &root ) );
		assert!( told( &town , &ann ).is_empty() );
		let mute = graph::Mute { notifications: true , expires_at: None };
		town.write( |cx| graph::mute( cx , &ann , &bob , mute ) ).unwrap();
		town.post( &bob , "@ann hey" , Visibility::Public );
		assert!( told( &town , &ann ).is_empty() );
	}

	#[test]
	fn a_conversation_is_each_persons_own() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let first = town.post( &ann , "@bob psst" , Visibility::Direct );
		let second = town.reply( &bob , "@ann what" , Visibility::Direct , Some( &first ) );
		let page = Page { limit: 20 , ..Page::default() };
		let of = |who: &Account| town.read( |cx| conversations( cx.tx , who.id , &page ) );
		let ( own , last ) = of( &ann ).remove( 0 );
		assert_eq!( ( own.id , last.id , own.unread , own.people ) , ( first.id , second.id , true , vec![ bob.id ] ) );
		assert!( !of( &bob )[ 0 ].0.unread );
		town.write( |cx| read_conversation( cx.tx , ann.id , first.id ) ).unwrap();
		town.write( |cx| drop_conversation( cx.tx , bob.id , first.id ) ).unwrap();
		assert!( !of( &ann )[ 0 ].0.unread );
		assert!( of( &bob ).is_empty() );
	}
}
