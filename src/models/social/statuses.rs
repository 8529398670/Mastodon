//! Posts and boosts: making, changing, removing, and marking them.

use serde::{ Deserialize , Serialize };

use super::accounts::{ self , Account };
use super::notifications::{ self , Kind };
use super::polls::{ self , Poll , PollDraft };
use super::text::{ self , Token };
use super::visibility::{ Viewer , can_see };
use super::{ Cx , What , graph , media , new_id , no_record , search , timelines , unprocessable };
use crate::db::{
	ACCOUNT_STATUSES , MARKED , MARKED_BY , MARKS , POLL_VOTES , REPLIES , SCHEDULED , SOCIAL_URIS,
	STATUSES , TAG_STATUSES , TAGS , Tx , pair,
};
use crate::errors::Result;
use crate::federation::outbox;
use crate::time::Time;

const MAX_MEDIA: usize = 4;
const MAX_MENTIONS: usize = 50;
const MAX_TAGS: usize = 30;
const MAX_PINS: usize = 5;
const MAX_VERSIONS: usize = 50;

#[derive( Debug , Clone , Copy , PartialEq , Eq , Default , PartialOrd , Ord , Serialize , Deserialize )]
#[serde( rename_all = "snake_case" )]
pub enum Visibility {
	#[default]
	Public,
	/// Public, but left out of the public timelines.
	Unlisted,
	/// For followers.
	Private,
	/// For the people it mentions.
	Direct,
}

impl Visibility {
	pub fn parse( text: &str ) -> Option<Visibility> {
		match text {
			"public" => Some( Visibility::Public ),
			"unlisted" => Some( Visibility::Unlisted ),
			"private" => Some( Visibility::Private ),
			"direct" => Some( Visibility::Direct ),
			_ => None,
		}
	}

	pub fn as_str( self ) -> &'static str {
		match self {
			Visibility::Public => "public",
			Visibility::Unlisted => "unlisted",
			Visibility::Private => "private",
			Visibility::Direct => "direct",
		}
	}
}

/// How a post read before it was changed.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Version {
	pub text: String,
	pub html: String,
	pub spoiler: String,
	pub sensitive: bool,
	pub media: Vec<u64>,
	pub poll_options: Vec<String>,
	pub created_at: Option<Time>,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Status {
	pub id: u64,
	pub account_id: u64,
	pub created_at: Option<Time>,
	pub edited_at: Option<Time>,
	/// What was typed, for a post from here.
	pub text: String,
	/// The cleaned HTML of a post from another server.
	pub html: String,
	pub spoiler: String,
	pub sensitive: bool,
	pub visibility: Visibility,
	pub language: String,
	pub in_reply_to: Option<u64>,
	pub in_reply_to_account: Option<u64>,
	pub reblog_of: Option<u64>,
	/// Media ids, in order.
	pub media: Vec<u64>,
	/// Account ids.
	pub mentions: Vec<u64>,
	/// As written.
	pub tags: Vec<String>,
	pub poll: Option<Poll>,
	pub app_name: String,
	pub app_website: String,
	pub replies: u64,
	pub reblogs: u64,
	pub favourites: u64,
	pub versions: Vec<Version>,
	/// Its addresses on the server it came from.
	pub uri: String,
	pub url: String,
}

impl Status {
	pub fn is_open( &self ) -> bool {
		matches!( self.visibility , Visibility::Public | Visibility::Unlisted )
	}

	/// The words of it.
	pub fn words( &self ) -> String {
		if self.html.is_empty() { self.text.clone() } else { text::plain( &self.html ) }
	}
}

/// What someone wrote.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Draft {
	pub text: String,
	pub spoiler: String,
	pub sensitive: Option<bool>,
	pub visibility: Option<Visibility>,
	pub language: String,
	pub in_reply_to: Option<u64>,
	pub media: Vec<u64>,
	pub poll: Option<PollDraft>,
	pub app_name: String,
	pub app_website: String,
}

pub fn get( tx: &Tx , id: u64 ) -> Result<Option<Status>> {
	tx.get( STATUSES , id )
}

/// One the viewer may see. Any other is as if it were not there.
pub fn seen( tx: &Tx , viewer: Viewer , id: u64 ) -> Result<Status> {
	let status = get( tx , id )?.ok_or_else( no_record )?;
	if can_see( tx , viewer , &status )? { Ok( status ) } else { Err( no_record().into() ) }
}

pub fn by_uri( tx: &Tx , uri: &str ) -> Result<Option<Status>> {
	match tx.get::<u64>( SOCIAL_URIS , uri )? {
		Some( id ) => get( tx , id ),
		None => Ok( None ),
	}
}

pub fn update( tx: &Tx , id: u64 , change: impl FnOnce( &mut Status ) -> Result<()> ) -> Result<Status> {
	tx.update::<Status>( STATUSES , id , change )?.ok_or_else( || no_record().into() )
}

fn own( cx: &Cx , author: u64 , id: u64 ) -> Result<Status> {
	get( cx.tx , id )?.filter( |status| status.account_id == author ).ok_or_else( || no_record().into() )
}

/// The people a text names that are known here, and its tags.
fn read_text( cx: &Cx , written: &str ) -> Result<( Vec<Account> , Vec<String> )> {
	let mut people: Vec<Account> = Vec::new();
	let mut tags: Vec<String> = Vec::new();
	for token in text::tokens( written ) {
		match token {
			Token::Mention { name , domain , .. } => {
				let acct = if domain.is_empty() { name.to_string() } else { format!( "{name}@{domain}" ) };
				let found = accounts::by_acct( cx , &acct )?.filter( Account::is_shown );
				if let Some( found ) = found.filter( |found| people.iter().all( |own| own.id != found.id ) ) {
					people.push( found );
				}
			}
			Token::Tag { word , .. } => {
				if tags.iter().all( |own| own.to_lowercase() != word.to_lowercase() ) {
					tags.push( word.to_string() );
				}
			}
			_ => {}
		}
	}
	if people.len() > MAX_MENTIONS || tags.len() > MAX_TAGS {
		return Err( unprocessable( "Validation failed: too many people or hashtags in one post" ).into() );
	}
	Ok( ( people , tags ) )
}

fn check_length( cx: &Cx , text: &str , spoiler: &str ) -> Result<()> {
	if text::length( text ) + spoiler.chars().count() > cx.env.max_characters {
		return Err( unprocessable( format!(
			"Validation failed: Text character limit of {} exceeded",
			cx.env.max_characters
		) )
		.into() );
	}
	Ok( () )
}

pub fn create( cx: &Cx , author: &Account , draft: Draft ) -> Result<Status> {
	let status = build( cx , author , draft )?;
	media::attach( cx.tx , author.id , &status.media , status.id )?;
	publish( cx , author , &status )?;
	outbox::status_made( cx , author , &status )?;
	Ok( status )
}

/// Checks a draft without keeping anything, for one that is to be posted
/// later.
pub fn check( cx: &Cx , author: &Account , draft: Draft ) -> Result<()> {
	build( cx , author , draft ).map( |_| () )
}

fn build( cx: &Cx , author: &Account , draft: Draft ) -> Result<Status> {
	let written = draft.text.trim().to_string();
	let spoiler = draft.spoiler.trim().to_string();
	if written.is_empty() && draft.media.is_empty() && draft.poll.is_none() {
		return Err( unprocessable( "Validation failed: Text can't be blank" ).into() );
	}
	check_length( cx , &written , &spoiler )?;
	let parent = match draft.in_reply_to {
		Some( id ) => {
			let parent = seen( cx.tx , Viewer::Account( author.id ) , id )
				.map_err( |_| crate::errors::not_found( "The post you are answering is gone" ) )?;
			// Answering a boost answers what it boosts.
			match parent.reblog_of {
				Some( original ) => Some( seen( cx.tx , Viewer::Account( author.id ) , original )? ),
				None => Some( parent ),
			}
		}
		None => None,
	};
	if draft.media.len() > MAX_MEDIA {
		return Err( unprocessable( "Validation failed: Cannot attach more than 4 files" ).into() );
	}
	if !draft.media.is_empty() && draft.poll.is_some() {
		return Err( unprocessable( "Validation failed: a post has pictures or a poll, not both" ).into() );
	}
	media::check_attachable( cx.tx , author.id , &draft.media , None )?;
	let ( people , tags ) = read_text( cx , &written )?;
	let visibility = draft.visibility.unwrap_or( author.default_visibility );
	let sensitive = draft.sensitive.unwrap_or( author.default_sensitive ) || !spoiler.is_empty();
	let language = if draft.language.is_empty() { &author.default_language } else { &draft.language };
	Ok( Status {
		id: new_id(),
		account_id: author.id,
		created_at: Some( Time::now() ),
		text: written,
		spoiler,
		sensitive,
		visibility,
		language: language.chars().take( 12 ).collect(),
		in_reply_to: parent.as_ref().map( |parent| parent.id ),
		in_reply_to_account: parent.as_ref().map( |parent| parent.account_id ),
		media: draft.media,
		mentions: people.iter().map( |account| account.id ).collect(),
		tags,
		poll: draft.poll.map( Poll::open ).transpose()?,
		app_name: draft.app_name,
		app_website: draft.app_website,
		..Status::default()
	} )
}

/// Saves a new post or boost, from here or elsewhere, and puts it everywhere
/// it belongs.
pub fn publish( cx: &Cx , author: &Account , status: &Status ) -> Result<()> {
	place( cx , author , status , true )?;
	for id in &status.mentions {
		if let Some( person ) = accounts::get( cx.tx , *id )? {
			notifications::tell( cx , &person , Kind::Mention , author , Some( status.id ) )?;
		}
	}
	if status.visibility == Visibility::Direct {
		notifications::converse( cx , author , status )?;
	}
	Ok( () )
}

/// Saves a post made long ago somewhere else, and notifies nobody.
pub fn publish_old( cx: &Cx , author: &Account , status: &Status ) -> Result<()> {
	place( cx , author , status , false )
}

fn place( cx: &Cx , author: &Account , status: &Status , is_news: bool ) -> Result<()> {
	cx.tx.put( STATUSES , status.id , status )?;
	search::changed( cx.tx , status.id );
	cx.tx.put( ACCOUNT_STATUSES , pair( author.id , status.id ) , &status.reblog_of )?;
	if !status.uri.is_empty() {
		cx.tx.put( SOCIAL_URIS , &status.uri , &status.id )?;
	}
	if let Some( parent ) = status.in_reply_to {
		cx.tx.put( REPLIES , pair( parent , status.id ) , &0_u64 )?;
		cx.tx.update::<Status>( STATUSES , parent , |parent| {
			parent.replies += 1;
			Ok( () )
		} )?;
		search::changed( cx.tx , parent );
	}
	if status.visibility == Visibility::Public && status.reblog_of.is_none() {
		for tag in &status.tags {
			let tag = tag_id( cx.tx , tag )?;
			cx.tx.put( TAG_STATUSES , pair( tag , status.id ) , &0_u64 )?;
		}
	}
	if status.visibility != Visibility::Direct {
		accounts::update( cx.tx , author.id , |author| {
			author.statuses += 1;
			author.last_status_at = author.last_status_at.max( status.created_at );
			Ok( () )
		} )?;
	}
	if let Some( ends_at ) = status.poll.as_ref().and_then( |poll| poll.expires_at )
		&& !ends_at.is_past()
	{
		cx.tx.put( SCHEDULED , pair( 0 , status.id ) , &ends_at )?;
	}
	timelines::spread( cx , author , status , is_news )
}

/// A hashtag as it is kept.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Tag {
	pub id: u64,
	/// As it was first written.
	pub name: String,
}

pub fn tag( tx: &Tx , name: &str ) -> Result<Option<Tag>> {
	tx.get( TAGS , name.trim_start_matches( '#' ).to_lowercase() )
}

/// The tag's id, made if it is new.
pub fn tag_id( tx: &Tx , name: &str ) -> Result<u64> {
	if let Some( tag ) = tag( tx , name )? {
		return Ok( tag.id );
	}
	let name = name.trim_start_matches( '#' ).to_string();
	let tag = Tag { id: new_id() , name: name.clone() };
	tx.put( TAGS , name.to_lowercase() , &tag )?;
	Ok( tag.id )
}

/// What a change to a post says.
#[derive( Debug , Default )]
pub struct Edit {
	pub text: String,
	pub spoiler: String,
	pub sensitive: bool,
	pub language: Option<String>,
	pub media: Vec<u64>,
	/// Media id, its new description and focus.
	pub media_changes: Vec<( u64 , Option<String> , Option<( f64 , f64 )> )>,
	pub poll: Option<PollDraft>,
}

pub fn edit( cx: &Cx , author: &Account , id: u64 , edit: Edit ) -> Result<Status> {
	let before = own( cx , author.id , id )?;
	if before.reblog_of.is_some() {
		return Err( no_record().into() );
	}
	let written = edit.text.trim().to_string();
	let spoiler = edit.spoiler.trim().to_string();
	if written.is_empty() && edit.media.is_empty() && edit.poll.is_none() {
		return Err( unprocessable( "Validation failed: Text can't be blank" ).into() );
	}
	check_length( cx , &written , &spoiler )?;
	if edit.media.len() > MAX_MEDIA || ( !edit.media.is_empty() && edit.poll.is_some() ) {
		return Err( unprocessable( "Validation failed: too many files, or files and a poll" ).into() );
	}
	media::check_attachable( cx.tx , author.id , &edit.media , Some( id ) )?;
	for ( media , description , focus ) in edit.media_changes {
		if edit.media.contains( &media ) {
			media::describe( cx.tx , author.id , media , description , focus )?;
		}
	}
	let ( people , tags ) = read_text( cx , &written )?;
	let mut after = before.clone();
	remember_version( &mut after );
	after.text = written;
	after.sensitive = edit.sensitive || !spoiler.is_empty();
	after.spoiler = spoiler;
	after.language = edit.language.unwrap_or( after.language ).chars().take( 12 ).collect();
	after.media = edit.media;
	// Someone who could read it keeps being able to.
	for person in people {
		if !after.mentions.contains( &person.id ) {
			after.mentions.push( person.id );
		}
	}
	after.tags = tags;
	after.edited_at = Some( Time::now() );
	after.poll = match ( edit.poll , before.poll.clone() ) {
		( Some( draft ) , Some( own ) ) if own.is_same( &draft ) => Some( own ),
		( Some( draft ) , _ ) => Some( Poll::open( draft )? ),
		( None , _ ) => None,
	};
	replace( cx , author , &before , &after )?;
	outbox::status_changed( cx , author , &after )?;
	Ok( after )
}

/// Keeps how a post reads now, before it changes.
pub fn remember_version( status: &mut Status ) {
	status.versions.push( Version {
		text: status.text.clone(),
		html: status.html.clone(),
		spoiler: status.spoiler.clone(),
		sensitive: status.sensitive,
		media: status.media.clone(),
		poll_options: status
			.poll
			.iter()
			.flat_map( |poll| poll.options.iter().map( |option| option.title.clone() ) )
			.collect(),
		created_at: status.edited_at.or( status.created_at ),
	} );
	if status.versions.len() > MAX_VERSIONS {
		// The first one stays: it is what people answered.
		status.versions.remove( 1 );
	}
}

/// Saves a changed post, from here or elsewhere, in place of what it was.
pub fn replace( cx: &Cx , author: &Account , before: &Status , after: &Status ) -> Result<()> {
	cx.tx.put( STATUSES , after.id , after )?;
	search::changed( cx.tx , after.id );
	if after.visibility == Visibility::Public {
		for tag in &before.tags {
			let tag = tag_id( cx.tx , tag )?;
			cx.tx.delete( TAG_STATUSES , pair( tag , after.id ) )?;
		}
		for tag in &after.tags {
			let tag = tag_id( cx.tx , tag )?;
			cx.tx.put( TAG_STATUSES , pair( tag , after.id ) , &0_u64 )?;
		}
	}
	// Pictures only an earlier version had stay: its history still shows them.
	media::attach( cx.tx , author.id , &after.media , after.id )?;
	let was_same = before.poll.as_ref().zip( after.poll.as_ref() ).is_some_and( |( a , b )| a.same_options( b ) );
	if !was_same {
		for key in cx.tx.keys_from( POLL_VOTES , &after.id.to_be_bytes() )? {
			cx.tx.delete( POLL_VOTES , key )?;
		}
		match after.poll.as_ref().and_then( |poll| poll.expires_at ).filter( |at| !at.is_past() ) {
			Some( ends_at ) => cx.tx.put( SCHEDULED , pair( 0 , after.id ) , &ends_at )?,
			None => {
				cx.tx.delete( SCHEDULED , pair( 0 , after.id ) )?;
			}
		}
	}
	for id in after.mentions.iter().filter( |id| !before.mentions.contains( id ) ) {
		if let Some( person ) = accounts::get( cx.tx , *id )? {
			notifications::tell( cx , &person , Kind::Mention , author , Some( after.id ) )?;
		}
	}
	for ( _ , booster ) in marked_by( cx.tx , Mark::Reblog , after.id )? {
		if let Some( booster ) = accounts::get( cx.tx , booster )? {
			notifications::tell( cx , &booster , Kind::Update , author , Some( after.id ) )?;
		}
	}
	cx.fx.tell( What::Edited( after.id ) , timelines::streams_of( cx , author , after )? );
	Ok( () )
}

/// Removes one's own post. Answers how it was, so it can be written again.
pub fn delete( cx: &Cx , author: &Account , id: u64 ) -> Result<Status> {
	let status = own( cx , author.id , id )?;
	outbox::status_removed( cx , author , &status )?;
	remove( cx , &status )?;
	Ok( status )
}

/// The newest posts of an account, boosts too.
pub fn ids_of( tx: &Tx , author: u64 , most: usize ) -> Result<Vec<u64>> {
	let page = crate::db::Page { limit: most , ..Default::default() };
	let rows = tx.page::<Option<u64>>( ACCOUNT_STATUSES , &author.to_be_bytes() , &page )?;
	Ok( rows.into_iter().map( |( id , _ )| id ).collect() )
}

/// Takes a post out of everywhere it is, and its boosts with it.
pub fn remove( cx: &Cx , status: &Status ) -> Result<()> {
	let author = accounts::get( cx.tx , status.account_id )?;
	if let Some( author ) = &author {
		cx.fx.tell( What::Deleted( status.id ) , timelines::streams_of( cx , author , status )? );
	}
	for ( _ , booster ) in marked_by( cx.tx , Mark::Reblog , status.id )? {
		if let Some( boost ) = cx.tx.get::<u64>( MARKS , mark_key( Mark::Reblog , booster , status.id ) )?
			&& let Some( boost ) = get( cx.tx , boost )?
		{
			remove( cx , &boost )?;
		}
	}
	if let Some( original ) = status.reblog_of {
		unmark( cx.tx , Mark::Reblog , status.account_id , original )?;
		if let Some( original ) = get( cx.tx , original )? {
			notifications::forget( cx.tx , original.account_id , Kind::Reblog , status.account_id , Some( original.id ) )?;
		}
	}
	for mark in [ Mark::Favourite , Mark::Bookmark , Mark::Mute ] {
		for ( _ , account ) in marked_by( cx.tx , mark , status.id )? {
			unmark( cx.tx , mark , account , status.id )?;
		}
	}
	timelines::withdraw( cx.tx , status )?;
	if let Some( parent ) = status.in_reply_to {
		cx.tx.delete( REPLIES , pair( parent , status.id ) )?;
		cx.tx.update::<Status>( STATUSES , parent , |parent| {
			parent.replies = parent.replies.saturating_sub( 1 );
			Ok( () )
		} )?;
		search::changed( cx.tx , parent );
	}
	for name in &status.tags {
		if let Some( tag ) = tag( cx.tx , name )? {
			cx.tx.delete( TAG_STATUSES , pair( tag.id , status.id ) )?;
		}
	}
	for key in cx.tx.keys_from( POLL_VOTES , &status.id.to_be_bytes() )? {
		cx.tx.delete( POLL_VOTES , key )?;
	}
	cx.tx.delete( SCHEDULED , pair( 0 , status.id ) )?;
	for id in status.media.iter().chain( status.versions.iter().flat_map( |version| &version.media ) ) {
		media::detach( cx.tx , *id )?;
	}
	if !status.uri.is_empty() {
		cx.tx.delete( SOCIAL_URIS , &status.uri )?;
	}
	cx.tx.delete( ACCOUNT_STATUSES , pair( status.account_id , status.id ) )?;
	cx.tx.delete( STATUSES , status.id )?;
	search::changed( cx.tx , status.id );
	if status.visibility != Visibility::Direct && author.is_some() {
		accounts::update( cx.tx , status.account_id , |author| {
			author.statuses = author.statuses.saturating_sub( 1 );
			author.pins.retain( |pin| *pin != status.id );
			Ok( () )
		} )?;
	}
	Ok( () )
}

// ---------------------------------------------------------------------------
// Marks: favourites, bookmarks and boosts

#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Mark {
	Favourite = 1,
	Bookmark = 2,
	Reblog = 3,
	/// On the first post of a thread: nothing more is heard of it.
	Mute = 4,
}

fn mark_key( mark: Mark , account: u64 , status: u64 ) -> Vec<u8> {
	[ &[ mark as u8 ][ .. ] , &pair( account , status ) ].concat()
}

/// What one account marked, or who marked one post: the prefix of the index.
pub fn mark_prefix( mark: Mark , id: u64 ) -> Vec<u8> {
	[ &[ mark as u8 ][ .. ] , &id.to_be_bytes() ].concat()
}

pub fn is_marked( tx: &Tx , mark: Mark , account: u64 , status: u64 ) -> Result<bool> {
	tx.has( MARKS , mark_key( mark , account , status ) )
}

/// The boost an account made of a post.
pub fn boost_of( tx: &Tx , account: u64 , status: u64 ) -> Result<Option<u64>> {
	tx.get( MARKS , mark_key( Mark::Reblog , account , status ) )
}

/// Who marked a post: the mark's id and the account.
pub fn marked_by( tx: &Tx , mark: Mark , status: u64 ) -> Result<Vec<( u64 , u64 )>> {
	Ok( tx
		.entries_from::<u64>( MARKED_BY , &mark_prefix( mark , status ) )?
		.into_iter()
		.map( |( key , account )| ( graph::second( &key ) , account ) )
		.collect() )
}

fn set_mark( tx: &Tx , mark: Mark , account: u64 , status: u64 , id: u64 ) -> Result<()> {
	tx.put( MARKS , mark_key( mark , account , status ) , &id )?;
	tx.put( MARKED , [ mark_prefix( mark , account ) , id.to_be_bytes().to_vec() ].concat() , &status )?;
	tx.put( MARKED_BY , [ mark_prefix( mark , status ) , id.to_be_bytes().to_vec() ].concat() , &account )?;
	count( tx , mark , status , 1 )
}

fn unmark( tx: &Tx , mark: Mark , account: u64 , status: u64 ) -> Result<bool> {
	let key = mark_key( mark , account , status );
	let Some( id ) = tx.get::<u64>( MARKS , &key )? else { return Ok( false ) };
	tx.delete( MARKS , &key )?;
	tx.delete( MARKED , [ mark_prefix( mark , account ) , id.to_be_bytes().to_vec() ].concat() )?;
	tx.delete( MARKED_BY , [ mark_prefix( mark , status ) , id.to_be_bytes().to_vec() ].concat() )?;
	count( tx , mark , status , -1 )?;
	Ok( true )
}

fn count( tx: &Tx , mark: Mark , status: u64 , by: i64 ) -> Result<()> {
	tx.update::<Status>( STATUSES , status , |status| {
		let own = match mark {
			Mark::Favourite => &mut status.favourites,
			Mark::Reblog => &mut status.reblogs,
			Mark::Bookmark | Mark::Mute => return Ok( () ),
		};
		*own = own.saturating_add_signed( by );
		Ok( () )
	} )?;
	search::changed( tx , status );
	Ok( () )
}

/// The post a mark is about: of a boost, the one it boosts.
fn original_of( tx: &Tx , viewer: u64 , id: u64 ) -> Result<Status> {
	let status = seen( tx , Viewer::Account( viewer ) , id )?;
	match status.reblog_of {
		Some( original ) => seen( tx , Viewer::Account( viewer ) , original ),
		None => Ok( status ),
	}
}

pub fn favourite( cx: &Cx , who: &Account , id: u64 ) -> Result<Status> {
	let status = original_of( cx.tx , who.id , id )?;
	if add_favourite( cx , who , &status )? {
		outbox::favourited( cx , who , &status , true )?;
	}
	get( cx.tx , status.id )?.ok_or_else( || no_record().into() )
}

/// Counts a favourite from anyone. Answers whether it is new.
pub fn add_favourite( cx: &Cx , who: &Account , status: &Status ) -> Result<bool> {
	if is_marked( cx.tx , Mark::Favourite , who.id , status.id )? {
		return Ok( false );
	}
	set_mark( cx.tx , Mark::Favourite , who.id , status.id , new_id() )?;
	let author = accounts::require( cx.tx , status.account_id )?;
	notifications::tell( cx , &author , Kind::Favourite , who , Some( status.id ) )?;
	Ok( true )
}

pub fn unfavourite( cx: &Cx , who: &Account , id: u64 ) -> Result<Status> {
	let status = original_of( cx.tx , who.id , id )?;
	if drop_favourite( cx , who , &status )? {
		outbox::favourited( cx , who , &status , false )?;
	}
	get( cx.tx , status.id )?.ok_or_else( || no_record().into() )
}

pub fn drop_favourite( cx: &Cx , who: &Account , status: &Status ) -> Result<bool> {
	notifications::forget( cx.tx , status.account_id , Kind::Favourite , who.id , Some( status.id ) )?;
	unmark( cx.tx , Mark::Favourite , who.id , status.id )
}

pub fn bookmark( cx: &Cx , who: &Account , id: u64 , on: bool ) -> Result<Status> {
	let status = original_of( cx.tx , who.id , id )?;
	let is_on = is_marked( cx.tx , Mark::Bookmark , who.id , status.id )?;
	if on && !is_on {
		set_mark( cx.tx , Mark::Bookmark , who.id , status.id , new_id() )?;
	} else if !on {
		unmark( cx.tx , Mark::Bookmark , who.id , status.id )?;
	}
	Ok( status )
}

/// Stops, or takes up again, what someone hears of a thread.
pub fn mute_thread( cx: &Cx , who: &Account , id: u64 , on: bool ) -> Result<Status> {
	let status = seen( cx.tx , Viewer::Account( who.id ) , id )?;
	let root = notifications::root_of( cx.tx , &status )?;
	let is_on = is_marked( cx.tx , Mark::Mute , who.id , root )?;
	if on && !is_on {
		set_mark( cx.tx , Mark::Mute , who.id , root , new_id() )?;
	} else if !on {
		unmark( cx.tx , Mark::Mute , who.id , root )?;
	}
	Ok( status )
}

/// Boosts a post. Only one that is open to everyone, or one's own that is for
/// followers, which stays for them.
pub fn reblog( cx: &Cx , who: &Account , id: u64 , visibility: Option<Visibility> ) -> Result<Status> {
	let original = original_of( cx.tx , who.id , id )?;
	if let Some( boost ) = boost_of( cx.tx , who.id , original.id )? {
		return get( cx.tx , boost )?.ok_or_else( || no_record().into() );
	}
	let is_own_private =
		original.visibility == Visibility::Private && original.account_id == who.id;
	if !original.is_open() && !is_own_private {
		return Err( crate::errors::forbidden(
			crate::errors::code::FORBIDDEN,
			"This action is not allowed",
		)
		.into() );
	}
	let wanted = visibility.unwrap_or( who.default_visibility );
	let visibility = if is_own_private { Visibility::Private } else { wanted.min( Visibility::Private ) };
	let boost = Status {
		id: new_id(),
		account_id: who.id,
		created_at: Some( Time::now() ),
		visibility,
		reblog_of: Some( original.id ),
		..Status::default()
	};
	add_reblog( cx , who , &original , &boost )?;
	outbox::boosted( cx , who , &original , &boost , true )?;
	Ok( boost )
}

/// Saves a boost made by anyone.
pub fn add_reblog( cx: &Cx , who: &Account , original: &Status , boost: &Status ) -> Result<()> {
	set_mark( cx.tx , Mark::Reblog , who.id , original.id , boost.id )?;
	publish( cx , who , boost )?;
	let author = accounts::require( cx.tx , original.account_id )?;
	notifications::tell( cx , &author , Kind::Reblog , who , Some( original.id ) )
}

pub fn unreblog( cx: &Cx , who: &Account , id: u64 ) -> Result<Status> {
	let original = original_of( cx.tx , who.id , id )?;
	if let Some( boost ) = boost_of( cx.tx , who.id , original.id )?
		&& let Some( boost ) = get( cx.tx , boost )?
	{
		outbox::boosted( cx , who , &original , &boost , false )?;
		remove( cx , &boost )?;
	}
	get( cx.tx , original.id )?.ok_or_else( || no_record().into() )
}

pub fn pin( cx: &Cx , who: &Account , id: u64 , on: bool ) -> Result<Status> {
	let status = own( cx , who.id , id )?;
	if on && ( status.reblog_of.is_some() || status.visibility == Visibility::Direct ) {
		return Err( unprocessable( "Validation failed: This post cannot be pinned" ).into() );
	}
	accounts::update( cx.tx , who.id , |who| {
		who.pins.retain( |pin| *pin != id );
		if on {
			if who.pins.len() >= MAX_PINS {
				return Err( unprocessable( "Validation failed: You have already pinned the maximum number of posts" ).into() );
			}
			who.pins.insert( 0 , id );
		}
		Ok( () )
	} )?;
	Ok( status )
}

/// The posts before one in its thread, oldest first, and those after it.
pub fn context( tx: &Tx , viewer: Viewer , status: &Status ) -> Result<( Vec<Status> , Vec<Status> )> {
	const MOST_ABOVE: usize = 200;
	const MOST_BELOW: usize = 400;
	let mut above = Vec::new();
	let mut next = status.in_reply_to;
	while let Some( id ) = next.filter( |_| above.len() < MOST_ABOVE ) {
		let Some( parent ) = get( tx , id )? else { break };
		next = parent.in_reply_to;
		if can_see( tx , viewer , &parent )? && !is_hidden( tx , viewer , &parent )? {
			above.push( parent );
		}
	}
	above.reverse();
	let mut below = Vec::new();
	let mut waiting = vec![ status.id ];
	while let Some( id ) = waiting.pop() {
		if below.len() >= MOST_BELOW {
			break;
		}
		if id != status.id {
			let Some( reply ) = get( tx , id )? else { continue };
			if can_see( tx , viewer , &reply )? && !is_hidden( tx , viewer , &reply )? {
				below.push( reply );
			}
		}
		// The stack is taken from its end, so the oldest goes on last.
		let replies = tx.keys_from( REPLIES , &id.to_be_bytes() )?;
		waiting.extend( replies.iter().rev().map( |key| graph::second( key ) ) );
	}
	Ok( ( above , below ) )
}

fn is_hidden( tx: &Tx , viewer: Viewer , status: &Status ) -> Result<bool> {
	match ( viewer.id() , accounts::get( tx , status.account_id )? ) {
		( Some( id ) , Some( author ) ) => graph::hides( tx , id , &author ),
		_ => Ok( false ),
	}
}

/// Votes for an account here. One vote each, while the poll is open.
pub fn vote( cx: &Cx , who: &Account , id: u64 , choices: &[ usize ] ) -> Result<Status> {
	let status = seen( cx.tx , Viewer::Account( who.id ) , id )?;
	if status.account_id == who.id {
		return Err( unprocessable( "Validation failed: you cannot vote in your own poll" ).into() );
	}
	let status = polls::vote( cx , who.id , &status , choices )?;
	outbox::voted( cx , who , &status , choices )?;
	Ok( status )
}

#[cfg( test )]
mod tests {
	use super::super::test_support::Town;
	use super::*;
	use crate::db::Page;

	fn page() -> Page {
		Page { limit: 40 , ..Page::default() }
	}

	fn home( town: &Town , who: &Account ) -> Vec<u64> {
		town.read( |cx| timelines::home( cx , who.id , &page() ) ).iter().map( |status| status.id ).collect()
	}

	#[test]
	fn a_post_reaches_who_it_should() {
		let town = Town::new();
		let [ ann , fan , other ] = [ "ann" , "fan" , "other" ].map( |name| town.person( name ) );
		town.follow( &fan , &ann );
		let open = town.post( &ann , "hello #World" , Visibility::Public );
		let closed = town.post( &ann , "for you" , Visibility::Private );
		let direct = town.post( &ann , "psst @other" , Visibility::Direct );
		assert_eq!( home( &town , &fan ) , [ closed.id , open.id ] );
		assert_eq!( home( &town , &ann ) , [ direct.id , closed.id , open.id ] );
		assert!( home( &town , &other ).is_empty() );
		let public = |local| {
			let shown = town.read( |cx| timelines::public( cx , Viewer::Account( other.id ) , local , false , &page() ) );
			shown.iter().map( |status| status.id ).collect::<Vec<_>>()
		};
		assert_eq!( ( public( true ) , public( false ) ) , ( vec![ open.id ] , vec![ open.id ] ) );
		let tagged = town.read( |cx| timelines::tag( cx , Viewer::Anonymous , "world" , false , false , &page() ) );
		assert_eq!( tagged.len() , 1 );
		assert_eq!( town.read( |cx| accounts::require( cx.tx , ann.id ) ).statuses , 2 , "a direct post is not counted" );
	}

	#[test]
	fn a_reply_to_a_stranger_stays_out_of_a_followers_home() {
		let town = Town::new();
		let [ ann , fan , other ] = [ "ann" , "fan" , "other" ].map( |name| town.person( name ) );
		town.follow( &fan , &ann );
		let first = town.post( &other , "first" , Visibility::Public );
		town.reply( &ann , "answer" , Visibility::Public , Some( &first ) );
		assert!( home( &town , &fan ).is_empty() );
		let own = town.post( &ann , "mine" , Visibility::Public );
		let more = town.reply( &ann , "and more" , Visibility::Public , Some( &own ) );
		assert_eq!( home( &town , &fan ) , [ more.id , own.id ] );
	}

	#[test]
	fn deleting_a_post_leaves_nothing_of_it() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		town.follow( &bob , &ann );
		let parent = town.post( &bob , "parent" , Visibility::Public );
		let status = town.reply( &ann , "hi @bob #tag" , Visibility::Public , Some( &parent ) );
		town.write( |cx| favourite( cx , &bob , status.id ) ).unwrap();
		town.write( |cx| bookmark( cx , &bob , status.id , true ) ).unwrap();
		let boost = town.write( |cx| reblog( cx , &bob , status.id , None ) ).unwrap();
		let after = town.read( |cx| seen( cx.tx , Viewer::Anonymous , status.id ) );
		assert_eq!( ( after.favourites , after.reblogs ) , ( 1 , 1 ) );
		assert!( town.write( |cx| delete( cx , &bob , status.id ) ).is_err() , "only its author" );
		town.write( |cx| delete( cx , &ann , status.id ) ).unwrap();
		town.read( |cx| {
			assert!( get( cx.tx , status.id )?.is_none() && get( cx.tx , boost.id )?.is_none() );
			for bucket in [ crate::db::MARKS , MARKED , MARKED_BY , TAG_STATUSES , REPLIES ] {
				assert!( cx.tx.keys_from( bucket , b"" )?.is_empty() , "{bucket:?}" );
			}
			Ok( () )
		} );
		assert_eq!( home( &town , &bob ) , [ parent.id ] );
		let [ ann , bob ] = [ &ann , &bob ].map( |who| town.read( |cx| accounts::require( cx.tx , who.id ) ) );
		assert_eq!( ( ann.statuses , bob.statuses ) , ( 0 , 1 ) );
	}

	#[test]
	fn an_edit_keeps_what_was_there() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let status = town.post( &ann , "one #a" , Visibility::Public );
		let change = |who: &Account , text: &str| {
			town.write( |cx| edit( cx , who , status.id , Edit { text: text.into() , ..Edit::default() } ) )
		};
		assert!( change( &bob , "mine now" ).is_err() );
		let after = change( &ann , "two #b @bob" ).unwrap();
		assert_eq!( after.versions[ 0 ].text , "one #a" );
		assert_eq!( after.mentions , [ bob.id ] );
		let tagged = |tag| town.read( |cx| timelines::tag( cx , Viewer::Anonymous , tag , false , false , &page() ) ).len();
		assert_eq!( ( tagged( "a" ) , tagged( "b" ) ) , ( 0 , 1 ) );
	}

	#[test]
	fn a_post_has_limits() {
		let town = Town::new();
		let ann = town.person( "ann" );
		let post = |text: String| {
			town.write( |cx| create( cx , &ann , Draft { text , ..Draft::default() } ) ).is_ok()
		};
		assert!( !post( "  ".into() ) );
		assert!( post( "x".repeat( 500 ) ) );
		assert!( !post( "x".repeat( 501 ) ) );
		assert!( !post( "#a1 ".repeat( 1 ) + &( 0..40 ).map( |n| format!( "#t{n} " ) ).collect::<String>() ) );
	}

	#[test]
	fn a_thread_reads_in_order() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let root = town.post( &ann , "root" , Visibility::Public );
		let one = town.reply( &bob , "one" , Visibility::Public , Some( &root ) );
		let two = town.reply( &ann , "two" , Visibility::Public , Some( &root ) );
		let under = town.reply( &ann , "under one" , Visibility::Public , Some( &one ) );
		let secret = town.reply( &bob , "secret" , Visibility::Direct , Some( &one ) );
		let ids = |list: Vec<Status>| list.iter().map( |status| status.id ).collect::<Vec<_>>();
		let ( above , below ) = town.read( |cx| context( cx.tx , Viewer::Anonymous , &root ) );
		assert!( above.is_empty() );
		assert_eq!( ids( below ) , [ one.id , under.id , two.id ] );
		let ( above , _ ) = town.read( |cx| context( cx.tx , Viewer::Account( bob.id ) , &secret ) );
		assert_eq!( ids( above ) , [ root.id , one.id ] );
	}
}
