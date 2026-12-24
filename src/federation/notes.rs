//! Posts from other servers, made into posts here.

use serde_json::Value;

use super::client::Remote;
use super::{ PUBLIC , actors , id_of , is_a , many , objects , text_of , was_deleted };
use crate::db::STATUSES;
use crate::errors::{ Result , not_found , refuse };
use crate::models::social::polls::{ Poll , PollOption };
use crate::models::social::visibility::{ Viewer , can_see };
use crate::models::social::{
	Account , Cx , Status , Visibility , accounts , graph , id_at , media , statuses , text,
};
use crate::social;
use crate::time::Time;

pub const TYPES: &[ &str ] =
	&[ "Note" , "Question" , "Article" , "Page" , "Image" , "Video" , "Audio" , "Event" ];
/// Posts above one that are fetched with it.
pub const THREAD: usize = 8;
const MAX_HTML: usize = 200_000;
const MAX_MEDIA: usize = 16;
const MAX_MENTIONS: usize = 50;
/// People nobody here knows yet that one post may bring in.
const MAX_NEW_PEOPLE: usize = 10;
const MAX_TAGS: usize = 30;
const MAX_OPTIONS: usize = 20;

pub fn visibility_of( value: &Value , author: &Account ) -> Visibility {
	let has = |name: &str , wanted: &dyn Fn( &str ) -> bool| {
		many( value.get( name ) ).into_iter().filter_map( id_of ).any( wanted )
	};
	let is_public = |id: &str| matches!( id , PUBLIC | "as:Public" | "Public" );
	let is_followers = |id: &str| !author.followers_uri.is_empty() && id == author.followers_uri;
	if has( "to" , &is_public ) {
		Visibility::Public
	} else if has( "cc" , &is_public ) {
		Visibility::Unlisted
	} else if has( "to" , &is_followers ) || has( "cc" , &is_followers ) {
		Visibility::Private
	} else {
		Visibility::Direct
	}
}

/// A post by its address, fetched with what it answers.
pub fn fetch( remote: &Remote , address: &str , depth: usize ) -> Result<Status> {
	if let Some( known ) = social::read( remote.app , remote.scope , "" , |cx| objects::status_at( cx , address ) )? {
		return Ok( known );
	}
	if remote.is_here( address ) {
		return Err( not_found( "Record not found" ).into() );
	}
	take( remote , &remote.object( address )? , depth )
}

/// Who wrote it, by address. Only its own server may say so.
fn author_of<'v>( remote: &Remote , value: &'v Value ) -> Result<&'v str> {
	let uri = id_of( value ).ok_or_else( || not_found( "Record not found" ) )?;
	let host = remote.check( uri )?;
	many( value.get( "attributedTo" ) )
		.into_iter()
		.filter_map( id_of )
		.find( |author| remote.host( author ).as_deref() == Some( host.as_str() ) )
		.ok_or_else( || refuse( 422 , "a post has to come from its author's server" ).into() )
}

/// Keeps a post. `value` has to have come from its server, or be signed by its
/// author.
pub fn take( remote: &Remote , value: &Value , depth: usize ) -> Result<Status> {
	if !is_a( value , TYPES ) {
		return Err( not_found( "Record not found" ).into() );
	}
	let uri = id_of( value ).ok_or_else( || not_found( "Record not found" ) )?.to_string();
	let author = actors::at( remote , author_of( remote , value )? )?;
	if !author.is_shown() {
		return Err( not_found( "Record not found" ).into() );
	}
	let people = people_of( remote , value )?;
	let parent = match value.get( "inReplyTo" ).and_then( id_of ) {
		Some( address ) if depth > 0 => fetch( remote , address , depth - 1 ).ok(),
		Some( address ) => social::read( remote.app , remote.scope , "" , |cx| objects::status_at( cx , address ) )?,
		None => None,
	};
	social::write( remote.app , remote.scope , "" , |cx| {
		if let Some( known ) = statuses::by_uri( cx.tx , &uri )? {
			return Ok( known );
		}
		if was_deleted( cx.tx , &uri )? {
			return Err( not_found( "Record not found" ).into() );
		}
		let author = accounts::shown( cx.tx , author.id )?;
		let made = actors::published( value );
		let mut status = Status {
			id: free_id( cx , made )?,
			account_id: author.id,
			created_at: Some( made ),
			visibility: visibility_of( value , &author ),
			uri: uri.clone(),
			..Status::default()
		};
		status.mentions = addressed( cx , value , &people , status.visibility )?;
		// Answering what its author cannot see would tell them it is there.
		if let Some( parent ) = &parent
			&& let Some( parent ) = statuses::get( cx.tx , parent.id )?
			&& parent.reblog_of.is_none()
			&& can_see( cx.tx , Viewer::Account( author.id ) , &parent )?
		{
			status.in_reply_to = Some( parent.id );
			status.in_reply_to_account = Some( parent.account_id );
		}
		fill( remote , cx , &author , value , &mut status )?;
		statuses::publish( cx , &author , &status )?;
		Ok( status )
	} )
}

/// An id for the time something was made that nothing has yet.
pub fn free_id( cx: &Cx , at: Time ) -> Result<u64> {
	loop {
		let id = id_at( at );
		if !cx.tx.has( STATUSES , id )? {
			return Ok( id );
		}
	}
}

/// The people a post names, those nobody here knew fetched. One that cannot be
/// found stays a link in the text.
fn people_of( remote: &Remote , value: &Value ) -> Result<Vec<u64>> {
	let mut people = Vec::new();
	let mut fetched = 0;
	let tags = many( value.get( "tag" ) ).into_iter().filter( |tag| is_a( tag , &[ "Mention" ] ) );
	for address in tags.filter_map( |tag| tag.get( "href" ).and_then( id_of ) ).take( MAX_MENTIONS ) {
		let known = social::read( remote.app , remote.scope , "" , |cx| objects::account_at( cx , address ) )?;
		let found = match known {
			Some( known ) => Some( known ),
			None if fetched < MAX_NEW_PEOPLE && !remote.is_here( address ) => {
				fetched += 1;
				actors::at( remote , address ).ok()
			}
			None => None,
		};
		if let Some( found ) = found.filter( |found| found.is_shown() && !people.contains( &found.id ) ) {
			people.push( found.id );
		}
	}
	Ok( people )
}

/// The people named, and of a post that is not open those here it was sent to:
/// they may see it, named or not.
fn addressed( cx: &Cx , value: &Value , named: &[ u64 ] , visibility: Visibility ) -> Result<Vec<u64>> {
	let mut people = named.to_vec();
	if matches!( visibility , Visibility::Private | Visibility::Direct ) {
		for address in [ "to" , "cc" ].iter().flat_map( |name| many( value.get( name ) ) ).filter_map( id_of ) {
			if let Some( found ) = objects::local_account( cx , address )?
				&& !people.contains( &found.id )
				&& people.len() < MAX_MENTIONS
			{
				people.push( found.id );
			}
		}
	}
	Ok( people )
}

/// The parts of a post that an edit may change.
fn fill( remote: &Remote , cx: &Cx , author: &Account , value: &Value , status: &mut Status ) -> Result<()> {
	let map = value.get( "contentMap" ).and_then( Value::as_object );
	let written = match value.get( "content" ).and_then( Value::as_str ) {
		Some( written ) => written,
		None => map.and_then( |map| map.values().find_map( Value::as_str ) ).unwrap_or_default(),
	};
	let url = many( value.get( "url" ) )
		.into_iter()
		.find_map( |url| url.as_str().or_else( || url.get( "href" )?.as_str() ) )
		.filter( |url| remote.host( url ).is_some() )
		.unwrap_or( &status.uri )
		.to_string();
	let mut html = if written.len() > MAX_HTML {
		text::escape( &text::plain( written ).chars().take( 10_000 ).collect::<String>() )
	} else {
		text::clean_html( written )
	};
	if !is_a( value , &[ "Note" , "Question" ] ) {
		let title = text::plain( text_of( value , "name" ) );
		let link = text::clean_html( &format!( "<p><a href=\"{0}\">{0}</a></p>" , text::escape( &url ) ) );
		html = format!( "<p><strong>{}</strong></p>{link}" , text::escape( &title ) );
	}

	let ( mut files , mut kept ) = ( Vec::new() , Vec::new() );
	for id in &status.media {
		kept.extend( media::get( cx.tx , *id )? );
	}
	for file in many( value.get( "attachment" ) ).into_iter().take( MAX_MEDIA ) {
		let address = file.get( "url" ).and_then( |url| url.as_str().or_else( || url.get( "href" )?.as_str() ) );
		let Some( address ) = address.filter( |address| remote.host( address ).is_some() ) else { continue };
		let kind = text_of( file , "mediaType" );
		let kind = if kind.starts_with( "image/" ) || ( kind.is_empty() && is_a( file , &[ "Image" ] ) ) {
			"image"
		} else if kind.starts_with( "video/" ) {
			"video"
		} else {
			// What cannot be shown here can still be opened there.
			html.push_str( &text::clean_html( &format!(
				"<p><a href=\"{}\">{}</a></p>",
				text::escape( address ),
				text::escape( if text_of( file , "name" ).is_empty() { address } else { text_of( file , "name" ) } ),
			) ) );
			continue;
		};
		let described = text_of( file , "name" );
		if let Some( own ) = kept.iter().find( |own| own.remote_url == address && own.description == described ) {
			files.push( own.id );
			continue;
		}
		let mut own = media::remote( cx.tx , author.id , address , kind , described , status.id )?;
		let size = |name: &str| file.get( name ).and_then( Value::as_u64 ).filter( |size| *size <= 30_000 );
		if let ( Some( width ) , Some( height ) ) = ( size( "width" ) , size( "height" ) ) {
			( own.width , own.height ) = ( width as u32 , height as u32 );
		}
		own.blurhash = Some( text_of( file , "blurhash" ) )
			.filter( |hash| ( 6..=200 ).contains( &hash.len() ) && hash.is_ascii() )
			.unwrap_or_default()
			.to_string();
		if let [ Some( x ) , Some( y ) ] = many( file.get( "focalPoint" ) ).iter().map( |own| own.as_f64() ).collect::<Vec<_>>()[ .. ] {
			own.focus = Some( ( x.clamp( -1.0 , 1.0 ) , y.clamp( -1.0 , 1.0 ) ) );
		}
		media::put( cx.tx , &own )?;
		files.push( own.id );
	}

	let mut tags: Vec<String> = Vec::new();
	for tag in many( value.get( "tag" ) ).into_iter().filter( |tag| is_a( tag , &[ "Hashtag" ] ) ) {
		let name = text_of( tag , "name" ).trim_start_matches( '#' );
		let is_good = ( 1..=100 ).contains( &name.chars().count() )
			&& name.chars().all( |c| c.is_alphanumeric() || c == '_' );
		if is_good && tags.len() < MAX_TAGS && tags.iter().all( |own| own.to_lowercase() != name.to_lowercase() ) {
			tags.push( name.to_string() );
		}
	}

	status.html = html;
	status.url = url;
	status.spoiler = text::plain( text_of( value , "summary" ) ).chars().take( 500 ).collect();
	if !is_a( value , &[ "Note" , "Question" ] ) {
		status.spoiler.clear();
	}
	status.sensitive =
		value.get( "sensitive" ).and_then( Value::as_bool ).unwrap_or( false ) || !status.spoiler.is_empty();
	status.language = map
		.filter( |map| map.len() == 1 )
		.and_then( |map| map.keys().next() )
		.map( |own| own.chars().take( 12 ).collect() )
		.unwrap_or_default();
	status.media = files;
	status.tags = tags;
	status.poll = poll_of( value );
	Ok( () )
}

fn poll_of( value: &Value ) -> Option<Poll> {
	if !is_a( value , &[ "Question" ] ) {
		return None;
	}
	let multiple = value.get( "anyOf" ).is_some_and( |own| !own.is_null() );
	let options: Vec<PollOption> = many( value.get( if multiple { "anyOf" } else { "oneOf" } ) )
		.into_iter()
		.take( MAX_OPTIONS )
		.map( |option| PollOption {
			title: text::plain( text_of( option , "name" ) ).chars().take( 200 ).collect(),
			votes: option
				.get( "replies" )
				.and_then( |replies| replies.get( "totalItems" ) )
				.and_then( Value::as_u64 )
				.unwrap_or( 0 )
				.min( 1 << 40 ),
		} )
		.collect();
	let time = |name: &str| Time::parse( text_of( value , name ) );
	let total = options.iter().map( |option| option.votes ).sum();
	( !options.is_empty() ).then( || Poll {
		voters: value.get( "votersCount" ).and_then( Value::as_u64 ).unwrap_or( total ).min( 1 << 40 ),
		options,
		multiple,
		hide_totals: false,
		expires_at: time( "closed" ).or_else( || time( "endTime" ) ),
	} )
}

/// Takes in how a post reads now. `value` as for `take`.
pub fn change( remote: &Remote , author: &Account , value: &Value ) -> Result<()> {
	let Some( uri ) = id_of( value ) else { return Ok( () ) };
	if !is_a( value , TYPES ) || author_of( remote , value )? != author.uri {
		return Ok( () );
	}
	let people = people_of( remote , value )?;
	social::write( remote.app , remote.scope , "" , |cx| {
		let Some( before ) = statuses::by_uri( cx.tx , uri )?.filter( |own| own.account_id == author.id ) else {
			return Ok( () );
		};
		let edited_at = Time::parse( text_of( value , "updated" ) ).map( |at| at.min( Time::now() ) );
		let is_edit = edited_at.is_some_and( |at| Some( at ) > before.edited_at.or( before.created_at ) );
		if !is_edit {
			// Only the votes were counted again.
			if let ( Some( own ) , Some( new ) ) = ( &before.poll , poll_of( value ) )
				&& own.same_options( &new )
			{
				statuses::update( cx.tx , before.id , |status| {
					status.poll = Some( new );
					Ok( () )
				} )?;
			}
			return Ok( () );
		}
		let mut after = before.clone();
		statuses::remember_version( &mut after );
		fill( remote , cx , author , value , &mut after )?;
		after.mentions = addressed( cx , value , &people , after.visibility )?;
		after.edited_at = edited_at;
		statuses::replace( cx , author , &before , &after )
	} )
}

/// Whether anyone here has a reason to get a post: they follow its author, it
/// names them, or it answers them.
pub fn concerns_us( cx: &Cx , author: Option<&Account> , value: &Value ) -> Result<bool> {
	if let Some( author ) = author
		&& !graph::follower_ids( cx.tx , author.id )?.is_empty()
	{
		return Ok( true );
	}
	if actors::names_someone_here( cx , value )? {
		return Ok( true );
	}
	let Some( parent ) = value.get( "inReplyTo" ).and_then( id_of ) else { return Ok( false ) };
	Ok( objects::status_at( cx , parent )?.is_some_and( |parent| parent.uri.is_empty() ) )
}
