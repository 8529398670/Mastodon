use macros::route;
use serde_json::{ Value , json };

use super::{ me , page , read , send_accounts , viewer , write };
use crate::db::{ IDEMPOTENCY , SCHEDULED , Tx , pair };
use crate::encryption::sha256_hex;
use crate::errors::Result;
use crate::http::Ctx;
use crate::http::wire::{ Params , as_text };
use crate::models::social::entities::{ Render , maybe_iso };
use crate::models::social::polls::PollDraft;
use crate::models::social::statuses::{ self , Draft , Edit , Mark , Status , Visibility };
use crate::models::social::visibility::Viewer;
use crate::models::social::{ Account , Cx , media , new_id , no_record , unprocessable };
use crate::security::Via;
use crate::time::Time;

/// A post waiting for its time.
#[derive( Debug , Clone , Default , serde::Serialize , serde::Deserialize )]
#[serde( default )]
pub struct Scheduled {
	pub id: u64,
	pub account_id: u64,
	pub at: Option<Time>,
	pub draft: Draft,
}

/// A post is written at least this long ahead.
const SOONEST: i64 = 300;
const MOST_SCHEDULED: usize = 300;

fn poll_of( p: &Params ) -> Option<PollDraft> {
	let poll = p.inner( "poll" )?;
	Some( PollDraft {
		options: poll.list( "options" ),
		multiple: poll.is( "multiple" ),
		hide_totals: poll.is( "hide_totals" ),
		expires_in: poll.number( "expires_in" ).and_then( |n| i64::try_from( n ).ok() ).unwrap_or( 0 ),
	} )
	.filter( |poll| !poll.options.is_empty() )
}

fn draft_of( c: &Ctx , p: &Params ) -> Result<Draft> {
	let visibility = match p.filled( "visibility" ) {
		Some( text ) => Some( Visibility::parse( &text ).ok_or_else( || {
			unprocessable( "Validation failed: Visibility is not included in the list" )
		} )? ),
		None => None,
	};
	let in_reply_to = match p.filled( "in_reply_to_id" ) {
		Some( text ) => Some( text.parse().map_err( |_| no_record() )? ),
		None => None,
	};
	let actor = c.actor.borrow();
	let app = match actor.as_ref().map( |actor| &actor.via ) {
		Some( Via::OAuth( token ) ) => ( token.app_name.clone() , token.app_website.clone() ),
		_ => Default::default(),
	};
	Ok( Draft {
		text: p.text( "status" ).unwrap_or_default(),
		spoiler: p.text( "spoiler_text" ).unwrap_or_default(),
		sensitive: p.flag( "sensitive" ),
		visibility,
		language: p.filled( "language" ).unwrap_or_default(),
		in_reply_to,
		media: p.numbers( "media_ids" ),
		poll: poll_of( p ),
		app_name: app.0,
		app_website: app.1,
	} )
}

fn show( cx: &Cx , viewer: u64 , status: &Status ) -> Result<Value> {
	Render::new( cx , Viewer::Account( viewer ) )?.status( status )
}

/// What an app sent before under the same key, so a retry posts nothing twice.
fn idempotency_key( c: &Ctx , account: u64 ) -> Option<Vec<u8>> {
	let key = c.header( "idempotency-key" ).filter( |key| !key.is_empty() )?;
	Some( [ &account.to_be_bytes()[ .. ] , sha256_hex( key.as_bytes() ).as_bytes() ].concat() )
}

#[route(
	"POST /api/v1/statuses",
	summary = "Post",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:statuses",
)]
fn create( c: &Ctx , p: Params ) -> Result<Value> {
	let draft = draft_of( c , &p )?;
	let at = match p.filled( "scheduled_at" ) {
		Some( text ) => Some( Time::parse( &text ).ok_or_else( || {
			unprocessable( "Validation failed: Scheduled at is not a time" )
		} )? ),
		None => None,
	};
	write( c , |cx| {
		let own = me( c , cx )?;
		if let Some( at ) = at {
			return schedule( cx , &own , draft , at );
		}
		let key = idempotency_key( c , own.id );
		if let Some( key ) = &key
			&& let Some( ( id , _ ) ) = cx.tx.get::<( u64 , Time )>( IDEMPOTENCY , key )?
			&& let Some( earlier ) = statuses::get( cx.tx , id )?
		{
			return show( cx , own.id , &earlier );
		}
		let status = statuses::create( cx , &own , draft )?;
		if let Some( key ) = &key {
			cx.tx.put( IDEMPOTENCY , key , &( status.id , Time::now() ) )?;
		}
		show( cx , own.id , &status )
	} )
}

fn schedule( cx: &Cx , own: &Account , draft: Draft , at: Time ) -> Result<Value> {
	if at < Time::now().plus_seconds( SOONEST ) {
		return Err( unprocessable( "Validation failed: The scheduled date must be in the future" ).into() );
	}
	if cx.tx.keys_from( SCHEDULED , &own.id.to_be_bytes() )?.len() >= MOST_SCHEDULED {
		return Err( unprocessable( "Validation failed: You have too many scheduled posts" ).into() );
	}
	statuses::check( cx , own , draft.clone() )?;
	let scheduled = Scheduled { id: new_id() , account_id: own.id , at: Some( at ) , draft };
	media::attach( cx.tx , own.id , &scheduled.draft.media , scheduled.id )?;
	cx.tx.put( SCHEDULED , pair( own.id , scheduled.id ) , &scheduled )?;
	scheduled_json( cx , &scheduled )
}

fn scheduled_json( cx: &Cx , own: &Scheduled ) -> Result<Value> {
	let render = Render::new( cx , Viewer::Account( own.account_id ) )?;
	let mut files = Vec::new();
	for id in &own.draft.media {
		files.extend( media::get( cx.tx , *id )?.map( |media| render.media( &media ) ) );
	}
	let draft = &own.draft;
	Ok( json!( {
		"id": own.id.to_string(),
		"scheduled_at": maybe_iso( own.at ),
		"params": {
			"text": draft.text,
			"poll": draft.poll.as_ref().map( |poll| json!( {
				"options": poll.options , "multiple": poll.multiple,
				"hide_totals": poll.hide_totals , "expires_in": poll.expires_in,
			} ) ),
			"media_ids": draft.media.iter().map( ToString::to_string ).collect::<Vec<_>>(),
			"sensitive": draft.sensitive,
			"spoiler_text": draft.spoiler,
			"visibility": draft.visibility.map( Visibility::as_str ),
			"in_reply_to_id": draft.in_reply_to.map( |id| id.to_string() ),
			"language": draft.language,
			"application_id": 0,
			"scheduled_at": null,
			"idempotency": null,
			"with_rate_limit": false,
		},
		"media_attachments": files,
	} ) )
}

fn scheduled( tx: &Tx , owner: u64 , id: u64 ) -> Result<Scheduled> {
	tx.get( SCHEDULED , pair( owner , id ) )?.ok_or_else( || no_record().into() )
}

#[route(
	"GET /api/v1/scheduled_statuses",
	summary = "Posts waiting for their time",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:statuses",
)]
fn list_scheduled( c: &Ctx ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let rows = cx.tx.entries_from::<Scheduled>( SCHEDULED , &own.id.to_be_bytes() )?;
		let shown: Result<Vec<Value>> = rows.iter().map( |( _ , row )| scheduled_json( cx , row ) ).collect();
		Ok( shown?.into() )
	} )
}

#[route(
	"GET /api/v1/scheduled_statuses/{id}",
	summary = "A post waiting for its time",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:statuses",
)]
fn get_scheduled( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| scheduled_json( cx , &scheduled( cx.tx , me( c , cx )?.id , p.id()? )? ) )
}

#[route(
	"PUT /api/v1/scheduled_statuses/{id}",
	summary = "Change when a post goes out",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:statuses",
)]
fn move_scheduled( c: &Ctx , p: Params ) -> Result<Value> {
	let at = p.filled( "scheduled_at" ).and_then( |text| Time::parse( &text ) );
	write( c , |cx| {
		let own = me( c , cx )?;
		let mut row = scheduled( cx.tx , own.id , p.id()? )?;
		if at.is_none_or( |at| at < Time::now().plus_seconds( SOONEST ) ) {
			return Err( unprocessable( "Validation failed: The scheduled date must be in the future" ).into() );
		}
		row.at = at;
		cx.tx.put( SCHEDULED , pair( own.id , row.id ) , &row )?;
		scheduled_json( cx , &row )
	} )
}

#[route(
	"DELETE /api/v1/scheduled_statuses/{id}",
	summary = "Drop a post that is waiting",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:statuses",
)]
fn drop_scheduled( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		let own = me( c , cx )?;
		let row = scheduled( cx.tx , own.id , p.id()? )?;
		for id in &row.draft.media {
			media::detach( cx.tx , *id )?;
		}
		cx.tx.delete( SCHEDULED , pair( own.id , row.id ) )?;
		Ok( json!( {} ) )
	} )
}

/// Posts whose time has come. Answers how many went out.
pub fn publish_due( cx: &Cx ) -> Result<usize> {
	let mut done = 0;
	for ( key , _ ) in due_rows( cx.tx )? {
		let Some( row ) = cx.tx.get::<Scheduled>( SCHEDULED , &key )? else { continue };
		cx.tx.delete( SCHEDULED , &key )?;
		for id in &row.draft.media {
			media::detach( cx.tx , *id )?;
		}
		let Some( own ) = crate::models::social::accounts::get( cx.tx , row.account_id )? else { continue };
		if own.is_shown() {
			// What it answers may be gone by now: then it is not sent.
			match statuses::create( cx , &own , row.draft ) {
				Ok( _ ) => done += 1,
				Err( err ) if crate::errors::as_refusal( &err ).is_some() => {}
				Err( err ) => return Err( err ),
			}
		}
	}
	Ok( done )
}

/// Ends of polls sit under account 0 and are another kind of row.
fn due_rows( tx: &Tx ) -> Result<Vec<( Vec<u8> , Time )>> {
	let mut due = Vec::new();
	for key in tx.keys_from( SCHEDULED , b"" )? {
		if key.starts_with( &0_u64.to_be_bytes() ) {
			continue;
		}
		if let Some( row ) = tx.get::<Scheduled>( SCHEDULED , &key )?
			&& let Some( at ) = row.at.filter( |at| at.is_past() )
		{
			due.push( ( key , at ) );
		}
	}
	Ok( due )
}

#[route(
	"GET /api/v1/statuses/{id}",
	summary = "One post",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:statuses",
)]
fn one( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		Render::new( cx , viewer )?.status( &statuses::seen( cx.tx , viewer , p.id()? )? )
	} )
}

#[route(
	"GET /api/v1/statuses",
	summary = "Several posts",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:statuses",
)]
fn several( c: &Ctx , p: Params ) -> Result<Value> {
	let mut ids = p.numbers( "id" );
	ids.truncate( 40 );
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let render = Render::new( cx , viewer )?;
		let mut out = Vec::new();
		for id in ids {
			if let Ok( status ) = statuses::seen( cx.tx , viewer , id ) {
				out.push( render.status( &status )? );
			}
		}
		Ok( out.into() )
	} )
}

#[route(
	"PUT /api/v1/statuses/{id}",
	summary = "Change a post",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:statuses",
)]
fn edit( c: &Ctx , p: Params ) -> Result<Value> {
	let media_changes = p
		.items( "media_attributes" )
		.into_iter()
		.filter_map( |item| {
			let Value::Object( item ) = item else { return None };
			let item = Params( item );
			let focus = item.text( "focus" ).and_then( |text| media::parse_focus( &text ) );
			Some( ( item.number( "id" )? , item.text( "description" ) , focus ) )
		} )
		.collect();
	let edit = Edit {
		text: p.text( "status" ).unwrap_or_default(),
		spoiler: p.text( "spoiler_text" ).unwrap_or_default(),
		sensitive: p.is( "sensitive" ),
		language: p.filled( "language" ),
		media: p.numbers( "media_ids" ),
		media_changes,
		poll: poll_of( &p ),
	};
	write( c , |cx| {
		let own = me( c , cx )?;
		let status = statuses::edit( cx , &own , p.id()? , edit )?;
		show( cx , own.id , &status )
	} )
}

#[route(
	"DELETE /api/v1/statuses/{id}",
	summary = "Delete a post",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:statuses",
)]
fn delete( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		let own = me( c , cx )?;
		let id = p.id()?;
		let status = statuses::get( cx.tx , id )?
			.filter( |status| status.account_id == own.id )
			.ok_or_else( no_record )?;
		// With what was typed, so an app can offer to write it again.
		let mut out = show( cx , own.id , &status )?;
		out[ "text" ] = status.text.clone().into();
		statuses::delete( cx , &own , id )?;
		Ok( out )
	} )
}

#[route(
	"GET /api/v1/statuses/{id}/source",
	summary = "What was typed",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:statuses",
)]
fn source( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let status = statuses::get( cx.tx , p.id()? )?
			.filter( |status| status.account_id == own.id )
			.ok_or_else( no_record )?;
		Ok( json!( { "id": status.id.to_string() , "text": status.text , "spoiler_text": status.spoiler } ) )
	} )
}

#[route(
	"GET /api/v1/statuses/{id}/history",
	summary = "How a post read before",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:statuses",
)]
fn history( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let status = statuses::seen( cx.tx , viewer , p.id()? )?;
		Ok( Render::new( cx , viewer )?.history( &status )?.into() )
	} )
}

#[route(
	"GET /api/v1/statuses/{id}/context",
	summary = "What a post answers, and what answers it",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:statuses",
)]
fn context( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let status = statuses::seen( cx.tx , viewer , p.id()? )?;
		let ( above , below ) = statuses::context( cx.tx , viewer , &status )?;
		let render = Render::new( cx , viewer )?;
		Ok( json!( { "ancestors": render.statuses( &above )? , "descendants": render.statuses( &below )? } ) )
	} )
}

fn marked_by( c: &Ctx , p: &Params , mark: Mark ) -> Result<Value> {
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let status = statuses::seen( cx.tx , viewer , p.id()? )?;
		let people = statuses::marked_by( cx.tx , mark , status.id )?;
		let ids = people.into_iter().map( |( _ , account )| account ).collect();
		send_accounts( c , cx , viewer , &page( p , 40 , 80 ) , ids )
	} )
}

#[route(
	"GET /api/v1/statuses/{id}/reblogged_by",
	summary = "Who boosted a post",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:statuses",
)]
fn reblogged_by( c: &Ctx , p: Params ) -> Result<Value> {
	marked_by( c , &p , Mark::Reblog )
}

#[route(
	"GET /api/v1/statuses/{id}/favourited_by",
	summary = "Who favourited a post",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:statuses",
)]
fn favourited_by( c: &Ctx , p: Params ) -> Result<Value> {
	marked_by( c , &p , Mark::Favourite )
}

/// Does one thing to a post and shows how it is after.
fn act( c: &Ctx , p: &Params , work: impl FnOnce( &Cx , &Account , u64 ) -> Result<Status> ) -> Result<Value> {
	write( c , |cx| {
		let own = me( c , cx )?;
		let status = work( cx , &own , p.id()? )?;
		show( cx , own.id , &status )
	} )
}

macro_rules! action {
	( $name:ident , $address:literal , $summary:literal , $scope:literal , $work:expr ) => {
		#[route( $address , summary = $summary , tag = "Mastodon" , wire = "mastodon" , scope = $scope )]
		fn $name( c: &Ctx , p: Params ) -> Result<Value> {
			act( c , &p , $work )
		}
	};
}

action!( favourite , "POST /api/v1/statuses/{id}/favourite" , "Favourite a post" , "write:favourites" , statuses::favourite );
action!( unfavourite , "POST /api/v1/statuses/{id}/unfavourite" , "Take a favourite back" , "write:favourites" , statuses::unfavourite );
action!( unreblog , "POST /api/v1/statuses/{id}/unreblog" , "Take a boost back" , "write:statuses" , statuses::unreblog );
action!( bookmark , "POST /api/v1/statuses/{id}/bookmark" , "Bookmark a post" , "write:bookmarks",
	|cx , own , id| statuses::bookmark( cx , own , id , true ) );
action!( unbookmark , "POST /api/v1/statuses/{id}/unbookmark" , "Remove a bookmark" , "write:bookmarks",
	|cx , own , id| statuses::bookmark( cx , own , id , false ) );
action!( pin , "POST /api/v1/statuses/{id}/pin" , "Pin a post to the profile" , "write:accounts",
	|cx , own , id| statuses::pin( cx , own , id , true ) );
action!( unpin , "POST /api/v1/statuses/{id}/unpin" , "Unpin a post" , "write:accounts",
	|cx , own , id| statuses::pin( cx , own , id , false ) );
action!( mute , "POST /api/v1/statuses/{id}/mute" , "Hear no more of a thread" , "write:mutes",
	|cx , own , id| statuses::mute_thread( cx , own , id , true ) );
action!( unmute , "POST /api/v1/statuses/{id}/unmute" , "Hear of a thread again" , "write:mutes",
	|cx , own , id| statuses::mute_thread( cx , own , id , false ) );

#[route(
	"POST /api/v1/statuses/{id}/reblog",
	summary = "Boost a post",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:statuses",
)]
fn reblog( c: &Ctx , p: Params ) -> Result<Value> {
	let visibility = p.filled( "visibility" ).and_then( |text| Visibility::parse( &text ) );
	act( c , &p , |cx , own , id| statuses::reblog( cx , own , id , visibility ) )
}

#[route(
	"GET /api/v1/polls/{id}",
	summary = "A poll",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:statuses",
)]
fn poll( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let status = statuses::seen( cx.tx , viewer , p.id()? )?;
		if status.poll.is_none() {
			return Err( no_record().into() );
		}
		Render::new( cx , viewer )?.poll( &status )
	} )
}

#[route(
	"POST /api/v1/polls/{id}/votes",
	summary = "Vote",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:statuses",
)]
fn vote( c: &Ctx , p: Params ) -> Result<Value> {
	let choices: Vec<usize> = p
		.items( "choices" )
		.iter()
		.filter_map( |choice| as_text( choice )?.trim().parse().ok() )
		.collect();
	write( c , |cx| {
		let own = me( c , cx )?;
		let status = statuses::vote( cx , &own , p.id()? , &choices )?;
		Render::new( cx , Viewer::Account( own.id ) )?.poll( &status )
	} )
}
