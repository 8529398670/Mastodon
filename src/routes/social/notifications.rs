use macros::route;
use serde_json::{ Value , json };

use super::{ link , me , page , read , write };
use crate::errors::Result;
use crate::http::Ctx;
use crate::http::wire::Params;
use crate::models::social::entities::Render;
use crate::models::social::notifications::{ self , Wanted };
use crate::models::social::visibility::Viewer;

fn wanted( p: &Params ) -> Wanted {
	Wanted {
		kinds: p.list( "types" ),
		but_kinds: p.list( "exclude_types" ),
		from: p.number( "account_id" ),
	}
}

#[route(
	"GET /api/v1/notifications",
	summary = "What the caller was told",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:notifications",
)]
fn list( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let page = page( &p , 40 , 80 );
		let found = notifications::list( cx , own.id , &wanted( &p ) , &page )?;
		let ids = found.first().zip( found.last() ).map( |( first , last )| ( first.id , last.id ) );
		link( c , ids , found.len() >= page.limit );
		let render = Render::new( cx , Viewer::Account( own.id ) )?;
		let shown: Result<Vec<Value>> = found.iter().map( |told| render.notification( told ) ).collect();
		Ok( shown?.into() )
	} )
}

/// The newer form of the list. Each notification is a group of its own.
#[route(
	"GET /api/v2/notifications",
	summary = "What the caller was told, in groups",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:notifications",
)]
fn grouped( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let page = page( &p , 40 , 80 );
		let found = notifications::list( cx , own.id , &wanted( &p ) , &page )?;
		let ids = found.first().zip( found.last() ).map( |( first , last )| ( first.id , last.id ) );
		link( c , ids , found.len() >= page.limit );
		let render = Render::new( cx , Viewer::Account( own.id ) )?;
		let ( mut accounts , mut statuses , mut groups ) = ( Vec::new() , Vec::new() , Vec::new() );
		let add = |list: &mut Vec<Value> , item: Value| {
			if !item.is_null() && list.iter().all( |own| own[ "id" ] != item[ "id" ] ) {
				list.push( item );
			}
		};
		for told in &found {
			let mut shown = render.notification( told )?;
			let account = shown[ "account" ].take();
			let status = shown.get_mut( "status" ).map( Value::take ).unwrap_or_default();
			let mut group = json!( {
				"group_key": shown[ "group_key" ],
				"notifications_count": 1,
				"type": shown[ "type" ],
				"most_recent_notification_id": told.id,
				"page_min_id": told.id.to_string(),
				"page_max_id": told.id.to_string(),
				"latest_page_notification_at": shown[ "created_at" ],
				"sample_account_ids": [ account[ "id" ] ],
			} );
			if let Some( id ) = status.get( "id" ) {
				group[ "status_id" ] = id.clone();
			}
			if let Some( report ) = shown.get( "report" ) {
				group[ "report" ] = report.clone();
			}
			add( &mut accounts , account );
			add( &mut statuses , status );
			groups.push( group );
		}
		Ok( json!( { "accounts": accounts , "statuses": statuses , "notification_groups": groups } ) )
	} )
}

fn unread( c: &Ctx , p: &Params ) -> Result<Value> {
	let most = p.number( "limit" ).unwrap_or( 100 ).clamp( 1 , 1000 ) as usize;
	read( c , |cx| Ok( json!( { "count": notifications::unread( cx , me( c , cx )?.id , most )? } ) ) )
}

#[route(
	"GET /api/v1/notifications/unread_count",
	summary = "How many the caller has not read",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:notifications",
)]
fn unread_v1( c: &Ctx , p: Params ) -> Result<Value> {
	unread( c , &p )
}

#[route(
	"GET /api/v2/notifications/unread_count",
	summary = "How many groups the caller has not read",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:notifications",
)]
fn unread_v2( c: &Ctx , p: Params ) -> Result<Value> {
	unread( c , &p )
}

/// Nothing is held back here, so there is never anything to review.
#[route(
	"GET /api/v2/notifications/policy",
	summary = "Which notifications are held back",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:notifications",
)]
fn policy( _c: &Ctx ) -> Result<Value> {
	Ok( json!( {
		"for_not_following": "accept",
		"for_not_followers": "accept",
		"for_new_accounts": "accept",
		"for_private_mentions": "accept",
		"for_limited_accounts": "drop",
		"summary": { "pending_requests_count": 0 , "pending_notifications_count": 0 },
	} ) )
}

#[route(
	"GET /api/v1/notifications/{id}",
	summary = "One notification",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:notifications",
)]
fn one( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let told = notifications::get( cx.tx , own.id , p.id()? )?;
		if !notifications::still_stands( cx.tx , &told )? {
			return Err( crate::models::social::no_record().into() );
		}
		Render::new( cx , Viewer::Account( own.id ) )?.notification( &told )
	} )
}

#[route(
	"POST /api/v1/notifications/clear",
	summary = "Drop every notification",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:notifications",
)]
fn clear( c: &Ctx ) -> Result<Value> {
	write( c , |cx| {
		notifications::clear( cx.tx , me( c , cx )?.id )?;
		Ok( json!( {} ) )
	} )
}

#[route(
	"POST /api/v1/notifications/{id}/dismiss",
	summary = "Drop one notification",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:notifications",
)]
fn dismiss( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		notifications::dismiss( cx.tx , me( c , cx )?.id , p.id()? )?;
		Ok( json!( {} ) )
	} )
}

#[route(
	"GET /api/v1/conversations",
	summary = "Direct conversations",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:statuses",
)]
fn conversations( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let page = page( &p , 20 , 40 );
		let found = notifications::conversations( cx.tx , own.id , &page )?;
		let ids = found.first().zip( found.last() ).map( |( first , last )| ( first.1.id , last.1.id ) );
		link( c , ids , found.len() >= page.limit );
		let render = Render::new( cx , Viewer::Account( own.id ) )?;
		let shown: Result<Vec<Value>> =
			found.iter().map( |( own , last )| render.conversation( own , last ) ).collect();
		Ok( shown?.into() )
	} )
}

#[route(
	"POST /api/v1/conversations/{id}/read",
	summary = "Mark a conversation as read",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:conversations",
)]
fn read_conversation( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		let own = me( c , cx )?;
		let read = notifications::read_conversation( cx.tx , own.id , p.id()? )?;
		let last = notifications::last_of( cx.tx , &read )?.ok_or_else( crate::models::social::no_record )?;
		Render::new( cx , Viewer::Account( own.id ) )?.conversation( &read , &last )
	} )
}

#[route(
	"DELETE /api/v1/conversations/{id}",
	summary = "Remove a conversation from the list",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:conversations",
)]
fn drop_conversation( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		notifications::drop_conversation( cx.tx , me( c , cx )?.id , p.id()? )?;
		Ok( json!( {} ) )
	} )
}
