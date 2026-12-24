use macros::route;
use serde_json::Value;

use super::{ link , me , page , read , send_statuses , viewer , write };
use crate::errors::Result;
use crate::http::Ctx;
use crate::http::wire::Params;
use crate::models::social::entities::Render;
use crate::models::social::statuses::{ self , Mark };
use crate::models::social::timelines;
use crate::models::social::visibility::Viewer;

#[route(
	"GET /api/v1/timelines/home",
	summary = "Posts of the people someone follows",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:statuses",
)]
fn home( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let page = page( &p , 20 , 40 );
		send_statuses( c , cx , Viewer::Account( own.id ) , &page , &timelines::home( cx , own.id , &page )? )
	} )
}

#[route(
	"GET /api/v1/timelines/public",
	summary = "Public posts, from here or from everywhere",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:statuses",
)]
fn public( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let page = page( &p , 20 , 40 );
		// With federation off everything there is comes from here.
		let local = p.is( "local" ) || !cx.env.federates();
		let list = timelines::public( cx , viewer , local , p.is( "only_media" ) , &page )?;
		send_statuses( c , cx , viewer , &page , &list )
	} )
}

#[route(
	"GET /api/v1/timelines/tag/{name}",
	summary = "Public posts with a hashtag",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:statuses",
)]
fn tagged( c: &Ctx , p: Params ) -> Result<Value> {
	let name = p.text( "name" ).unwrap_or_default();
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let page = page( &p , 20 , 40 );
		let list = timelines::tag( cx , viewer , &name , p.is( "local" ) , p.is( "only_media" ) , &page )?;
		send_statuses( c , cx , viewer , &page , &list )
	} )
}

#[route(
	"GET /api/v1/timelines/list/{id}",
	summary = "Posts of the people on a list",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:lists",
)]
fn list( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let page = page( &p , 20 , 40 );
		let list = timelines::list( cx , own.id , p.id()? , &page )?;
		send_statuses( c , cx , Viewer::Account( own.id ) , &page , &list )
	} )
}

fn marked( c: &Ctx , p: &Params , mark: Mark ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let page = page( p , 20 , 40 );
		let found = timelines::marked( cx , own.id , mark , &page )?;
		let ids = found.first().zip( found.last() ).map( |( first , last )| ( first.0 , last.0 ) );
		link( c , ids , found.len() >= page.limit );
		let render = Render::new( cx , Viewer::Account( own.id ) )?;
		let list: Vec<_> = found.into_iter().map( |( _ , status )| status ).collect();
		Ok( render.statuses( &list )?.into() )
	} )
}

#[route(
	"GET /api/v1/favourites",
	summary = "Posts someone favourited",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:favourites",
)]
fn favourites( c: &Ctx , p: Params ) -> Result<Value> {
	marked( c , &p , Mark::Favourite )
}

#[route(
	"GET /api/v1/bookmarks",
	summary = "Posts someone bookmarked",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:bookmarks",
)]
fn bookmarks( c: &Ctx , p: Params ) -> Result<Value> {
	marked( c , &p , Mark::Bookmark )
}

#[route(
	"GET /api/v1/tags/{name}",
	summary = "A hashtag",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn tag( c: &Ctx , p: Params ) -> Result<Value> {
	let name = p.text( "name" ).unwrap_or_default();
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let tag = statuses::tag( cx.tx , &name )?
			.unwrap_or_else( || statuses::Tag { id: 0 , name: name.clone() } );
		Render::new( cx , viewer )?.tag( &tag )
	} )
}

#[route(
	"GET /api/v1/followed_tags",
	summary = "The hashtags someone follows",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:follows",
)]
fn followed_tags( c: &Ctx ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let render = Render::new( cx , Viewer::Account( own.id ) )?;
		let shown: Result<Vec<Value>> =
			timelines::followed_tags( cx.tx , own.id )?.iter().map( |tag| render.tag( tag ) ).collect();
		Ok( shown?.into() )
	} )
}

fn follow( c: &Ctx , p: &Params , on: bool ) -> Result<Value> {
	let name = p.text( "name" ).unwrap_or_default();
	write( c , |cx| {
		let own = me( c , cx )?;
		let is_tag = !name.is_empty() && name.chars().all( |c| c.is_alphanumeric() || c == '_' );
		if !is_tag || name.chars().count() > 100 {
			return Err( crate::models::social::no_record().into() );
		}
		let tag = timelines::follow_tag( cx.tx , own.id , &name , on )?;
		Render::new( cx , Viewer::Account( own.id ) )?.tag( &tag )
	} )
}

#[route(
	"POST /api/v1/tags/{name}/follow",
	summary = "Follow a hashtag",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:follows",
)]
fn follow_tag( c: &Ctx , p: Params ) -> Result<Value> {
	follow( c , &p , true )
}

#[route(
	"POST /api/v1/tags/{name}/unfollow",
	summary = "Stop following a hashtag",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:follows",
)]
fn unfollow_tag( c: &Ctx , p: Params ) -> Result<Value> {
	follow( c , &p , false )
}
