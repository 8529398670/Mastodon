use macros::route;
use serde_json::{ Value , json };

use super::{ me , page , read , send_accounts , write };
use crate::errors::Result;
use crate::http::Ctx;
use crate::http::wire::Params;
use crate::models::social::entities;
use crate::models::social::lists::{ self , List , Replies };
use crate::models::social::visibility::Viewer;

#[route(
	"GET /api/v1/lists",
	summary = "The caller's lists",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:lists",
)]
fn all( c: &Ctx ) -> Result<Value> {
	read( c , |cx| Ok( lists::of( cx.tx , me( c , cx )?.id )?.iter().map( entities::list ).collect() ) )
}

#[route(
	"GET /api/v1/lists/{id}",
	summary = "One list",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:lists",
)]
fn one( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| Ok( entities::list( &lists::get( cx.tx , me( c , cx )?.id , p.id()? )? ) ) )
}

fn fill_in( list: &mut List , p: &Params ) {
	if let Some( title ) = p.text( "title" ) {
		list.title = title;
	}
	if let Some( policy ) = p.text( "replies_policy" ).and_then( |text| Replies::parse( &text ) ) {
		list.replies_policy = policy;
	}
	list.exclusive = p.flag( "exclusive" ).unwrap_or( list.exclusive );
}

#[route(
	"POST /api/v1/lists",
	summary = "Make a list",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:lists",
)]
fn create( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		let mut list = List { account_id: me( c , cx )?.id , ..List::default() };
		fill_in( &mut list , &p );
		lists::save( cx.tx , &mut list )?;
		Ok( entities::list( &list ) )
	} )
}

#[route(
	"PUT /api/v1/lists/{id}",
	summary = "Change a list",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:lists",
)]
fn change( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		let mut list = lists::get( cx.tx , me( c , cx )?.id , p.id()? )?;
		fill_in( &mut list , &p );
		lists::save( cx.tx , &mut list )?;
		Ok( entities::list( &list ) )
	} )
}

#[route(
	"DELETE /api/v1/lists/{id}",
	summary = "Delete a list",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:lists",
)]
fn delete( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		lists::delete( cx.tx , me( c , cx )?.id , p.id()? )?;
		Ok( json!( {} ) )
	} )
}

#[route(
	"GET /api/v1/lists/{id}/accounts",
	summary = "Who is on a list",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:lists",
)]
fn members( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let list = lists::get( cx.tx , own.id , p.id()? )?;
		let mut page = page( &p , 40 , 80 );
		if p.number( "limit" ) == Some( 0 ) {
			page.limit = usize::MAX;
		}
		send_accounts( c , cx , Viewer::Account( own.id ) , &page , lists::members( cx.tx , list.id )? )
	} )
}

#[route(
	"POST /api/v1/lists/{id}/accounts",
	summary = "Put accounts on a list",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:lists",
)]
fn add( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		lists::add( cx , me( c , cx )?.id , p.id()? , &p.numbers( "account_ids" ) )?;
		Ok( json!( {} ) )
	} )
}

#[route(
	"DELETE /api/v1/lists/{id}/accounts",
	summary = "Take accounts off a list",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:lists",
)]
fn remove( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		lists::remove( cx.tx , me( c , cx )?.id , p.id()? , &p.numbers( "account_ids" ) )?;
		Ok( json!( {} ) )
	} )
}
