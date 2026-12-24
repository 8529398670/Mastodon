//! Filters, in the form newer apps use and in the one older apps do.

use macros::route;
use serde_json::{ Value , json };

use super::{ me , read , write };
use crate::errors::Result;
use crate::http::Ctx;
use crate::http::wire::Params;
use crate::models::social::entities::{ self , maybe_iso };
use crate::models::social::filters::{ self , Filter , FilteredStatus , Keyword };
use crate::models::social::no_record;
use crate::time::Time;

fn expiry( p: &Params , before: Option<Time> ) -> Option<Time> {
	if !p.has( "expires_in" ) {
		return before;
	}
	let seconds = p.number( "expires_in" ).and_then( |n| i64::try_from( n ).ok() ).filter( |n| *n > 0 )?;
	Some( Time::now().plus_seconds( seconds.min( 10 * 365 * 86_400 ) ) )
}

fn fill_in( filter: &mut Filter , p: &Params ) {
	if let Some( title ) = p.text( "title" ) {
		filter.title = title;
	}
	if p.has( "context" ) {
		filter.context = p.list( "context" );
	}
	if let Some( action ) = p.filled( "filter_action" ) {
		filter.action = action;
	}
	filter.expires_at = expiry( p , filter.expires_at );
	for item in p.items( "keywords_attributes" ) {
		let Value::Object( item ) = item else { continue };
		let item = Params( item );
		let id = item.number( "id" ).unwrap_or( 0 );
		let at = filter.keywords.iter().position( |own| own.id == id && id != 0 );
		if item.is( "_destroy" ) {
			if let Some( at ) = at {
				filter.keywords.remove( at );
			}
			continue;
		}
		let text = item.text( "keyword" );
		let whole_word = item.flag( "whole_word" );
		match at {
			Some( at ) => {
				let own = &mut filter.keywords[ at ];
				own.keyword = text.unwrap_or_else( || own.keyword.clone() );
				own.whole_word = whole_word.unwrap_or( own.whole_word );
			}
			None => filter.keywords.push( Keyword {
				id: 0,
				keyword: text.unwrap_or_default(),
				whole_word: whole_word.unwrap_or( false ),
			} ),
		}
	}
}

#[route(
	"GET /api/v2/filters",
	summary = "The caller's filters",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:filters",
)]
fn all( c: &Ctx ) -> Result<Value> {
	read( c , |cx| Ok( filters::of( cx.tx , me( c , cx )?.id )?.iter().map( entities::filter ).collect() ) )
}

#[route(
	"GET /api/v2/filters/{id}",
	summary = "One filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:filters",
)]
fn one( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| Ok( entities::filter( &filters::get( cx.tx , me( c , cx )?.id , p.id()? )? ) ) )
}

#[route(
	"POST /api/v2/filters",
	summary = "Make a filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:filters",
)]
fn create( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		let mut filter = Filter { account_id: me( c , cx )?.id , ..Filter::default() };
		fill_in( &mut filter , &p );
		filters::save( cx.tx , &mut filter )?;
		Ok( entities::filter( &filter ) )
	} )
}

/// Changes one filter and shows part of it.
fn alter(
	c: &Ctx,
	find: impl FnOnce( &crate::db::Tx , u64 ) -> Result<Filter>,
	work: impl FnOnce( &mut Filter ) -> Result<()>,
	show: impl FnOnce( &Filter ) -> Value,
) -> Result<Value> {
	write( c , |cx| {
		let mut filter = find( cx.tx , me( c , cx )?.id )?;
		work( &mut filter )?;
		filters::save( cx.tx , &mut filter )?;
		Ok( show( &filter ) )
	} )
}

#[route(
	"PUT /api/v2/filters/{id}",
	summary = "Change a filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:filters",
)]
fn change( c: &Ctx , p: Params ) -> Result<Value> {
	let id = p.id()?;
	alter(
		c,
		|tx , own| filters::get( tx , own , id ),
		|filter| {
			fill_in( filter , &p );
			Ok( () )
		},
		entities::filter,
	)
}

#[route(
	"DELETE /api/v2/filters/{id}",
	summary = "Delete a filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:filters",
)]
fn delete( c: &Ctx , p: Params ) -> Result<Value> {
	write( c , |cx| {
		filters::delete( cx.tx , me( c , cx )?.id , p.id()? )?;
		Ok( json!( {} ) )
	} )
}

#[route(
	"GET /api/v2/filters/{id}/keywords",
	summary = "The words of a filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:filters",
)]
fn keywords( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let filter = filters::get( cx.tx , me( c , cx )?.id , p.id()? )?;
		Ok( filter.keywords.iter().map( entities::filter_keyword ).collect() )
	} )
}

#[route(
	"POST /api/v2/filters/{id}/keywords",
	summary = "Add a word to a filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:filters",
)]
fn add_keyword( c: &Ctx , p: Params ) -> Result<Value> {
	let id = p.id()?;
	let keyword = p.filled( "keyword" ).ok_or_else( || {
		crate::models::social::unprocessable( "Validation failed: Keyword can't be blank" )
	} )?;
	let whole_word = p.is( "whole_word" );
	alter(
		c,
		|tx , own| filters::get( tx , own , id ),
		|filter| {
			filter.keywords.push( Keyword { id: 0 , keyword , whole_word } );
			Ok( () )
		},
		|filter| filter.keywords.last().map( entities::filter_keyword ).unwrap_or_default(),
	)
}

fn keyword_of( filter: &Filter , id: u64 ) -> Value {
	filter.keywords.iter().find( |own| own.id == id ).map( entities::filter_keyword ).unwrap_or_default()
}

#[route(
	"GET /api/v2/filters/keywords/{id}",
	summary = "One word of a filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:filters",
)]
fn keyword( c: &Ctx , p: Params ) -> Result<Value> {
	let id = p.id()?;
	read( c , |cx| Ok( keyword_of( &filters::holding( cx.tx , me( c , cx )?.id , id )? , id ) ) )
}

#[route(
	"PUT /api/v2/filters/keywords/{id}",
	summary = "Change a word of a filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:filters",
)]
fn change_keyword( c: &Ctx , p: Params ) -> Result<Value> {
	let id = p.id()?;
	alter(
		c,
		|tx , own| filters::holding( tx , own , id ),
		|filter| {
			let own =
				filter.keywords.iter_mut().find( |own| own.id == id ).ok_or_else( no_record )?;
			own.keyword = p.filled( "keyword" ).unwrap_or_else( || own.keyword.clone() );
			own.whole_word = p.flag( "whole_word" ).unwrap_or( own.whole_word );
			Ok( () )
		},
		|filter| keyword_of( filter , id ),
	)
}

#[route(
	"DELETE /api/v2/filters/keywords/{id}",
	summary = "Remove a word from a filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:filters",
)]
fn drop_keyword( c: &Ctx , p: Params ) -> Result<Value> {
	let id = p.id()?;
	alter(
		c,
		|tx , own| filters::holding( tx , own , id ),
		|filter| {
			filter.keywords.retain( |own| own.id != id );
			Ok( () )
		},
		|_| json!( {} ),
	)
}

#[route(
	"GET /api/v2/filters/{id}/statuses",
	summary = "The posts of a filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:filters",
)]
fn statuses( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let filter = filters::get( cx.tx , me( c , cx )?.id , p.id()? )?;
		Ok( filter.statuses.iter().map( entities::filter_status ).collect() )
	} )
}

#[route(
	"POST /api/v2/filters/{id}/statuses",
	summary = "Add a post to a filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:filters",
)]
fn add_status( c: &Ctx , p: Params ) -> Result<Value> {
	let id = p.id()?;
	let status_id = p.number( "status_id" ).ok_or_else( no_record )?;
	alter(
		c,
		|tx , own| filters::get( tx , own , id ),
		|filter| {
			filter.statuses.push( FilteredStatus { id: 0 , status_id } );
			Ok( () )
		},
		|filter| filter.statuses.last().map( entities::filter_status ).unwrap_or_default(),
	)
}

#[route(
	"DELETE /api/v2/filters/statuses/{id}",
	summary = "Remove a post from a filter",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:filters",
)]
fn drop_status( c: &Ctx , p: Params ) -> Result<Value> {
	let id = p.id()?;
	alter(
		c,
		|tx , own| filters::holding( tx , own , id ),
		|filter| {
			filter.statuses.retain( |own| own.id != id );
			Ok( () )
		},
		|_| json!( {} ),
	)
}

// Older apps know a filter as one word, named by the word's id.

fn old( filter: &Filter , keyword: &Keyword ) -> Value {
	json!( {
		"id": keyword.id.to_string(),
		"phrase": keyword.keyword,
		"context": filter.context,
		"whole_word": keyword.whole_word,
		"expires_at": maybe_iso( filter.expires_at ),
		"irreversible": filter.action == "hide",
	} )
}

fn old_one( filter: &Filter , id: u64 ) -> Result<Value> {
	let own = filter.keywords.iter().find( |own| own.id == id ).ok_or_else( no_record )?;
	Ok( old( filter , own ) )
}

#[route(
	"GET /api/v1/filters",
	summary = "The caller's filters, for older apps",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:filters",
)]
fn old_all( c: &Ctx ) -> Result<Value> {
	read( c , |cx| {
		let filters = filters::of( cx.tx , me( c , cx )?.id )?;
		let each = |filter: &Filter| filter.keywords.iter().map( |own| old( filter , own ) ).collect::<Vec<_>>();
		Ok( filters.iter().flat_map( each ).collect() )
	} )
}

#[route(
	"GET /api/v1/filters/{id}",
	summary = "One filter, for older apps",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:filters",
)]
fn old_get( c: &Ctx , p: Params ) -> Result<Value> {
	let id = p.id()?;
	read( c , |cx| old_one( &filters::holding( cx.tx , me( c , cx )?.id , id )? , id ) )
}

#[route(
	"POST /api/v1/filters",
	summary = "Make a filter, for older apps",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:filters",
)]
fn old_create( c: &Ctx , p: Params ) -> Result<Value> {
	let phrase = p.text( "phrase" ).unwrap_or_default();
	write( c , |cx| {
		let mut filter = Filter {
			account_id: me( c , cx )?.id,
			title: phrase.clone(),
			context: p.list( "context" ),
			action: if p.is( "irreversible" ) { "hide".into() } else { "warn".into() },
			expires_at: expiry( &p , None ),
			keywords: vec![ Keyword {
				id: 0,
				keyword: phrase,
				whole_word: p.flag( "whole_word" ).unwrap_or( true ),
			} ],
			..Filter::default()
		};
		filters::save( cx.tx , &mut filter )?;
		let id = filter.keywords.first().map_or( 0 , |own| own.id );
		old_one( &filter , id )
	} )
}

#[route(
	"PUT /api/v1/filters/{id}",
	summary = "Change a filter, for older apps",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:filters",
)]
fn old_change( c: &Ctx , p: Params ) -> Result<Value> {
	let id = p.id()?;
	write( c , |cx| {
		let mut filter = filters::holding( cx.tx , me( c , cx )?.id , id )?;
		if p.has( "context" ) {
			filter.context = p.list( "context" );
		}
		if let Some( hides ) = p.flag( "irreversible" ) {
			filter.action = if hides { "hide".into() } else { "warn".into() };
		}
		filter.expires_at = expiry( &p , filter.expires_at );
		if let Some( own ) = filter.keywords.iter_mut().find( |own| own.id == id ) {
			own.keyword = p.filled( "phrase" ).unwrap_or_else( || own.keyword.clone() );
			own.whole_word = p.flag( "whole_word" ).unwrap_or( own.whole_word );
		}
		filters::save( cx.tx , &mut filter )?;
		old_one( &filter , id )
	} )
}

#[route(
	"DELETE /api/v1/filters/{id}",
	summary = "Delete a filter, for older apps",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:filters",
)]
fn old_delete( c: &Ctx , p: Params ) -> Result<Value> {
	let id = p.id()?;
	write( c , |cx| {
		let own = me( c , cx )?.id;
		let mut filter = filters::holding( cx.tx , own , id )?;
		filter.keywords.retain( |own| own.id != id );
		if filter.keywords.is_empty() && filter.statuses.is_empty() {
			filters::delete( cx.tx , own , filter.id )?;
		} else {
			filters::save( cx.tx , &mut filter )?;
		}
		Ok( json!( {} ) )
	} )
}
