use macros::route;
use serde_json::{ Value , json };

use super::{ read , viewer };
use crate::db::STATUSES;
use crate::errors::Result;
use crate::federation::fetch::Found;
use crate::http::Ctx;
use crate::http::wire::Params;
use crate::models::social::entities::Render;
use crate::models::social::statuses::{ self , Status , Tag };
use crate::models::social::visibility::{ Viewer , can_see };
use crate::models::social::{ Cx , accounts , graph };

/// Posts a search looks at, newest first.
const MOST_READ: usize = 20_000;

/// Someone, or a post, on another server, by its address. Only while
/// federation is on, and only for someone signed in.
pub fn resolve( c: &Ctx , query: &str ) -> Result<Option<Found>> {
	if c.actor.borrow().is_none() {
		return Ok( None );
	}
	crate::federation::fetch::resolve( &c.app , &*c.scope()? , query.trim() )
}

/// The post an address names, whether it is from here or not.
fn by_address( cx: &Cx , query: &str ) -> Result<Option<Status>> {
	if !query.starts_with( "https://" ) && !query.starts_with( "http://" ) {
		return Ok( None );
	}
	if let Some( found ) = statuses::by_uri( cx.tx , query )? {
		return Ok( Some( found ) );
	}
	let Some( path ) = query.strip_prefix( &cx.env.origin ) else { return Ok( None ) };
	match path.rsplit( '/' ).next().and_then( |id| id.parse().ok() ) {
		Some( id ) => statuses::get( cx.tx , id ),
		None => Ok( None ),
	}
}

/// Posts with all of the words. Of other people's only what is open to all is
/// searched, so a search never tells more than the timelines do.
fn posts( cx: &Cx , viewer: Viewer , query: &str , from: Option<u64> , limit: usize , offset: usize ) -> Result<Vec<Status>> {
	if let Some( found ) = by_address( cx , query )? {
		return Ok( if can_see( cx.tx , viewer , &found )? { vec![ found ] } else { Vec::new() } );
	}
	let words: Vec<String> = query.split_whitespace().map( str::to_lowercase ).collect();
	if words.is_empty() {
		return Ok( Vec::new() );
	}
	let mut found = Vec::new();
	let mut page = crate::db::Page { limit: 200 , ..Default::default() };
	let mut read = 0;
	while found.len() < limit + offset && read < MOST_READ {
		let rows = cx.tx.page::<Status>( STATUSES , b"" , &page )?;
		let Some( ( last , _ ) ) = rows.last() else { break };
		page.max_id = Some( *last );
		read += rows.len();
		for ( _ , status ) in rows {
			if status.reblog_of.is_some() || from.is_some_and( |from| from != status.account_id ) {
				continue;
			}
			let is_own = viewer.id() == Some( status.account_id );
			if !is_own && !status.is_open() {
				continue;
			}
			let text = format!( "{} {}" , status.spoiler , status.words() ).to_lowercase();
			if !words.iter().all( |word| text.contains( word.as_str() ) ) || !can_see( cx.tx , viewer , &status )? {
				continue;
			}
			if let Some( own ) = viewer.id()
				&& let Some( author ) = accounts::get( cx.tx , status.account_id )?
				&& graph::hides( cx.tx , own , &author )?
			{
				continue;
			}
			found.push( status );
		}
	}
	Ok( found.into_iter().skip( offset ).take( limit ).collect() )
}

fn tags( cx: &Cx , query: &str , limit: usize ) -> Result<Vec<Tag>> {
	let query = query.trim_start_matches( '#' ).to_lowercase();
	if query.is_empty() || query.contains( char::is_whitespace ) {
		return Ok( Vec::new() );
	}
	let rows = cx.tx.entries_from::<Tag>( crate::db::TAGS , query.as_bytes() )?;
	Ok( rows.into_iter().map( |( _ , tag )| tag ).take( limit ).collect() )
}

#[route(
	"GET /api/v2/search",
	summary = "Find people, posts and hashtags",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:search",
)]
fn search( c: &Ctx , p: Params ) -> Result<Value> {
	let query = p.text( "q" ).unwrap_or_default().trim().to_string();
	let limit = p.number( "limit" ).unwrap_or( 20 ).clamp( 1 , 40 ) as usize;
	let offset = p.number( "offset" ).unwrap_or( 0 ).min( 1000 ) as usize;
	let kind = p.filled( "type" );
	let wants = |name: &str| kind.as_deref().is_none_or( |kind| kind == name );
	let looked = if p.is( "resolve" ) { resolve( c , &query )? } else { None };
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let render = Render::new( cx , viewer )?;
		let mut people = Vec::new();
		if wants( "accounts" ) {
			people = super::accounts::find( cx , viewer , &query , p.is( "following" ) , limit + offset )?;
			if let Some( found ) = accounts::by_uri( cx.tx , &query )? {
				people.insert( 0 , found.id );
			}
			if let Some( Found::Account( id ) ) = looked {
				people.retain( |own| *own != id );
				people.insert( 0 , id );
			}
			people.drain( ..offset.min( people.len() ) );
		}
		let found = match looked {
			_ if !wants( "statuses" ) => Vec::new(),
			Some( Found::Status( id ) ) => statuses::seen( cx.tx , viewer , id ).into_iter().collect(),
			_ => posts( cx , viewer , &query , p.number( "account_id" ) , limit , offset )?,
		};
		let tags = if wants( "hashtags" ) && offset == 0 { tags( cx , &query , limit )? } else { Vec::new() };
		let tags: Result<Vec<Value>> = tags.iter().map( |tag| render.tag( tag ) ).collect();
		Ok( json!( {
			"accounts": render.accounts( &people )?,
			"statuses": render.statuses( &found )?,
			"hashtags": tags?,
		} ) )
	} )
}
