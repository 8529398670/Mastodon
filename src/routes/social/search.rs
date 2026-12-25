use std::time::Duration;

use macros::route;
use serde_json::{ Value , json };

use super::{ read , viewer };
use crate::errors::{ Result , code , refuse };
use crate::federation::fetch::Found;
use crate::http::Ctx;
use crate::http::limits::{ Budget , Limiter , OverBudget , budget_key };
use crate::http::pipeline::too_many;
use crate::http::wire::{ Params , token_invalid };
use crate::models::social::entities::Render;
use crate::models::social::statuses::{ self , Status , Tag };
use crate::models::social::visibility::{ Viewer , can_see };
use crate::models::social::search::{ self , Sort , Wanted };
use crate::models::social::{ Cx , accounts , unprocessable };
use crate::time::Time;

const MINUTE: Duration = Duration::from_secs( 60 );
/// The longest search for words, in characters.
const LONGEST_QUERY: usize = 100;
// What someone who is not signed in may ask for.
const SHORTEST_QUERY: usize = 2;
const MOST_WORDS: usize = 8;
const MOST_FOR_VISITORS: usize = 20;
/// The most at once for someone signed in. An export asks for this many.
const MOST_AT_ONCE: usize = 200;
/// What only someone signed in may narrow or sort by: with these a visitor
/// could read on past the first results.
const OPTIONS: [ &str ; 5 ] = [ "from" , "only_media" , "since" , "until" , "sort" ];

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

/// The post an address names, or posts with the words, and how many there are.
fn posts( cx: &Cx , viewer: Viewer , wanted: &Wanted ) -> Result<( Vec<Status> , usize )> {
	let query = wanted.query;
	if let Some( found ) = by_address( cx , query )? {
		return Ok( if can_see( cx.tx , viewer , &found )? { ( vec![ found ] , 1 ) } else { ( Vec::new() , 0 ) } );
	}
	let length = query.chars().count();
	if length > LONGEST_QUERY {
		// An address nobody here knows is only not found.
		if !query.contains( char::is_whitespace ) && query.contains( "://" ) {
			return Ok( ( Vec::new() , 0 ) );
		}
		return Err( unprocessable( format!( "Search for at most {LONGEST_QUERY} characters" ) ).into() );
	}
	if viewer.id().is_none() {
		if length < SHORTEST_QUERY {
			return Ok( ( Vec::new() , 0 ) );
		}
		if query.split_whitespace().count() > MOST_WORDS {
			return Err( unprocessable( format!( "Search for at most {MOST_WORDS} words" ) ).into() );
		}
	}
	search::find( cx , viewer , wanted )
}

/// Counts a search by someone who is not signed in: against their address
/// first, so that one of them alone cannot use up what all of them share.
fn take_turn( visitors: &Limiter , address: &str , instance: &str , own: i64 , all: i64 ) -> Result<() , ( String , OverBudget )> {
	for ( who , max ) in [ ( address.to_string() , own ) , ( format!( "everyone at {instance}" ) , all ) ] {
		if let Err( over ) = visitors.take( ( Budget::Search , who.clone() ) , max , MINUTE ) {
			return Err( ( who , over ) );
		}
	}
	Ok( () )
}

/// Whether someone who is not signed in may search at all, and now.
fn admit_visitor( c: &Ctx , wants_more: bool ) -> Result<()> {
	let config = c.config();
	let social = &config.social;
	if !social.public_pages {
		return Err( token_invalid().into() );
	}
	take_turn(
		&c.app.visitors,
		&budget_key( c.ip ),
		&c.scope()?.id,
		social.public_search_max,
		social.public_search_total_max,
	)
	.map_err( |( who , over )| {
		if over.first {
			c.app.system_warning( &format!( "rate limit reached: search budget used up for {who}" ) );
		}
		too_many( over.retry_after )
	} )?;
	if wants_more {
		return Err( refuse( 401 , "Sign in to see more results" ).code( code::NOT_AUTHENTICATED ).into() );
	}
	Ok( () )
}

/// A time in the query, in Unix seconds.
fn time( p: &Params , name: &str ) -> Result<Option<i64>> {
	let Some( text ) = p.filled( name ) else { return Ok( None ) };
	match Time::parse( text.trim() ) {
		Some( time ) => Ok( Some( time.unix() ) ),
		None => Err( unprocessable( format!( "{name} has to be a time, such as 2026-01-31T00:00:00Z" ) ).into() ),
	}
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
fn find( c: &Ctx , p: Params ) -> Result<Value> {
	let query = p.text( "q" ).unwrap_or_default().trim().to_string();
	let is_visitor = c.actor.borrow().is_none();
	let most = if is_visitor { MOST_FOR_VISITORS } else { MOST_AT_ONCE };
	let limit = ( p.number( "limit" ).unwrap_or( 20 ) as usize ).clamp( 1 , most );
	let offset = p.number( "offset" ).unwrap_or( 0 ).min( u64::from( u32::MAX ) ) as usize;
	if is_visitor {
		admit_visitor( c , offset > 0 || OPTIONS.iter().any( |name| p.filled( name ).is_some() ) )?;
	}
	let sort = match p.filled( "sort" ) {
		Some( name ) => Sort::parse( &name ).ok_or_else( || unprocessable( "No such order" ) )?,
		None => Sort::default(),
	};
	let ( since , until ) = ( time( &p , "since" )? , time( &p , "until" )? );
	let only_media = p.is( "only_media" );
	let has_posts = !is_visitor || c.config().social.public_search;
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
		let mut from = p.number( "account_id" );
		let mut is_someone = true;
		if let Some( name ) = p.filled( "from" ) {
			from = if name.trim().eq_ignore_ascii_case( "me" ) {
				viewer.id()
			} else {
				accounts::by_acct( cx , &name )?.map( |account| account.id )
			};
			is_someone = from.is_some();
		}
		let ( found , total ) = match looked {
			_ if !wants( "statuses" ) || !has_posts || !is_someone => ( Vec::new() , 0 ),
			Some( Found::Status( id ) ) => {
				let found: Vec<Status> = statuses::seen( cx.tx , viewer , id ).into_iter().collect();
				let total = found.len();
				( found , total )
			}
			_ => {
				let wanted = Wanted { query: &query , from , only_media , since , until , sort , limit , offset };
				posts( cx , viewer , &wanted )?
			}
		};
		let tags = if wants( "hashtags" ) && offset == 0 { tags( cx , &query , limit )? } else { Vec::new() };
		let tags: Result<Vec<Value>> = tags.iter().map( |tag| render.tag( tag ) ).collect();
		Ok( json!( {
			"accounts": render.accounts( &people )?,
			"statuses": render.statuses( &found )?,
			"hashtags": tags?,
			// Not Mastodon's: how many posts there are in all.
			"statuses_total": total,
		} ) )
	} )
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn one_visitor_cannot_use_up_the_turns_of_all() {
		let visitors = Limiter::default();
		let is_let_in = |who: &str| take_turn( &visitors , who , "one" , 2 , 5 ).is_ok();
		let answers: Vec<bool> = ( 0..9 ).map( |_| is_let_in( "a" ) ).collect();
		assert_eq!( answers.iter().filter( |on| **on ).count() , 2 );
		// Only the two that were let in were counted for everyone.
		assert_eq!( [ "b" , "b" , "c" , "d" ].map( is_let_in ) , [ true , true , true , false ] );
		assert!( take_turn( &visitors , "e" , "two" , 2 , 5 ).is_ok() , "another instance has its own" );
	}
}
