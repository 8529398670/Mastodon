//! The API that Mastodon apps use, which our own pages use too. Shapes and
//! names are Mastodon's: see <https://docs.joinmastodon.org/api/>.

mod accounts;
mod apps;
mod archive;
mod filters;
mod instance;
mod lists;
mod manage;
mod media;
mod notifications;
mod oauth;
mod profile;
mod search;
mod statuses;
pub use statuses::{ Scheduled , publish_due };
pub mod streaming;
mod timelines;

use axum::http::header;
use serde_json::Value;

use crate::db::Page;
use crate::errors::{ Result , code , forbidden };
use crate::http::Ctx;
use crate::http::wire::{ Params , token_invalid };
use crate::models::social::entities::Render;
use crate::models::social::{ Account , Cx , Status , accounts as people , visibility::Viewer };
use crate::social;

pub fn read<R>( c: &Ctx , work: impl FnOnce( &Cx ) -> Result<R> ) -> Result<R> {
	social::read( &c.app , &*c.scope()? , &c.base_url() , work )
}

pub fn write<R>( c: &Ctx , work: impl FnOnce( &Cx ) -> Result<R> ) -> Result<R> {
	social::write( &c.app , &*c.scope()? , &c.base_url() , work )
}

/// The caller's profile. Someone who has not chosen their name has none yet.
fn me( c: &Ctx , cx: &Cx ) -> Result<Account> {
	let user = c.user_id().map_err( |_| token_invalid() )?;
	let own = people::of_user( cx.tx , user )?
		.ok_or_else( || forbidden( "no_profile" , "Choose your name on this server first" ) )?;
	if own.suspended_at.is_some() {
		return Err( forbidden( code::FORBIDDEN , "Your login is currently disabled" ).into() );
	}
	Ok( own )
}

/// Who is reading. Without a sign-in that is anyone, if this server lets
/// anyone read.
fn viewer( c: &Ctx , cx: &Cx ) -> Result<Viewer<'static>> {
	if c.actor.borrow().is_some() {
		return Ok( Viewer::Account( me( c , cx )?.id ) );
	}
	if c.config().social.public_pages { Ok( Viewer::Anonymous ) } else { Err( token_invalid().into() ) }
}

fn page( p: &Params , usual: usize , most: usize ) -> Page {
	Page {
		max_id: p.number( "max_id" ),
		since_id: p.number( "since_id" ),
		min_id: p.number( "min_id" ),
		limit: p.number( "limit" ).map_or( usual , |limit| limit as usize ).clamp( 1 , most ),
	}
}

/// Says in the `Link` header where the pages on either side are. `ids` are of
/// the first and the last row.
fn link( c: &Ctx , ids: Option<( u64 , u64 )> , is_full: bool ) {
	let Some( ( first , last ) ) = ids else { return };
	let kept: Vec<( String , String )> = url::form_urlencoded::parse( c.query_string.as_bytes() )
		.filter( |( name , _ )| {
			!matches!( name.as_ref() , "max_id" | "since_id" | "min_id" | "offset" | "access_token" )
		} )
		.map( |( name , value )| ( name.into_owned() , value.into_owned() ) )
		.collect();
	let address = |name: &str , id: u64| {
		let query = url::form_urlencoded::Serializer::new( String::new() )
			.extend_pairs( &kept )
			.append_pair( name , &id.to_string() )
			.finish();
		format!( "<{}{}?{query}>" , c.base_url() , c.path )
	};
	let mut links = Vec::new();
	if is_full {
		links.push( format!( "{}; rel=\"next\"" , address( "max_id" , last ) ) );
	}
	links.push( format!( "{}; rel=\"prev\"" , address( "min_id" , first ) ) );
	c.set_header( header::LINK , &links.join( ", " ) );
}

/// The ids at the ends of a page of posts.
fn ends( list: &[ Status ] ) -> Option<( u64 , u64 )> {
	Some( ( list.first()?.id , list.last()?.id ) )
}

/// A page of posts, with its links.
fn send_statuses( c: &Ctx , cx: &Cx , viewer: Viewer , page: &Page , list: &[ Status ] ) -> Result<Value> {
	link( c , ends( list ) , list.len() >= page.limit );
	Ok( Render::new( cx , viewer )?.statuses( list )?.into() )
}

/// A page of accounts cut from a whole list, by the ids of the accounts.
fn send_accounts( c: &Ctx , cx: &Cx , viewer: Viewer , page: &Page , mut ids: Vec<u64> ) -> Result<Value> {
	ids.sort_unstable_by( |a , b| b.cmp( a ) );
	ids.retain( |id| {
		page.max_id.is_none_or( |max| *id < max )
			&& page.since_id.max( page.min_id ).is_none_or( |min| *id > min )
	} );
	if page.min_id.is_some() {
		ids.drain( ..ids.len().saturating_sub( page.limit ) );
	}
	ids.truncate( page.limit );
	link( c , ids.first().copied().zip( ids.last().copied() ) , ids.len() >= page.limit );
	Ok( Render::new( cx , viewer )?.accounts( &ids )?.into() )
}
