//! What other servers read here, and where they write. While federation is off
//! every one of these answers 404, as if it were not there.

use axum::http::{ HeaderName , header };
use macros::route;
use serde_json::{ Value , json };

use crate::errors::{ Result , not_found , refuse };
use crate::federation::client::Remote;
use crate::federation::objects::{ self , SOFTWARE , alone };
use crate::federation::signature::Request;
use crate::federation::{ KIND , actors , inbox , keys };
use crate::http::wire::Params;
use crate::http::{ Ctx , Response };
use crate::instances::Scope;
use crate::models::social::visibility::{ Viewer , can_see };
use crate::models::social::{ Account , Cx , Mode , accounts , graph , statuses , timelines };
use crate::social;

const OUTBOX_SHOWN: usize = 20;

fn gone() -> crate::errors::Refusal {
	not_found( "not found" )
}

/// Runs `work` while this server talks to others.
fn with_remote<R>( c: &Ctx , work: impl FnOnce( &Remote , &Scope ) -> Result<R> ) -> Result<R> {
	let scope = c.scope()?;
	let remote = Remote::new( &c.app , &scope )?.ok_or_else( gone )?;
	work( &remote , &scope )
}

fn request<'r>( c: &'r Ctx , remote: &'r Remote , body: &'r [ u8 ] ) -> Request<'r> {
	Request {
		method: &c.method,
		path: &c.path,
		query: &c.query_string,
		headers: &c.headers,
		body,
		domain: &remote.env.domain,
		origin: &remote.env.origin,
	}
}

/// Runs `work` for whoever asks. With an allowlist that has to be a server on
/// it, proven by its signature: else anyone could read what the list is there
/// to keep.
fn for_reader( c: &Ctx , work: impl FnOnce( &Cx , Viewer ) -> Result<Value> ) -> Result<Response> {
	with_remote( c , |remote , scope| {
		let request = request( c , remote , b"" );
		let domain = if request.is_signed() {
			Some( actors::signer( remote , &request )?.domain )
		} else if remote.mode() == Mode::Allowlist {
			return Err( refuse( 401 , "this server only answers signed requests" ).into() );
		} else {
			None
		};
		let viewer = domain.as_deref().map_or( Viewer::Anonymous , Viewer::Server );
		let value = social::read( &c.app , scope , "" , |cx| work( cx , viewer ) )?;
		Ok( document( &value ) )
	} )
}

fn document( value: &Value ) -> Response {
	Response::bytes( 200 , KIND , value.to_string() )
		.header( header::VARY , "Accept, Signature" )
		.header( header::CACHE_CONTROL , "private, no-store" )
}

fn collection( id: &str , total: u64 ) -> Value {
	alone( json!( { "id": id , "type": "OrderedCollection" , "totalItems": total } ) )
}

fn wants_page( c: &Ctx ) -> bool {
	c.header( "accept" ).is_some_and( |accept| accept.contains( "text/html" ) )
}

/// Someone here, by the name in the path. A deleted one answers 410: other
/// servers forget them then.
fn person( cx: &Cx , p: &Params ) -> Result<Account> {
	let name = p.text( "name" ).unwrap_or_default();
	let found = accounts::by_name( cx.tx , &name , "" )?.ok_or_else( gone )?;
	if found.gone {
		return Err( refuse( 410 , "gone" ).into() );
	}
	if found.is_shown() { Ok( found ) } else { Err( gone().into() ) }
}

#[route(
	"GET /.well-known/webfinger",
	summary = "Where an account here is",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn webfinger( c: &Ctx ) -> Result<Response> {
	let wanted = c.query( "resource" ).unwrap_or_default().to_string();
	with_remote( c , |remote , scope| {
		let env = &remote.env;
		let server = format!( "{}/actor" , env.origin );
		let value = social::read( &c.app , scope , "" , |cx| {
			let found = match wanted.strip_prefix( "acct:" ) {
				Some( acct ) => {
					let ( name , domain ) =
						acct.trim_start_matches( '@' ).split_once( '@' ).unwrap_or( ( acct , "" ) );
					if !domain.eq_ignore_ascii_case( &env.domain ) {
						return Err( gone().into() );
					}
					if name.eq_ignore_ascii_case( &env.domain ) {
						None
					} else {
						Some( accounts::by_name( cx.tx , name , "" )?.ok_or_else( gone )? )
					}
				}
				None if wanted == server => None,
				None => Some( objects::local_account( cx , &wanted )?.ok_or_else( gone )? ),
			};
			let Some( found ) = found else {
				return Ok( json!( {
					"subject": format!( "acct:{0}@{0}" , env.domain ),
					"aliases": [ server ],
					"links": [ { "rel": "self" , "type": "application/activity+json" , "href": server } ],
				} ) );
			};
			if found.gone {
				return Err( refuse( 410 , "gone" ).into() );
			}
			if !found.is_shown() {
				return Err( gone().into() );
			}
			let uri = format!( "{}/users/{}" , env.origin , found.username );
			let page = format!( "{}/@{}" , env.origin , found.username );
			Ok( json!( {
				"subject": format!( "acct:{}@{}" , found.username , env.domain ),
				"aliases": [ page , uri ],
				"links": [
					{ "rel": "http://webfinger.net/rel/profile-page" , "type": "text/html" , "href": page },
					{ "rel": "self" , "type": "application/activity+json" , "href": uri },
				],
			} ) )
		} )?;
		Ok( Response::bytes( 200 , "application/jrd+json; charset=utf-8" , value.to_string() ) )
	} )
}

#[route(
	"GET /.well-known/host-meta",
	summary = "Where WebFinger is",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn host_meta( c: &Ctx ) -> Result<Response> {
	with_remote( c , |remote , _| {
		let body = format!(
			"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<XRD xmlns=\"http://docs.oasis-open.org/ns/xri/xrd-1.0\">\n\t<Link rel=\"lrdd\" template=\"{}/.well-known/webfinger?resource={{uri}}\"/>\n</XRD>\n",
			remote.env.origin
		);
		Ok( Response::bytes( 200 , "application/xrd+xml; charset=utf-8" , body ) )
	} )
}

#[route(
	"GET /.well-known/nodeinfo",
	summary = "Where the description of this server is",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn nodeinfo_links( c: &Ctx ) -> Result<Response> {
	with_remote( c , |remote , _| {
		Ok( Response::json( 200 , &json!( {
			"links": [ {
				"rel": "http://nodeinfo.diaspora.software/ns/schema/2.0",
				"href": format!( "{}/nodeinfo/2.0" , remote.env.origin ),
			} ],
		} ) ) )
	} )
}

#[route(
	"GET /nodeinfo/2.0",
	summary = "What this server runs",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn nodeinfo( c: &Ctx ) -> Result<Response> {
	with_remote( c , |_ , scope| {
		let people = scope.store.read( accounts::count_local )?;
		Ok( Response::json( 200 , &json!( {
			"version": "2.0",
			"software": { "name": SOFTWARE , "version": env!( "CARGO_PKG_VERSION" ) },
			"protocols": [ "activitypub" ],
			"services": { "inbound": [] , "outbound": [] },
			"openRegistrations": false,
			"usage": { "users": { "total": people } },
			"metadata": {},
		} ) ) )
	} )
}

/// Never asks for a signature: checking one takes the other server's own key,
/// which it would only give to a signed request in turn.
#[route(
	"GET /actor",
	summary = "This server itself, with its key",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn server( c: &Ctx ) -> Result<Response> {
	with_remote( c , |_ , scope| {
		let pem = keys::public_pem( &scope.store , keys::SERVER )?;
		let value = social::read( &c.app , scope , "" , |cx| Ok( alone( objects::server( cx , &pem ) ) ) )?;
		Ok( document( &value ) )
	} )
}

#[route(
	"GET /actor/outbox",
	summary = "The server posts nothing",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn server_outbox( c: &Ctx ) -> Result<Response> {
	with_remote( c , |remote , _| Ok( document( &collection( &format!( "{}/actor/outbox" , remote.env.origin ) , 0 ) ) ) )
}

#[route(
	"GET /users/{name}",
	summary = "Someone here",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn user( c: &Ctx , p: Params ) -> Result<Response> {
	let id = with_remote( c , |_ , scope| {
		social::read( &c.app , scope , "" , |cx| person( cx , &p ).map( |found| ( found.id , found.username ) ) )
	} )?;
	if wants_page( c ) {
		return Ok( Response::new( 302 ).header( header::LOCATION , format!( "/@{}" , id.1 ) ) );
	}
	let pem = keys::public_pem( &*c.store()? , id.0 )?;
	for_reader( c , |cx , _| Ok( alone( objects::actor( cx , &person( cx , &p )? , &pem )? ) ) )
}

#[route(
	"GET /users/{name}/outbox",
	summary = "Someone's latest posts",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn outbox( c: &Ctx , p: Params ) -> Result<Response> {
	let is_page = c.query( "page" ).is_some();
	for_reader( c , |cx , viewer| {
		let author = person( cx , &p )?;
		let id = format!( "{}/users/{}/outbox" , cx.env.origin , author.username );
		if !is_page {
			let mut whole = collection( &id , author.statuses );
			whole[ "first" ] = format!( "{id}?page=true" ).into();
			return Ok( whole );
		}
		let page = crate::db::Page { limit: OUTBOX_SHOWN , ..Default::default() };
		let list = timelines::account( cx , viewer , author.id , &timelines::Wanted::default() , &page )?;
		let items: Result<Vec<Value>> = list.iter().map( |status| objects::made( cx , &author , status ) ).collect();
		Ok( alone( json!( {
			"id": format!( "{id}?page=true" ),
			"type": "OrderedCollectionPage",
			"partOf": id,
			"orderedItems": items?,
		} ) ) )
	} )
}

/// Only how many: who they are is theirs to say.
#[route(
	"GET /users/{name}/followers",
	summary = "How many follow someone",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn followers( c: &Ctx , p: Params ) -> Result<Response> {
	for_reader( c , |cx , _| {
		let own = person( cx , &p )?;
		Ok( collection( &objects::followers_uri( cx , &own ) , graph::follower_ids( cx.tx , own.id )?.len() as u64 ) )
	} )
}

#[route(
	"GET /users/{name}/following",
	summary = "How many someone follows",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn following( c: &Ctx , p: Params ) -> Result<Response> {
	for_reader( c , |cx , _| {
		let own = person( cx , &p )?;
		let id = format!( "{}/users/{}/following" , cx.env.origin , own.username );
		Ok( collection( &id , graph::following_ids( cx.tx , own.id )?.len() as u64 ) )
	} )
}

#[route(
	"GET /users/{name}/collections/featured",
	summary = "The posts someone pinned",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn featured( c: &Ctx , p: Params ) -> Result<Response> {
	for_reader( c , |cx , viewer| {
		let own = person( cx , &p )?;
		let mut items = Vec::new();
		for id in &own.pins {
			if let Some( status ) = statuses::get( cx.tx , *id )?
				&& status.is_open()
				&& can_see( cx.tx , viewer , &status )?
			{
				items.push( objects::note( cx , &own , &status )? );
			}
		}
		let id = format!( "{}/users/{}/collections/featured" , cx.env.origin , own.username );
		let mut whole = collection( &id , items.len() as u64 );
		whole[ "orderedItems" ] = items.into();
		Ok( whole )
	} )
}

fn send_status( c: &Ctx , p: &Params , as_activity: bool ) -> Result<Response> {
	let name = p.text( "name" ).unwrap_or_default();
	let id = p.id()?;
	if wants_page( c ) {
		// Only the app says whether the reader may see it.
		with_remote( c , |_ , _| Ok( () ) )?;
		let name = percent_encoding::utf8_percent_encode( &name , percent_encoding::NON_ALPHANUMERIC );
		return Ok( Response::new( 302 ).header( header::LOCATION , format!( "/@{name}/{id}" ) ) );
	}
	for_reader( c , |cx , viewer| {
		let author = person( cx , p )?;
		let status = statuses::get( cx.tx , id )?
			.filter( |status| status.account_id == author.id )
			.ok_or_else( gone )?;
		if !can_see( cx.tx , viewer , &status )? || ( !as_activity && status.reblog_of.is_some() ) {
			return Err( gone().into() );
		}
		Ok( alone( if as_activity { objects::made( cx , &author , &status )? } else { objects::note( cx , &author , &status )? } ) )
	} )
}

#[route(
	"GET /users/{name}/statuses/{id}",
	summary = "A post",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn status( c: &Ctx , p: Params ) -> Result<Response> {
	send_status( c , &p , false )
}

#[route(
	"GET /users/{name}/statuses/{id}/activity",
	summary = "The activity that made a post, or a boost",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn status_activity( c: &Ctx , p: Params ) -> Result<Response> {
	send_status( c , &p , true )
}

fn receive( c: &Ctx ) -> Result<Response> {
	let body = c.body_bytes()?;
	with_remote( c , |remote , _| inbox::receive( remote , &request( c , remote , &body ) ) )?;
	Ok( Response::new( 202 ).header( HeaderName::from_static( "cache-control" ) , "no-store" ) )
}

#[route(
	"POST /inbox",
	summary = "Where other servers send what is for anyone here",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn shared_inbox( c: &Ctx ) -> Result<Response> {
	receive( c )
}

#[route(
	"POST /users/{name}/inbox",
	summary = "Where other servers send what is for one person",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn user_inbox( c: &Ctx ) -> Result<Response> {
	receive( c )
}

#[route(
	"POST /actor/inbox",
	summary = "Where other servers send what is for this server",
	tag = "Federation",
	access = PUBLIC,
	wire = "activitypub",
)]
fn server_inbox( c: &Ctx ) -> Result<Response> {
	receive( c )
}
