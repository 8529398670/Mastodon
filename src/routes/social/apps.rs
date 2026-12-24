//! Apps registering themselves, and the ones someone is signed in to.

use macros::{ route , schema };
use serde_json::{ Value , json };

use crate::errors::Result;
use crate::http::Ctx;
use crate::http::wire::{ self , Params , token_invalid };
use crate::logs::Kind;
use crate::models::social::oauth::{ self , OUT_OF_BAND , Token };
use crate::time::Time;

#[route(
	"POST /api/v1/apps",
	summary = "Register an app",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn register( c: &Ctx , p: Params ) -> Result<Value> {
	// One address, several on lines of their own, or a list.
	let redirects: Vec<String> = p
		.list( "redirect_uris" )
		.iter()
		.flat_map( |text| text.split_whitespace().map( ToString::to_string ).collect::<Vec<_>>() )
		.collect();
	let scopes = oauth::parse_scopes( &p.text( "scopes" ).unwrap_or_default() )?;
	let name = p.text( "client_name" ).unwrap_or_default();
	let website = p.text( "website" ).unwrap_or_default();
	let ( app , secret ) =
		c.store()?.write( |tx| oauth::register( tx , &name , &website , redirects , scopes ) )?;
	Ok( json!( {
		"id": app.id,
		"name": app.name,
		"website": ( !app.website.is_empty() ).then_some( &app.website ),
		"scopes": app.scopes,
		"redirect_uri": app.redirect_uris.join( "\n" ),
		"redirect_uris": app.redirect_uris,
		"client_id": app.id,
		"client_secret": secret,
		"client_secret_expires_at": 0,
		"vapid_key": "",
	} ) )
}

/// The app token a request carries. A token of the app itself has no account,
/// so nothing before here has looked at it.
pub fn token_of( c: &Ctx ) -> Result<Option<Token>> {
	let Some( whole ) = c.header( "authorization" ).and_then( |value| value.split_whitespace().nth( 1 ) ) else {
		return Ok( None );
	};
	let scope = c.scope()?;
	let Some( own ) = whole.strip_prefix( &format!( "{}." , scope.id ) ) else { return Ok( None ) };
	Ok( scope.store.read( |tx| oauth::authenticate( tx , own ) )?.map( |( token , _ )| token ) )
}

#[route(
	"GET /api/v1/apps/verify_credentials",
	summary = "The app a token belongs to",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn verify( c: &Ctx ) -> Result<Value> {
	let token = token_of( c )?.ok_or_else( token_invalid )?;
	let app = c.store()?.read( |tx| oauth::app( tx , &token.app_id ) )?;
	let redirects = app.map( |app| app.redirect_uris ).unwrap_or_default();
	Ok( json!( {
		"id": token.app_id,
		"name": token.app_name,
		"website": ( !token.app_website.is_empty() ).then_some( &token.app_website ),
		"scopes": token.scopes,
		"redirect_uri": redirects.first().map_or( OUT_OF_BAND , String::as_str ),
		"redirect_uris": redirects,
		"vapid_key": "",
	} ) )
}

#[schema]
pub struct ConnectedApp {
	pub id: String,
	pub name: String,
	/// The app's own page, or empty.
	pub website: String,
	/// What it may do, in the words of Mastodon's scopes.
	pub scopes: Vec<String>,
	pub created_at: Option<Time>,
	pub last_used_at: Option<Time>,
}

#[schema]
pub struct ConnectedApps {
	/// What to give an app that asks for a server, or empty if apps reach
	/// this instance nowhere.
	pub address: String,
	pub apps: Vec<ConnectedApp>,
}

#[route(
	"GET /api/social/apps",
	summary = "Apps you are signed in to",
	tag = "Social",
	access = SESSION_ONLY,
)]
fn connected( c: &Ctx ) -> Result<ConnectedApps> {
	let scope = c.scope()?;
	let is_here = || -> Result<bool> {
		Ok( wire::instance_at( &c.app , &c.host() )?.is_some_and( |here| here.id == scope.id ) )
	};
	let address = match scope.instance.address.as_str() {
		"" if is_here()? => c.host(),
		own => own.to_string(),
	};
	let tokens = c.store()?.read( |tx| oauth::of_user( tx , c.user_id()? ) )?;
	let apps = tokens
		.into_iter()
		.map( |token| ConnectedApp {
			id: token.id,
			name: token.app_name,
			website: token.app_website,
			scopes: token.scopes,
			created_at: token.created_at,
			last_used_at: token.last_used_at,
		} )
		.collect();
	Ok( ConnectedApps { address , apps } )
}

#[schema]
pub struct DisconnectAppIn {
	#[field( path )]
	pub id: String,
}

#[schema]
pub struct DisconnectedApp {
	pub ok: bool,
}

#[route(
	"POST /api/social/apps/{id}/disconnect",
	summary = "Sign an app out",
	tag = "Social",
	access = SESSION_ONLY,
)]
fn disconnect( c: &Ctx , input: DisconnectAppIn ) -> Result<DisconnectedApp> {
	let user = c.user_id()?;
	c.store()?.write( |tx| oauth::revoke( tx , user , &input.id ) )?;
	c.audit( Kind::Auth , "app signed out" , json!( { "token_id": input.id } ) );
	Ok( DisconnectedApp { ok: true } )
}
