//! Who is asking (spec 03 and 04), and what they may do.

pub mod guards;

use axum::http::{ HeaderMap , header };

use crate::app::App;
use crate::config::Config;
use crate::errors::{ Result , as_refusal , code };
use crate::instances::Scope;
use crate::models::api_keys::Authed;
use crate::models::sessions::Lookup;
use crate::models::social::oauth;
use crate::models::{ ApiKey , By , Role , Session , User , api_keys , owner , sessions };

/// The purpose of the key a session cookie is sealed with.
const COOKIE: &str = "cookie";

/// How a request signed itself.
#[derive( Debug , Clone )]
pub enum Via {
	Session( Session ),
	Key( ApiKey ),
	/// An app someone signed in to. It reaches the app API and nothing else
	/// (`http::wire::prepare`).
	OAuth( Box<oauth::Token> ),
}

/// The account behind a request, and what it may do in it.
#[derive( Debug , Clone )]
pub struct Actor {
	pub user: User,
	/// The role this request acts with: never above the account's (KEY-6).
	pub role: Role,
	/// The owner's own browser: in control, or as the seat in an instance.
	pub is_owner: bool,
	pub via: Via,
}

impl Actor {
	pub fn session( &self ) -> Option<&Session> {
		match &self.via {
			Via::Session( session ) => Some( session ),
			Via::Key( _ ) | Via::OAuth( _ ) => None,
		}
	}

	pub fn key( &self ) -> Option<&ApiKey> {
		match &self.via {
			Via::Key( key ) => Some( key ),
			Via::Session( _ ) | Via::OAuth( _ ) => None,
		}
	}

	/// Whether this is someone looking through a view link (AUTH-66).
	pub fn is_viewing( &self ) -> bool {
		self.session().is_some_and( |session| !session.view_link_id.is_empty() )
	}

	/// What this request's changes are signed with, and stamped by (KEY-22).
	pub fn by( &self ) -> By {
		let key = match &self.via {
			Via::Session( session ) => session.minted_by_key.clone(),
			Via::Key( key ) => key.id.clone(),
			Via::OAuth( token ) => token.id.clone(),
		};
		By::Account { id: self.user.id , key }
	}

	/// Whether a key opened this session, or it is one. Such a request may not
	/// do what needs the person themself.
	pub fn is_key_born( &self ) -> bool {
		!self.by().key().is_empty()
	}
}

/// Who a request turned out to be.
#[derive( Default )]
pub struct Caller {
	pub scope: Option<Scope>,
	pub actor: Option<Actor>,
	/// The session's credential, for renewing it.
	pub credential: String,
	/// Its credential names an instance that is being restored (INST-38).
	pub offline: bool,
}

/// Resolves the request's credential (INST-14). An `Authorization` header is
/// always an attempt at a key: a bad one is nobody, never the cookie (KEY-3).
pub fn identify( app: &App , headers: &HeaderMap ) -> Result<Caller> {
	let found = match headers.get( header::AUTHORIZATION ) {
		Some( value ) if !value.as_bytes().trim_ascii().is_empty() => {
			from_key( app , value.to_str().unwrap_or_default() )
		}
		_ => from_cookie( app , headers ),
	};
	match found {
		Err( err )
			if as_refusal( &err ).and_then( |refusal| refusal.sent_code() )
				== Some( code::INSTANCE_OFFLINE ) =>
		{
			Ok( Caller { offline: true , ..Caller::default() } )
		}
		Err( err ) => Err( err ),
		Ok( found ) => Ok( found.unwrap_or_default() ),
	}
}

fn from_key( app: &App , value: &str ) -> Result<Option<Caller>> {
	let config = app.config();
	let words: Vec<_> = value.split_whitespace().collect();
	let [ scheme , credential ] = words[ .. ] else { return Ok( None ) };
	if !scheme.eq_ignore_ascii_case( "bearer" ) {
		return Ok( None );
	}
	let Some( ( scope , credential ) ) = open_scope( app , credential )? else { return Ok( None ) };
	let app_token = scope.store.read( |tx| oauth::authenticate( tx , credential ) )?;
	if let Some( ( token , user ) ) = app_token {
		if oauth::needs_touch( &token ) {
			scope.store.write( |tx| oauth::touch( tx , &token.id ) )?;
		}
		let actor = user.map( |user| Actor {
			role: user.role,
			user,
			is_owner: false,
			via: Via::OAuth( Box::new( token ) ),
		} );
		return Ok( Some( Caller { scope: Some( scope ) , actor , ..Caller::default() } ) );
	}
	if !config.auth.api_keys {
		return Ok( None );
	}
	let found = scope.store.read( |tx| api_keys::authenticate( tx , credential ) )?;
	let Some( Authed { key , user , role } ) = found else { return Ok( None ) };
	// A service account is the portal's: switched off, its keys only sleep.
	if ( user.is_service() && !config.auth.portal ) || scope.instance.auth_overrides.api_keys_off {
		return Ok( None );
	}
	if api_keys::needs_touch( &key ) {
		scope.store.write( |tx| api_keys::touch( tx , &key.id ) )?;
	}
	let actor = Actor { user , role , is_owner: false , via: Via::Key( key ) };
	Ok( Some( Caller { scope: Some( scope ) , actor: Some( actor ) , ..Caller::default() } ) )
}

fn from_cookie( app: &App , headers: &HeaderMap ) -> Result<Option<Caller>> {
	let Some( whole ) = cookie_credential( app , headers ) else { return Ok( None ) };
	let Some( ( scope , credential ) ) = open_scope( app , &whole )? else { return Ok( None ) };
	let ( session , user , role ) = match scope.store.read( |tx| sessions::lookup( tx , credential ) )? {
		Lookup::Live( found ) => ( found.session , found.user , found.role ),
		Lookup::Expired( id ) => {
			scope.store.write( |tx| sessions::delete( tx , &id ) )?;
			return Ok( None );
		}
		Lookup::Dead => return Ok( None ),
	};
	let is_owner = role.is_admin() && scope.store.read( |tx| owner::is_owner( tx , &user ) )?;
	let credential = credential.to_string();
	let actor = Actor { user , role , is_owner , via: Via::Session( session ) };
	Ok( Some( Caller { scope: Some( scope ) , actor: Some( actor ) , credential , offline: false } ) )
}

/// What signing in and staying signed in go by.
pub fn policy( config: &Config ) -> sessions::Policy {
	sessions::Policy {
		session_ttl_seconds: config.auth.session_ttl_seconds,
		session_max_age_seconds: config.auth.session_max_age_seconds,
		two_factor: config.auth.two_factor,
		passwords: config.auth.passwords,
	}
}

/// Splits `<scope>.<id>.<secret>` and opens the scope. `None` when there is no
/// such scope: the caller answers as for a wrong secret.
pub fn open_scope<'c>( app: &App , credential: &'c str ) -> Result<Option<( Scope , &'c str )>> {
	let Some( ( scope , rest ) ) = credential.split_once( '.' ) else { return Ok( None ) };
	if rest.split( '.' ).count() != 2 {
		return Ok( None );
	}
	let scope = app.instances.enter( scope )?;
	if scope.is_none() {
		// The hash a real lookup would have cost (INST-15).
		let secret = rest.rsplit( '.' ).next().unwrap_or_default();
		crate::encryption::token_matches( secret , &crate::encryption::hash_token( "" ) );
	}
	Ok( scope.map( |scope| ( scope , rest ) ) )
}

/// The credential in the session cookie, whether or not it is still good.
pub fn cookie_credential( app: &App , headers: &HeaderMap ) -> Option<String> {
	let sealed = cookie( headers , &cookie_name( &app.config() ) )?;
	app.root_key().subkey( COOKIE ).open_text( &sealed ).ok()
}

/// Ends the session this browser holds, whichever scope it is in (AUTH-10).
pub fn end_cookie_session( app: &App , headers: &HeaderMap ) -> Result<()> {
	if let Some( whole ) = cookie_credential( app , headers )
		&& let Ok( Some( ( scope , credential ) ) ) = open_scope( app , &whole )
	{
		scope.store.write( |tx| match sessions::lookup( tx , credential )? {
			Lookup::Live( found ) => sessions::delete( tx , &found.session.id ),
			Lookup::Expired( id ) => sessions::delete( tx , &id ),
			Lookup::Dead => Ok( false ),
		} )?;
	}
	Ok( () )
}

/// Whether a session is still good, without counting as activity: for a
/// stream, which stays open after the check at its start.
pub fn still_signed_in( app: &App , whole: &str ) -> bool {
	let signed_in = || -> Result<bool> {
		let Some( ( scope , credential ) ) = open_scope( app , whole )? else { return Ok( false ) };
		let found = scope.store.read( |tx| sessions::lookup( tx , credential ) )?;
		Ok( matches!( found , Lookup::Live( _ ) ) )
	};
	signed_in().unwrap_or( false )
}

/// One cookie of a request.
pub fn cookie( headers: &HeaderMap , name: &str ) -> Option<String> {
	headers
		.get_all( header::COOKIE )
		.iter()
		.filter_map( |line| line.to_str().ok() )
		.flat_map( |line| line.split( ';' ) )
		.filter_map( |pair| pair.trim().split_once( '=' ) )
		.find( |( own , _ )| *own == name )
		.map( |( _ , value )| value.trim_matches( '"' ).to_string() )
}

fn cookie_name( config: &Config ) -> String {
	let prefix = if config.server.secure_cookies { "__Host-" } else { "" };
	format!( "{prefix}{}" , config.server.cookie_name )
}

/// The `Set-Cookie` for a session (AUTH-7). `whole` is its credential with
/// the scope, or empty to sign the browser out.
pub fn session_cookie( app: &App , whole: &str ) -> String {
	let config = app.config();
	let ( value , age ) = if whole.is_empty() {
		( String::new() , -1 )
	} else {
		( app.root_key().subkey( COOKIE ).seal_text( whole ) , config.auth.session_ttl_seconds )
	};
	let secure = if config.server.secure_cookies { "; Secure" } else { "" };
	format!(
		"{}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure}",
		cookie_name( &config )
	)
}
