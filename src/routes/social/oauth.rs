//! Signing an app in (RFC 6749 with PKCE). The page at `/oauth/authorize` asks
//! the person; these are what it and the app call.

use base64::Engine;
use macros::{ route , schema };
use serde_json::{ Value , json };

use crate::errors::{ Refusal , Result , conflict , forbidden , refuse };
use crate::http::Ctx;
use crate::http::wire::{ self , Params };
use crate::logs::Kind;
use crate::models::social::accounts;
use crate::models::social::oauth::{ self , Asked , AskedIn , OUT_OF_BAND , OauthApp , SCOPES , Token };
use crate::routes::account::own_session_only;

#[schema]
pub struct AskAppIn {
	#[field( query )]
	pub response_type: Option<String>,
	#[field( query )]
	pub client_id: Option<String>,
	#[field( query )]
	pub redirect_uri: Option<String>,
	#[field( query )]
	pub scope: Option<String>,
	#[field( query )]
	pub code_challenge: Option<String>,
	#[field( query )]
	pub code_challenge_method: Option<String>,
}

#[schema]
pub struct AskedApp {
	pub name: String,
	/// The app's own page, or empty.
	pub website: String,
	/// What it asks to do, in the words of Mastodon's scopes.
	pub scopes: Vec<String>,
	/// Where the app is sent back to, or empty if it shows a code instead.
	pub goes_to: String,
	/// The caller's name on this server, or empty if none is chosen yet.
	pub handle: String,
}

/// An app is known only to the instance whose address it was given. Someone
/// signed in to another has to sign in there first.
fn at_its_instance( c: &Ctx ) -> Result<()> {
	let own = c.scope()?;
	match wire::instance_at( &c.app , &c.host() )? {
		Some( here ) if here.id != own.id => Err( conflict( "other_instance" ).into() ),
		_ => Ok( () ),
	}
}

fn asked( tx: &crate::db::Tx , input: &AskAppIn ) -> Result<Asked> {
	let text = |field: &Option<String>| field.clone().unwrap_or_default();
	oauth::check( tx , &AskedIn {
		response_type: &text( &input.response_type ),
		client_id: &text( &input.client_id ),
		redirect_uri: &text( &input.redirect_uri ),
		scope: &text( &input.scope ),
		challenge: &text( &input.code_challenge ),
		challenge_method: &text( &input.code_challenge_method ),
	} )
}

#[route(
	"GET /api/social/authorize",
	summary = "What an app asks for",
	tag = "Social",
	access = SESSION_ONLY,
	errors = [ 409 ],
)]
fn ask( c: &Ctx , input: AskAppIn ) -> Result<AskedApp> {
	// Refused here as well as in grant, so the page can ask for another link
	// before it offers Allow.
	own_session_only( c )?;
	at_its_instance( c )?;
	let user = c.user_id()?;
	c.store()?.read( |tx| {
		let asked = asked( tx , &input )?;
		let own = accounts::of_user( tx , user )?;
		let shows_code = asked.redirect_uri == OUT_OF_BAND;
		Ok( AskedApp {
			name: asked.app.name,
			website: asked.app.website,
			scopes: asked.scopes,
			goes_to: if shows_code { String::new() } else { asked.redirect_uri },
			handle: own.map( |own| own.username ).unwrap_or_default(),
		} )
	} )
}

#[schema]
pub struct GrantAppIn {
	#[field( omit )]
	pub response_type: Option<String>,
	#[field( omit )]
	pub client_id: Option<String>,
	#[field( omit )]
	pub redirect_uri: Option<String>,
	#[field( omit )]
	pub scope: Option<String>,
	#[field( omit )]
	pub code_challenge: Option<String>,
	#[field( omit )]
	pub code_challenge_method: Option<String>,
	/// Whatever the app sent, given back to it unread.
	#[field( omit , max_length = 2000 )]
	pub state: Option<String>,
	/// false tells the app it was refused.
	pub allow: bool,
}

#[schema]
pub struct GrantedApp {
	/// Where to send the browser, or empty if the code is to be shown.
	pub redirect: String,
	/// The code to type into the app, or empty.
	pub code: String,
}

/// The app's address with more in its query.
fn back_to( uri: &str , pairs: &[ ( &str , &str ) ] ) -> Result<String> {
	let mut address = url::Url::parse( uri )?;
	address.query_pairs_mut().extend_pairs( pairs.iter().filter( |( _ , value )| !value.is_empty() ) );
	Ok( address.into() )
}

#[route(
	"POST /api/social/authorize",
	summary = "Let an app in, or refuse it",
	tag = "Social",
	access = SESSION_ONLY,
	errors = [ 409 ],
)]
fn grant( c: &Ctx , input: GrantAppIn ) -> Result<GrantedApp> {
	// An app keeps its token for good, so a session that a key opened may not
	// make one (KEY-17).
	own_session_only( c )?;
	at_its_instance( c )?;
	let user = c.user_id()?;
	let state = input.state.clone().unwrap_or_default();
	let asking = AskAppIn {
		response_type: input.response_type,
		client_id: input.client_id,
		redirect_uri: input.redirect_uri,
		scope: input.scope,
		code_challenge: input.code_challenge,
		code_challenge_method: input.code_challenge_method,
	};
	let ( asked , code ) = c.store()?.write( |tx| {
		let asked = asked( tx , &asking )?;
		if !input.allow {
			return Ok( ( asked , String::new() ) );
		}
		if accounts::of_user( tx , user )?.is_none() {
			return Err( forbidden( "no_profile" , "Choose your name on this server first" ).into() );
		}
		let code = oauth::grant( tx , &asked , user )?;
		Ok( ( asked , code ) )
	} )?;
	if input.allow {
		c.audit( Kind::Auth , "app signed in" , json!( { "app": asked.app.name , "scopes": asked.scopes } ) );
	}
	if asked.redirect_uri == OUT_OF_BAND {
		return Ok( GrantedApp { redirect: String::new() , code } );
	}
	let answer = if input.allow { ( "code" , code.as_str() ) } else { ( "error" , "access_denied" ) };
	let redirect = back_to( &asked.redirect_uri , &[ answer , ( "state" , &state ) ] )?;
	Ok( GrantedApp { redirect , code: String::new() } )
}

/// The app's id and secret, from the form or from `Authorization: Basic`.
fn client_of( c: &Ctx , p: &Params ) -> ( String , String ) {
	let basic = c.header( "authorization" ).and_then( |value| {
		let ( scheme , rest ) = value.split_once( ' ' )?;
		if !scheme.eq_ignore_ascii_case( "basic" ) {
			return None;
		}
		let bytes = base64::engine::general_purpose::STANDARD.decode( rest.trim() ).ok()?;
		let text = String::from_utf8( bytes ).ok()?;
		let ( id , secret ) = text.split_once( ':' )?;
		Some( ( id.to_string() , secret.to_string() ) )
	} );
	basic.unwrap_or_else( || {
		( p.text( "client_id" ).unwrap_or_default() , p.text( "client_secret" ).unwrap_or_default() )
	} )
}

fn oauth_error( status: u16 , name: &str , text: &str ) -> Refusal {
	refuse( status , text ).with( "error" , name ).with( "error_description" , text )
}

fn token_json( scope: &str , token: &Token , whole: &str ) -> Value {
	json!( {
		"access_token": format!( "{scope}.{whole}" ),
		"token_type": "Bearer",
		"scope": token.scopes.join( " " ),
		"created_at": token.created_at.map_or( 0 , |at| at.unix() ),
	} )
}

#[route(
	"POST /oauth/token",
	summary = "Trade a code for a token",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "oauth",
)]
fn token( c: &Ctx , p: Params ) -> Result<Value> {
	let scope = c.scope()?;
	let ( id , secret ) = client_of( c , &p );
	let kind = p.text( "grant_type" ).unwrap_or_default();
	let text = |name: &str| p.text( name ).unwrap_or_default();
	let made = scope.store.write( |tx| {
		let app: OauthApp = match oauth::authenticate_app( tx , &id , &secret ) {
			Ok( app ) => app,
			Err( err ) if crate::errors::as_refusal( &err ).is_some() => {
				return Ok( Err( oauth_error( 401 , "invalid_client" , "Unknown client or wrong secret." ) ) );
			}
			Err( err ) => return Err( err ),
		};
		match kind.as_str() {
			"authorization_code" => {
				oauth::redeem( tx , &app , &text( "code" ) , &text( "redirect_uri" ) , &text( "code_verifier" ) )
			}
			"client_credentials" => {
				// Without an account there is nothing to write as.
				let wanted = oauth::parse_scopes( &text( "scope" ) )?;
				let held = Token { scopes: app.scopes.clone() , ..Token::default() };
				if !wanted.iter().all( |scope| held.allows( scope ) ) {
					return Ok( Err( oauth_error( 400 , "invalid_scope" , "The app registered for less." ) ) );
				}
				Ok( Ok( oauth::issue( tx , &app , 0 , wanted )? ) )
			}
			_ => Ok( Err( oauth_error(
				400,
				"unsupported_grant_type",
				"Only authorization_code and client_credentials are supported.",
			) ) ),
		}
	} )?;
	let ( token , whole ) = made?;
	Ok( token_json( &scope.id , &token , &whole ) )
}

#[route(
	"POST /oauth/revoke",
	summary = "Give a token back",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "oauth",
)]
fn revoke( c: &Ctx , p: Params ) -> Result<Value> {
	let scope = c.scope()?;
	let ( id , secret ) = client_of( c , &p );
	let whole = p.text( "token" ).unwrap_or_default();
	let own = whole.strip_prefix( &format!( "{}." , scope.id ) ).unwrap_or_default().to_string();
	scope.store.write( |tx| {
		let app = oauth::authenticate_app( tx , &id , &secret )?;
		oauth::give_back( tx , &app , &own )
	} )?;
	Ok( json!( {} ) )
}

#[route(
	"GET /.well-known/oauth-authorization-server",
	summary = "How an app signs in here",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "oauth",
)]
fn metadata( c: &Ctx ) -> Result<Value> {
	let base = c.base_url();
	Ok( json!( {
		"issuer": format!( "{base}/" ),
		"authorization_endpoint": format!( "{base}/oauth/authorize" ),
		"token_endpoint": format!( "{base}/oauth/token" ),
		"revocation_endpoint": format!( "{base}/oauth/revoke" ),
		"app_registration_endpoint": format!( "{base}/api/v1/apps" ),
		"service_documentation": "https://docs.joinmastodon.org/",
		"scopes_supported": SCOPES,
		"response_types_supported": [ "code" ],
		"response_modes_supported": [ "query" ],
		"grant_types_supported": [ "authorization_code" , "client_credentials" ],
		"token_endpoint_auth_methods_supported": [ "client_secret_basic" , "client_secret_post" ],
		"code_challenge_methods_supported": [ "S256" ],
	} ) )
}

#[cfg( test )]
mod tests {
	use super::back_to;

	#[test]
	fn an_answer_joins_what_the_address_already_says() {
		let back = |uri| back_to( uri , &[ ( "code" , "a b" ) , ( "state" , "" ) ] ).unwrap();
		assert_eq!( back( "https://a.example/x?y=1" ) , "https://a.example/x?y=1&code=a+b" );
		assert_eq!( back( "app://back" ) , "app://back?code=a+b" );
	}
}
