//! What a browser opens: the page itself, its files and its icons.

use axum::http::{ HeaderName , header };
use percent_encoding::percent_decode_str;

use crate::assets::{ Conditions , Page , Reply , not_found_text };
use crate::brand::{ self , BrandSettings };
use crate::errors::{ Result , not_found };
use crate::http::{ Ctx , Response };
use crate::{ error_page , security };

/// The scope the password form signs in to (INST-18).
pub const HINT: &str = "instance_hint";

/// Answers a path that is no declared route.
pub fn serve( c: &Ctx ) -> Result<Response> {
	if let Some( answer ) = crate::routes::live_reload::answer( c ) {
		return answer;
	}
	let is_reading = matches!( c.method.as_str() , "GET" | "HEAD" );
	let is_api = c.normal_path == "/api" || c.normal_path.starts_with( "/api/" );
	let Ok( path ) = percent_decode_str( &c.path ).decode_utf8() else {
		return Err( not_found( "not found" ).into() );
	};
	if !is_reading || is_api {
		return Err( not_found( "not found" ).into() );
	}
	if let Some( answer ) = for_server( c , &path ) {
		return Ok( answer );
	}
	let conditions = conditions( c );
	if let Some( page ) = page_of( c , &path )? {
		let reply = c.app.assets.page( page , &conditions );
		return reply.map( sent ).ok_or_else( || not_found( "not found" ).into() );
	}
	if let Some( icon ) = brand_file( c , &path , &conditions ) {
		return Ok( sent( icon ) );
	}
	if let Some( reply ) = c.app.assets.serve( &path , &conditions ) {
		return Ok( sent( reply ) );
	}
	// A missing script reads clearly in the console.
	if [ ".js" , ".css" ].iter().any( |suffix| c.normal_path.ends_with( suffix ) ) {
		return Ok( sent( not_found_text() ) );
	}
	Err( not_found( "not found" ).into() )
}

/// The pages that are not found by their file (HTTP-25). Opening one spends
/// nothing: a link preview may be what opens it.
fn page_of( c: &Ctx , path: &str ) -> Result<Option<Page>> {
	// The social screens whose address has a name in it (static/js/social.js).
	if is_social( path ) {
		return Ok( Some( Page::Credential ) );
	}
	let Some( ( first , rest ) ) = path.trim_start_matches( '/' ).split_once( '/' ) else {
		return Ok( None );
	};
	match first.to_ascii_lowercase().as_str() {
		"login" | "view" => Ok( Some( Page::Credential ) ),
		"join" => {
			let is_on = c.config().auth.invite_links;
			is_on.then_some( Some( Page::Credential ) ).ok_or_else( || not_found( "not found" ).into() )
		}
		"docs" => Ok( Some( Page::Docs ) ),
		"i" if !rest.is_empty() && !rest.contains( '/' ) => {
			set_hint( c , rest );
			Ok( Some( Page::Credential ) )
		}
		_ => Ok( None ),
	}
}

/// `/@ann`, `/@ann/123`, `/tags/cats`, `/lists/5`, and where an app sends
/// someone to sign in.
fn is_social( path: &str ) -> bool {
	let parts: Vec<&str> = path.trim_matches( '/' ).split( '/' ).collect();
	let is_id = |text: &str| !text.is_empty() && text.bytes().all( |byte| byte.is_ascii_digit() );
	match parts[ .. ] {
		[ name ] => name.len() > 1 && name.starts_with( '@' ),
		[ name , id ] if name.starts_with( '@' ) => name.len() > 1 && is_id( id ),
		[ "tags" , name ] => !name.is_empty(),
		[ "lists" , id ] => is_id( id ),
		[ "oauth" , "authorize" ] => true,
		_ => false,
	}
}

/// People pass on the address of a page. Another server that asks for it as an
/// activity is sent to where that is.
fn for_server( c: &Ctx , path: &str ) -> Option<Response> {
	let accept = c.header( "accept" )?;
	let wants = [ "application/activity+json" , "application/ld+json" ].iter().any( |kind| accept.contains( kind ) );
	if !wants || !is_social( path ) || c.config().federation.mode == "off" {
		return None;
	}
	let ( name , id ) = match path.trim_matches( '/' ).split_once( '/' ) {
		Some( ( name , id ) ) => ( name , format!( "/statuses/{id}" ) ),
		None => ( path.trim_matches( '/' ) , String::new() ),
	};
	let name = name.strip_prefix( '@' )?;
	let name = percent_encoding::utf8_percent_encode( name , percent_encoding::NON_ALPHANUMERIC );
	Some( Response::new( 302 ).header( header::LOCATION , format!( "/users/{name}{id}" ) ) )
}

/// Remembers which instance this address signs in to. Any other text is
/// remembered as none, so the page is the same whether or not it exists.
fn set_hint( c: &Ctx , scope: &str ) {
	let is_scope = scope == crate::instances::CONTROL || crate::instances::is_iid( scope );
	let value = if is_scope { scope } else { "none" };
	let secure = if c.config().server.secure_cookies { "; Secure" } else { "" };
	c.add_cookie( &format!( "{HINT}={value}; Path=/; HttpOnly; SameSite=Strict{secure}" ) );
}

pub fn hint( c: &Ctx ) -> Option<String> {
	security::cookie( &c.headers , HINT ).filter( |scope| !scope.is_empty() )
}

/// The icons, the manifest and `/js/brand.js`, drawn from `app.*` (UI-57).
fn brand_file( c: &Ctx , path: &str , conditions: &Conditions ) -> Option<Reply> {
	if !brand::PATHS.contains( &path ) {
		return None;
	}
	let app = &c.config().app;
	let settings = BrandSettings {
		name: app.name.clone(),
		accent: app.accent.clone(),
		initials: app.initials.clone(),
		look: app.look.clone(),
	};
	let own_icon = c.app.assets.read( brand::OWN_ICON );
	c.app.brand.icons( &settings , own_icon.as_deref() ).reply( path , conditions )
}

/// The styled page a person sees instead of a refusal (HTTP-19).
pub fn error( c: &Ctx , status: u16 ) -> Response {
	let reference = ( status >= 500 && status != 503 ).then_some( c.id.as_str() );
	sent( error_page::reply( &c.app.language , status , reference ) )
}

fn conditions( c: &Ctx ) -> Conditions<'_> {
	Conditions {
		accept_encoding: c.header( "accept-encoding" ).unwrap_or_default(),
		if_none_match: c.header( "if-none-match" ).unwrap_or_default(),
	}
}

fn sent( reply: Reply ) -> Response {
	let mut response = Response::new( reply.status );
	for ( name , value ) in reply.headers {
		if let Ok( name ) = HeaderName::from_bytes( name.as_bytes() ) {
			response = response.header( name , value );
		}
	}
	if reply.status != 304 {
		response = response.header( header::CONTENT_LENGTH , reply.body.len().to_string() );
		response.body = crate::http::Body::Bytes( reply.body );
	}
	response
}
