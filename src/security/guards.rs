//! What has to hold before a route runs (HTTP-4), and before any route is
//! even looked at: the view-only rule (HTTP-12) and control's list (INST-8).

use super::{ Actor , Via };
use crate::apidoc::{ Access , Op , Role as Needs };
use crate::encryption;
use crate::errors::{ Refusal , Result , code , forbidden , not_found , refuse };
use crate::features;
use crate::http::{ Ctx , Route };
use crate::models::Role;

/// The guards of a route, in order: its feature, who may call, its extras.
pub fn check( c: &Ctx , route: &Route ) -> Result<()> {
	let op = &route.doc.op;
	if let Some( feature ) = op.feature
		&& !op.no_switch
	{
		features::require( c , feature )?;
	}
	let actor = c.actor.borrow();
	who( op , actor.as_ref() , c.in_control() )?;
	drop( actor );
	route.guards.iter().try_for_each( |guard| guard( c ) )
}

fn who( op: &Op , actor: Option<&Actor> , in_control: bool ) -> Result<() , Refusal> {
	// The owner's and an instance admin's routes do not show they exist.
	match op.role {
		Some( Needs::Owner ) => {
			return if actor.is_some_and( |actor| actor.is_owner ) { Ok( () ) } else { Err( hidden() ) };
		}
		Some( Needs::InstanceAdmin ) => {
			let allowed = actor.is_some_and( |actor| {
				let is_session = actor.key().is_none();
				actor.is_owner || ( is_session && actor.role == Role::InstanceAdmin && !in_control )
			} );
			return if allowed { Ok( () ) } else { Err( hidden() ) };
		}
		Some( Needs::Admin ) | None => {}
	}
	if op.access == Access::Public {
		return Ok( () );
	}
	let Some( actor ) = actor else { return Err( not_authenticated() ) };
	if op.access == Access::KeyOnly && actor.key().is_none() {
		return Err( forbidden(
			code::FORBIDDEN,
			"this endpoint requires an API key, not a signed-in session",
		) );
	}
	if op.role == Some( Needs::Admin ) && !actor.role.is_admin() {
		return Err( forbidden( code::NOT_ADMIN , "forbidden" ) );
	}
	if op.access == Access::SessionOnly && actor.session().is_none() {
		return Err( session_only() );
	}
	Ok( () )
}

pub fn not_authenticated() -> Refusal {
	refuse( 401 , "not authenticated" ).code( code::NOT_AUTHENTICATED )
}

pub fn session_only() -> Refusal {
	forbidden( code::SESSION_ONLY , "this endpoint requires a signed-in session, not an API key" )
}

/// What an owner's route answers to anyone else.
pub fn hidden() -> Refusal {
	not_found( "not_found" ).code( code::NOT_FOUND )
}

/// Only control's own screens (INST-28).
pub fn in_control( c: &Ctx ) -> Result<()> {
	if c.in_control() { Ok( () ) } else { Err( hidden().into() ) }
}

/// The owner in control, or the key the portal holds there (INST-33).
pub fn owner_or_control_key( c: &Ctx ) -> Result<()> {
	in_control( c )?;
	let actor = c.actor()?;
	let is_control_key =
		actor.key().is_some_and( |key| key.role == Role::Admin && actor.user.is_service() );
	if actor.is_owner || is_control_key { Ok( () ) } else { Err( hidden().into() ) }
}

/// The token of the browser's own session (HTTP-8). A key needs none: no
/// browser attaches one by itself (KEY-25).
pub fn csrf( c: &Ctx , sent: &str ) -> Result<()> {
	let actor = c.actor()?;
	match &actor.via {
		Via::Key( _ ) | Via::OAuth( _ ) => Ok( () ),
		Via::Session( session )
			if !sent.is_empty() && encryption::same( &session.csrf_token , sent ) =>
		{
			Ok( () )
		}
		Via::Session( _ ) => Err( forbidden( code::FORBIDDEN , "invalid csrf token" ).into() ),
	}
}

/// A sign-in form has no token yet, so its request has to be one only this
/// site's own page can send (AUTH-46).
pub fn same_origin( c: &Ctx ) -> Result<()> {
	let kind = c.header( "content-type" ).unwrap_or_default();
	let is_json = kind
		.split( ';' )
		.next()
		.is_some_and( |kind| kind.trim().eq_ignore_ascii_case( "application/json" ) );
	let is_ours = c.header( "sec-fetch-site" ).is_none_or( |site| matches!( site , "" | "same-origin" ) );
	if is_json && is_ours {
		return Ok( () );
	}
	let message = if c.normal_path.starts_with( "/api/join/" ) {
		"invite links must be used from this site's own page"
	} else {
		"login must be submitted from this site's own login page"
	};
	Err( forbidden( code::FORBIDDEN , message ).into() )
}

/// The API paths a control credential reaches. Every other one answers 404
/// there: a route an app adds stays out of control until it is listed.
const CONTROL_PATHS: &[ &str ] = &[
	"/api/me",
	"/api/logout",
	"/api/language",
	"/api/health",
	"/api/ready",
	"/api/api.json",
	"/api/api.md",
	"/api/mcp.json",
	"/api/mcp.md",
	"/api/logs/events",
	"/api/live",
	// Nudges in control's own scope: only server-wide topics are told there,
	// such as the owner's Jobs screen's.
	"/api/changes",
	// Counts for the whole server, for a control key.
	"/metrics",
	"/api/login",
	"/api/keys",
];
const CONTROL_FOLDERS: &[ &str ] = &[
	"/api/account/",
	"/api/bulk/account/",
	"/api/keys/",
	"/api/owner/",
	"/api/login/",
	"/api/join/",
];

pub fn control_may_call( path: &str ) -> bool {
	let is_api =
		path == "/api" || path.starts_with( "/api/" ) || path == "/mcp" || path == "/metrics";
	!is_api
		|| CONTROL_PATHS.contains( &path )
		|| CONTROL_FOLDERS.iter().any( |folder| path.starts_with( folder ) )
}

/// What a viewer may send besides reads: only what takes its own access away,
/// or keeps its own key current.
const VIEWER_WRITES: &[ &str ] = &[
	"/api/logout",
	"/api/account/login-link/cancel",
	"/api/account/sessions/revoke-others",
	"/api/bulk/account/sessions/revoke",
	"/api/keys/self/rotate",
	"/api/keys/self/mint",
	"/api/keys/self/revoke",
];

fn is_read( method: &str ) -> bool {
	matches!( method , "GET" | "HEAD" | "OPTIONS" )
}

/// `path` may be a real path or a route's own.
pub fn viewer_may_call( method: &str , path: &str ) -> bool {
	let ends_a_session =
		path.strip_prefix( "/api/account/sessions/" ).is_some_and( |rest| rest.ends_with( "/revoke" ) );
	is_read( method ) || ( method == "POST" && ( VIEWER_WRITES.contains( &path ) || ends_a_session ) )
}

/// The sign-in settings: what someone looking through a view link may not even
/// read (AUTH-66).
const SIGN_IN_SETTINGS: &[ &str ] = &[
	"/api/account/sessions",
	"/api/bulk/account/sessions",
	"/api/account/login-link",
	"/api/account/view-links",
	"/api/account/two-factor",
	"/api/account/password",
	"/api/account/pin",
	"/api/keys",
	"/api/bulk/keys",
];

fn view_link_may_call( method: &str , path: &str ) -> bool {
	let is_hidden = SIGN_IN_SETTINGS.iter().any( |hidden| {
		path.strip_prefix( hidden ).is_some_and( |rest| rest.is_empty() || rest.starts_with( '/' ) )
	} );
	( method == "POST" && path == "/api/logout" ) || ( is_read( method ) && !is_hidden )
}

/// Signing in is not acting as the viewer: it is becoming someone.
fn is_signing_in( path: &str ) -> bool {
	path == "/api/login"
		|| path == "/api/view"
		|| path.starts_with( "/api/login/" )
		|| path.starts_with( "/api/join/" )
}

/// The one rule in front of every route: a viewer reads. `/mcp` is let through
/// and holds each tool to it (MCP-16).
pub fn view_only( actor: &Actor , method: &str , path: &str ) -> Result<() , Refusal> {
	if is_signing_in( path ) {
		return Ok( () );
	}
	if actor.is_viewing() && !view_link_may_call( method , path ) {
		let message = "a view link shows the account read-only, without its sign-in settings";
		return Err( forbidden( code::VIEW_ONLY , message ) );
	}
	if actor.role <= Role::Viewer && path != "/mcp" && !viewer_may_call( method , path ) {
		return Err( forbidden( code::VIEW_ONLY , "view_only" ) );
	}
	Ok( () )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::{ ApiKey , Session , User };

	fn actor( role: Role , via: Via ) -> Actor {
		let user = User { id: 7 , role , ..User::default() };
		Actor { user , role , is_owner: false , via }
	}

	fn session( role: Role ) -> Actor {
		actor( role , Via::Session( Session::default() ) )
	}

	fn key( role: Role ) -> Actor {
		actor( role , Via::Key( ApiKey::default() ) )
	}

	fn refusal( op: Op , actor: Option<&Actor> ) -> Option<( u16 , &'static str )> {
		let refused = who( &op , actor , false ).err()?;
		Some( ( refused.status , refused.sent_code().unwrap() ) )
	}

	#[test]
	fn a_route_is_for_whoever_it_declares() {
		let signed = Op::NEW;
		assert_eq!( refusal( signed , None ) , Some( ( 401 , "not_authenticated" ) ) );
		assert_eq!( refusal( signed , Some( &key( Role::User ) ) ) , None );

		let session_only = Op { access: Access::SessionOnly , ..Op::NEW };
		assert_eq!( refusal( session_only , Some( &key( Role::User ) ) ) , Some( ( 403 , "session_only" ) ) );

		let key_only = Op { access: Access::KeyOnly , ..Op::NEW };
		assert_eq!( refusal( key_only , Some( &session( Role::Admin ) ) ) , Some( ( 403 , "forbidden" ) ) );

		let admin = Op { role: Some( Needs::Admin ) , ..Op::NEW };
		assert_eq!( refusal( admin , Some( &session( Role::User ) ) ) , Some( ( 403 , "not_admin" ) ) );
		assert_eq!( refusal( admin , Some( &key( Role::Admin ) ) ) , None );
		assert_eq!( refusal( Op { access: Access::Public , ..Op::NEW } , None ) , None );
	}

	#[test]
	fn the_owners_routes_look_like_nothing_to_anyone_else() {
		let owner = Op { role: Some( Needs::Owner ) , ..Op::NEW };
		for other in [ None , Some( &session( Role::Admin ) ) , Some( &key( Role::Admin ) ) ] {
			assert_eq!( refusal( owner , other ) , Some( ( 404 , "not_found" ) ) );
		}
		let seat = Actor { is_owner: true , ..session( Role::Admin ) };
		assert_eq!( refusal( owner , Some( &seat ) ) , None );

		let instance_admin = Op { role: Some( Needs::InstanceAdmin ) , ..Op::NEW };
		assert_eq!( refusal( instance_admin , Some( &session( Role::InstanceAdmin ) ) ) , None );
		assert_eq!( refusal( instance_admin , Some( &seat ) ) , None );
		let by_key = refusal( instance_admin , Some( &key( Role::InstanceAdmin ) ) );
		assert_eq!( by_key , Some( ( 404 , "not_found" ) ) );
	}

	#[test]
	fn a_viewer_reads_and_signs_out() {
		let viewer = session( Role::Viewer );
		let allowed = |method , path| view_only( &viewer , method , path ).is_ok();
		assert!( allowed( "GET" , "/api/files" ) );
		assert!( !allowed( "POST" , "/api/files" ) );
		assert!( allowed( "POST" , "/api/logout" ) );
		assert!( allowed( "POST" , "/api/account/sessions/abc/revoke" ) );
		assert!( !allowed( "POST" , "/api/account/sessions/abc/label" ) );
		assert!( allowed( "POST" , "/api/login" ) );
		assert!( allowed( "POST" , "/mcp" ) );
		assert!( view_only( &session( Role::User ) , "POST" , "/api/files" ).is_ok() );
		assert!( view_only( &session( Role::Unknown ) , "POST" , "/api/files" ).is_err() );
	}

	#[test]
	fn a_view_link_hides_the_sign_in_settings() {
		let opened = Session { view_link_id: "v".into() , ..Session::default() };
		let viewing = actor( Role::Viewer , Via::Session( opened ) );
		let allowed = |method , path| view_only( &viewing , method , path ).is_ok();
		assert!( allowed( "GET" , "/api/me" ) );
		assert!( allowed( "POST" , "/api/logout" ) );
		assert!( !allowed( "GET" , "/api/keys" ) );
		assert!( !allowed( "GET" , "/api/account/sessions" ) );
		assert!( !allowed( "POST" , "/api/account/sessions/abc/revoke" ) );
		for path in [
			"/api/account/sessions",
			"/api/account/sessions/abc/revoke",
			"/api/account/login-link/cancel",
			"/api/account/two-factor/start",
			"/api/account/password",
			"/api/account/pin",
			"/api/keys",
			"/api/keys/self/rotate",
			"/api/bulk/account/sessions/revoke",
		] {
			assert!( !allowed( "GET" , path ) , "{path}" );
		}
		for path in [ "/api/me" , "/api/files" , "/api/account/rename" , "/api/account/theme" ] {
			assert!( allowed( "GET" , path ) , "{path}" );
		}
	}

	#[test]
	fn control_reaches_only_its_list() {
		assert!( control_may_call( "/api/me" ) );
		assert!( control_may_call( "/api/owner/instances" ) );
		assert!( control_may_call( "/js/app.js" ) );
		assert!( control_may_call( "/api/changes" ) );
		assert!( control_may_call( "/metrics" ) );
		for path in [ "/api/files" , "/api/admin/users" , "/mcp" , "/api/mex" , "/api/keysx" ] {
			assert!( !control_may_call( path ) , "{path}" );
		}
	}
}
