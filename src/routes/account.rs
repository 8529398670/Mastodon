use macros::{ route , schema };

use super::types::*;
use crate::errors::Result;
use crate::errors::{ code , conflict , forbidden };
use crate::features;
use crate::http::Ctx;
use crate::instances::Scope;
use crate::models::login_tokens::{ self , Issued , LinkOptions , LinkTtl , LoginToken };
use crate::models::view_links;
use crate::models::{ Kind as AccountKind , users };
use crate::time::Time;

use super::appearance;

use crate::logs::Kind;
use serde_json::json;

use crate::models::invite_links;

/// What a fresh login link says about itself, in the three replies that carry
/// it (AUTH-15, AUTH-19).
pub( super ) struct LinkFacts {
	pub expires_at: Option<Time>,
	pub expires_in_seconds: u64,
	pub login_path: String,
	pub max_uses: u64,
	pub unlimited: bool,
}

pub( super ) fn link_facts( scope: &Scope , issued: &Issued ) -> LinkFacts {
	let link = &issued.link;
	let seconds = link.expires_at.map_or( 0 , |at| at.seconds_since( Time::now() ).max( 0 ) );
	LinkFacts {
		expires_at: link.expires_at,
		expires_in_seconds: u64::try_from( seconds ).unwrap_or( 0 ),
		login_path: format!( "/login/{}.{}" , scope.id , issued.credential ),
		max_uses: if link.unlimited { 0 } else { u64::from( link.max_uses ) },
		unlimited: link.unlimited,
	}
}

/// The options of a link as the request asked for them, with the configured
/// lifetimes for what it left out (AUTH-15).
pub( super ) fn link_options(
	c: &Ctx,
	max_uses: Option<u64>,
	minutes: Option<u64>,
) -> Result<LinkOptions> {
	let config = c.config();
	let ttl = LinkTtl {
		once_seconds: config.auth.login_token_ttl_seconds,
		multi_seconds: config.auth.multi_use_login_token_ttl_seconds,
	};
	// A value too large for i64 is out of range whatever the bound is.
	let wide = |value: Option<u64>| value.map( |n| i64::try_from( n ).unwrap_or( i64::MAX ) );
	LinkOptions::from_request( wide( max_uses ) , wide( minutes ) , &ttl )
}

/// An account's live login link, as the user list and `/api/me` show it.
pub( super ) fn login_link_of( link: &LoginToken ) -> LoginLink {
	LoginLink {
		created_at: link.created_at.unwrap_or_else( Time::now ),
		expires_at: link.expires_at,
		last_used_at: link.used_at,
		max_uses: if link.unlimited { 0 } else { u64::from( link.max_uses ) },
		unlimited: link.unlimited,
		uses: u64::from( link.used() ),
	}
}

/// What a request that only a session of the person's own may do refuses to a
/// session an API key's link opened (AUTH-19).
pub( super ) fn own_session_only( c: &Ctx ) -> Result<()> {
	if c.actor()?.is_key_born() {
		return Err( forbidden(
			code::SESSION_ONLY,
			"this needs a session you signed in to yourself, not one an API key's login link opened",
		)
		.into() );
	}
	Ok( () )
}

#[schema]
pub struct CreateMyLoginLinkIn {
	/// 0 never expires. Default auth.login_token_ttl_seconds for a link that works once,
	/// auth.multi_use_login_token_ttl_seconds otherwise.
	#[field(
		omit,
		nullable,
		minimum = 0,
		maximum = 525600,
		error = "max_uses must be 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"
	)]
	pub expires_in_minutes: Option<u64>,
	/// Sign-ins the link allows: 1-1000, or 0 for unlimited. Default 1.
	#[field(
		omit,
		nullable,
		minimum = 0,
		maximum = 1000,
		error = "max_uses must be 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"
	)]
	pub max_uses: Option<u64>,
}

#[schema]
pub struct CreateMyLoginLinkOut {
	/// null when it never expires.
	pub expires_at: Option<Time>,
	/// 0 when it never expires.
	pub expires_in_seconds: u64,
	/// Path of the login link. A credential: treat it like a password.
	pub login_path: String,
	/// 0 when unlimited.
	pub max_uses: u64,
	pub unlimited: bool,
}

/// A link that signs your own account in on a browser or another device. An API key may ask only if
/// your account let it, from a browser session (POST /api/keys/{key_id}/sign-in); its link works
/// once, for at most 15 minutes.
#[route(
	"POST /api/account/login-link",
	summary = "A login link for yourself",
	tag = "Account",
	mcp = "create_my_login_link",
	call = with_login_url,
	mcp_note = "Only works if this key was allowed to make sign-in links, on the API keys card. Answers with login_url (open it to sign in; it works once, for at most 15 minutes), expires_at and max_uses. Any older link the account could still use stops working; its signed-in devices stay signed in. Revoking or deleting this API key voids the link while it is unused, and signs out every device it signed in.",
)]
fn create_my_login_link( c: &Ctx , input: CreateMyLoginLinkIn ) -> Result<CreateMyLoginLinkOut> {
	let facts = own_link( c , input.max_uses , input.expires_in_minutes )?;
	Ok( CreateMyLoginLinkOut {
		expires_at: facts.expires_at,
		expires_in_seconds: facts.expires_in_seconds,
		login_path: facts.login_path,
		max_uses: facts.max_uses,
		unlimited: facts.unlimited,
	} )
}

/// Makes the caller's own login link (AUTH-19). A key may ask only if its
/// account let it, and its link works once for at most 15 minutes (KEY-18).
pub( super ) fn own_link( c: &Ctx , max_uses: Option<u64> , minutes: Option<u64> ) -> Result<LinkFacts> {
	let options = link_options( c , max_uses , minutes )?;
	let ( by , key ) = {
		let actor = c.actor()?;
		( actor.by() , actor.key().map( |key| key.id.clone() ) )
	};
	let scope = c.scope()?;
	// bcrypt before the write, so the single writer is not held for it (DATA-33).
	let prepared = login_tokens::prepare();
	let issued = scope
		.store
		.write( |tx| login_tokens::issue_own( tx , &by , key.as_deref() , prepared , &options ) )?;
	let facts = link_facts( &scope , &issued );
	c.audit(
		Kind::Auth,
		"own login link created",
		json!( { "max_uses": facts.max_uses , "expires_at": facts.expires_at } ),
	);
	Ok( facts )
}

#[schema]
pub struct CancelMyLoginLinkOut {
	pub ok: bool,
	/// Links removed: 0 or 1.
	pub removed: u64,
}

/// Void your account's live login link without making a new one. Devices it already signed in stay
/// signed in. Answers with removed: 0 or 1.
#[route(
	"POST /api/account/login-link/cancel",
	summary = "Stop your own login link working",
	tag = "Account",
	mcp = "cancel_my_login_link",
	destructive,
)]
fn cancel_my_login_link( c: &Ctx ) -> Result<CancelMyLoginLinkOut> {
	let user_id = c.user_id()?;
	let removed = c.store()?.write( |tx| login_tokens::cancel_own( tx , user_id ) )?;
	c.audit( Kind::Auth , "own login link cancelled" , json!( { "removed": removed } ) );
	Ok( CancelMyLoginLinkOut { ok: true , removed: removed as u64 } )
}

#[schema]
pub struct SetPinIn {
	pub pin: String,
}

#[schema]
pub struct SetPinOut {
	pub has_pin: bool,
	pub ok: bool,
}

#[route(
	"POST /api/account/pin",
	summary = "Set or clear your PIN",
	tag = "Account",
	access = SESSION_ONLY,
	feature = "invite_links",
)]
fn set_pin( c: &Ctx , input: SetPinIn ) -> Result<SetPinOut> {
	own_session_only( c )?;
	let user_id = c.user_id()?;
	let has_pin = !input.pin.is_empty();
	// An empty PIN clears it; anything else is 4 to 8 digits (AUTH-36).
	let hash = if has_pin {
		let hashed = invite_links::hash_pin( &input.pin );
		Some( hashed.map_err( |_| crate::errors::invalid( "bad_pin" ) )? )
	} else {
		None
	};
	c.store()?.write( |tx| match hash {
		Some( hash ) => invite_links::set_pin( tx , user_id , hash ),
		None => invite_links::clear_pin( tx , user_id ),
	} )?;
	c.audit( Kind::Auth , "pin changed" , json!( { "has_pin": has_pin } ) );
	Ok( SetPinOut { has_pin , ok: true } )
}

#[schema]
pub struct RenameAccountIn {
	#[field( min_length = 1 , max_length = 80 , error = "display name must be 1-80 characters" )]
	pub display_name: String,
	#[field( omit , nullable )]
	pub expect: Option<String>,
}

#[schema]
pub struct RenameAccountOut {
	pub display_name: String,
	pub ok: bool,
}

/// Change your own display name (1-80 characters). expect, when given, is the name you think it has
/// now; if someone changed it meanwhile the rename is refused with the current name, so nothing is
/// overwritten unseen.
#[route(
	"POST /api/account/rename",
	summary = "Rename your account",
	tag = "Account",
	errors = [ 409 ],
	mcp = "rename_account",
)]
fn rename_account( c: &Ctx , input: RenameAccountIn ) -> Result<RenameAccountOut> {
	let by = c.actor()?.by();
	let user_id = by.id();
	let change = c.store()?.write( |tx| {
		if let Some( expect ) = &input.expect {
			let current = users::require( tx , user_id )?.display_name;
			if current != expect.trim() {
				return Err( name_changed( current ).into() );
			}
		}
		users::rename( tx , &by , user_id , &input.display_name )
	} )?;
	c.audit( Kind::Auth , "renamed own account" , json!( { "name": change.after.display_name } ) );
	Ok( RenameAccountOut { display_name: change.after.display_name , ok: true } )
}

#[schema]
pub struct LogoutOut {
	pub ok: bool,
}

#[route(
	"POST /api/logout",
	summary = "Sign out",
	tag = "Account",
	mcp_http = "Ends a browser session; a key has none to end.",
)]
fn logout( c: &Ctx ) -> Result<LogoutOut> {
	let session_id = c.actor()?.session().map( |session| session.id.clone() );
	c.audit( Kind::Auth , "signed out" , json!( {} ) );
	if let Some( id ) = session_id {
		c.store()?.write( |tx| crate::models::sessions::delete( tx , &id ) )?;
	}
	c.set_session_cookie( "" );
	Ok( LogoutOut { ok: true } )
}

/// The account this API key belongs to, the role it acts with (role -- never higher than the key's
/// own scope), and the account's own role.
#[route(
	"GET /api/me",
	summary = "Who am I",
	tag = "Account",
	mcp = "whoami",
)]
fn get_me( c: &Ctx ) -> Result<Me> {
	let config = c.config();
	let scope = c.scope()?;
	let overrides = c.overrides();
	let on = |feature: &str| features::is_on( feature , &config , &overrides );
	let actor = c.actor()?;
	let user = &actor.user;
	let key = actor.key();
	let session = actor.session();

	let mut link = None;
	let mut viewing = None;
	let mut seen = ( None , false , 0 );
	scope.store.read( |tx| {
		// A view link's visitor has no link of their own to show (AUTH-66).
		match session.filter( |session| !session.view_link_id.is_empty() ) {
			Some( session ) => {
				if let Some( opened ) = view_links::get( tx , &session.view_link_id )? {
					let label = if opened.show_banner { opened.label } else { String::new() };
					viewing = Some( MeViewing {
						label,
						link_id: opened.id,
						show_banner: opened.show_banner,
					} );
				}
			}
			None => {
				link = login_tokens::live_for_user( tx , user.id )?.map( |found| login_link_of( &found ) )
			}
		}
		seen = appearance::themes_seen( tx , user )?;
		Ok( () )
	} )?;
	let ( themes , themes_custom , themes_builtins ) = seen;

	let ( api_url , mcp_url , api_doc , mcp_doc ) = references( &config.app.repo );
	let kind = match user.kind {
		AccountKind::Person => "person",
		AccountKind::Service => "service",
		AccountKind::Owner => "owner",
	};
	let build = crate::app_info::build();
	Ok( Me {
		account_role: user.role,
		announcement: config.server.announcement.clone(),
		api_doc_url: api_doc,
		api_key_id: key.map( |key| key.id.clone() ),
		api_key_name: key.map( |key| key.name.clone() ),
		api_keys_enabled: on( "api_keys" ),
		auth: if key.is_some() { "api_key" } else { "session" }.to_string(),
		authenticated: true,
		capabilities: capabilities( &config , &overrides ),
		contract: PORTAL_CONTRACT,
		csrf_token: session.map( |session| session.csrf_token.clone() ),
		description: config.app.description.clone(),
		display_name: user.display_name.clone(),
		files_enabled: on( "files" ),
		has_password: !user.password_hash.is_empty(),
		has_pin: !user.pin_hash.is_empty(),
		id: user.id,
		instance: ( !scope.is_control() ).then( || MeInstance {
			id: scope.id.clone(),
			name: actor.is_owner.then( || scope.instance.name.clone() ),
		} ),
		invite_links_enabled: on( "invite_links" ),
		is_owner: actor.is_owner,
		key: key.map( |key| MeKey {
			expires_at: key.expires_at,
			id: key.id.clone(),
			may_mint_keys: key.may_mint_keys,
			may_sign_in: key.may_sign_in,
			name: key.name.clone(),
			role: key.role,
		} ),
		kind: kind.to_string(),
		login_link: link,
		logs_enabled: on( "logs" ),
		logs_ui_clicks: config.logs.ui_clicks,
		maintenance: config.server.maintenance.clone(),
		may_mint_keys: key.map( |key| key.may_mint_keys ),
		mcp_doc_url: mcp_doc,
		mcp_enabled: on( "mcp" ),
		mcp_url,
		openapi_url: api_url,
		owner: actor.is_owner,
		password_blocked: user.password_blocked,
		passwords_enabled: on( "passwords" ),
		repo: repo_of( &config.app.repo ),
		role: actor.role,
		scope: scope.id.clone(),
		shortcuts: user.shortcuts.clone(),
		show_about: config.app.show_about,
		skill: Some( build.skill.clone() ).filter( |text| !text.is_empty() ),
		skill_commit: Some( build.skill_commit.clone() ).filter( |text| !text.is_empty() ),
		theme_id: user.theme_id.clone(),
		themes,
		themes_builtins,
		themes_custom,
		two_factor: !user.totp_secret.is_empty(),
		two_factor_enabled: on( "two_factor" ),
		username: user.username.clone(),
		version: build.version.clone(),
		viewing,
		webhooks_enabled: on( "webhooks" ),
	} )
}

/// The tool answers with the whole address beside the path.
fn with_login_url( c: &Ctx , input: CreateMyLoginLinkIn ) -> Result<serde_json::Value> {
	crate::mcp::with_address( c , create_my_login_link( c , input )? , "login_path" , "login_url" )
}

/// The 409 of a rename whose `expect` is out of date: it carries the name as
/// it is now (HTTP-12).
pub( super ) fn name_changed( current: String ) -> crate::errors::Refusal {
	conflict( "the name was changed somewhere else in the meantime" ).with( "display_name" , current )
}

/// The portal contract this app speaks (HTTP-27).
const PORTAL_CONTRACT: u64 = 4;

/// `app.repo` as `/api/me` shows it: no trailing `/` or `.git`.
fn repo_of( repo: &str ) -> String {
	let repo = repo.trim().trim_end_matches( '/' );
	repo.strip_suffix( ".git" ).unwrap_or( repo ).trim_end_matches( '/' ).to_string()
}

/// The four reference addresses: the file in the repository when `app.repo`
/// is set, else the server's own (HTTP-27).
fn references( repo: &str ) -> ( String , String , String , String ) {
	let repo = repo_of( repo );
	if repo.is_empty() {
		return (
			"/api/api.json".into(),
			"/api/mcp.json".into(),
			"/docs/api".into(),
			"/docs/mcp".into(),
		);
	}
	let file = |name: &str| format!( "{repo}/blob/HEAD/config/{name}" );
	( file( "api.json" ) , file( "mcp.json" ) , file( "api.md" ) , file( "mcp.md" ) )
}

/// The optional parts of the portal contract this app has on now, in the
/// order of HTTP-28.
fn capabilities(
	config: &crate::config::Config,
	overrides: &crate::instances::Overrides,
) -> Vec<String> {
	let on = |feature: &str| features::is_on( feature , config , overrides );
	let keys = on( "api_keys" );
	let portal = keys && config.auth.portal;
	let list = [
		( true , "viewer_role" ),
		( true , "account_expiry" ),
		( keys , "key_minting" ),
		( on( "invite_links" ) , "invite_links" ),
		( keys , "key_sign_in" ),
		( portal , "service_accounts" ),
		( keys , "key_grants" ),
		( true , "error_codes" ),
		( keys , "key_rotation" ),
		( true , "admin_sessions" ),
		( portal , "owner_sign_in" ),
		( true , "user_theme" ),
		( true , "instances" ),
		( portal , "instance_admin_sign_in" ),
		( true , "user_data_copy" ),
		( true , "view_links" ),
		( true , "user_data_mirror" ),
		( true , "account_transfer" ),
		( true , "account_move" ),
	];
	list.into_iter().filter( |( present , _ )| *present ).map( |( _ , name )| name.to_string() ).collect()
}
