use macros::{ route , schema };
use serde_json::json;
use std::collections::HashMap;

use super::api_keys::{ announce_created , announce_revoked , new_key , note , row , shown };
use super::types::*;
use crate::errors::{ Result , code , forbidden , not_found , refuse };
use crate::http::Ctx;
use crate::models::{ api_keys , login_tokens , owner , users };
use crate::security::guards;
use crate::time::Time;

#[schema]
pub struct GetPortalOut {
	/// Every service account, oldest first.
	pub accounts: Vec<PortalAccount>,
}

/// The service accounts ProjectPortal works through, each with its live keys and when they expire.
#[route(
	"GET /api/owner/portal",
	summary = "ProjectPortal's accounts",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "api_keys",
	guards = [ portal_is_on ],
)]
fn get_portal( c: &Ctx ) -> Result<GetPortalOut> {
	let accounts = c.store()?.read( |tx| {
		let mut accounts: Vec<_> =
			users::list( tx )?.into_iter().filter( |user| user.is_service() ).collect();
		accounts.sort_by_key( |user| user.id );
		let mut found = Vec::new();
		for account in accounts {
			let keys = api_keys::list_for_user( tx , account.id )?;
			found.push( ( account , keys ) );
		}
		Ok( found )
	} )?;
	let accounts = accounts
		.into_iter()
		.map( |( account , keys )| PortalAccount {
			keys: keys
				.iter()
				.filter( |key| !key.is_dead() )
				.map( |key| row( key , Some( account.display_name.clone() ) , &HashMap::new() ) )
				.collect(),
			display_name: account.display_name,
			id: account.id,
			signs_in_owner: account.signs_in_owner,
		} )
		.collect();
	Ok( GetPortalOut { accounts } )
}

#[schema]
pub struct ConnectPortalIn {
	/// How long the key lasts, in days.
	#[field( minimum = 1 , maximum = 365 , error = "days must be 1-365" )]
	pub days: u64,
	/// The service account's name. Left out: ProjectPortal.
	#[field(
		default = "ProjectPortal",
		min_length = 1,
		max_length = 80,
		error = "name must be 1-80 characters"
	)]
	pub name: String,
	/// true lets the account sign you, the owner, in (owner_sign_in); false stops it. Left out:
	/// unchanged.
	#[field( omit , nullable )]
	pub owner_sign_in: Option<bool>,
}

/// Makes the service account named name (ProjectPortal when left out) if there is none, and one
/// admin key for it, lasting days (1-365), that may make keys for other accounts and never makes
/// sign-in links for other admins. owner_sign_in true also lets it sign you, the owner, in. Answers
/// with the key and its credential, shown only now: paste it into ProjectPortal as this app's admin
/// key.
#[route(
	"POST /api/owner/portal/connect",
	summary = "Connect ProjectPortal",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "api_keys",
	status = 201,
	errors = [ 409 ],
	guards = [ portal_is_on ],
)]
fn connect_portal( c: &Ctx , input: ConnectPortalIn ) -> Result<NewAPIKey> {
	let by = c.actor()?.by();
	// A key in control lists and creates instances (INST-33), so making one
	// waits for the owner's two-factor, as a second instance does (INST-23).
	if c.in_control()
		&& c.config().instances.owner_two_factor_required
		&& c.actor()?.user.totp_secret.is_empty()
	{
		return Err( refuse(
			403,
			"turn two-factor sign-in on for your account before connecting ProjectPortal to the whole server",
		)
		.code( code::TWO_FACTOR_NEEDED )
		.into() );
	}
	let name = input.name.trim().to_string();
	let seconds = input.days as i64 * 24 * 3600;
	let scope = c.scope()?;
	let ( created , account ) = scope.store.write( |tx| {
		owner::require_owner( tx , &by )?;
		let found = users::list( tx )?
			.into_iter()
			.find( |user| user.is_service() && user.display_name == name );
		let account = match found {
			Some( account ) => account,
			None => {
				super::admin::account_room( tx , &scope , &c.config() )?;
				users::create_service( tx , &by , &name , false )?
			}
		};
		let created = api_keys::create_for_service(
			tx,
			&by,
			account.id,
			&account.display_name,
			true,
			seconds,
		)?;
		let account = match input.owner_sign_in {
			Some( on ) => users::set_signs_in_owner( tx , &by , account.id , on )?,
			None => account,
		};
		announce_created( tx , &by , &created.key );
		Ok( ( created , account ) )
	} )?;
	if let Some( on ) = input.owner_sign_in {
		note( c , false , "portal owner sign-in set" , json!( { "user_id": account.id , "on": on } ) );
	}
	let key = &created.key;
	note(
		c,
		false,
		"portal connected",
		json!( { "user_id": account.id , "key_id": key.id , "expires_at": key.expires_at } ),
	);
	let shown_row = row( key , Some( account.display_name ) , &HashMap::new() );
	Ok( new_key( shown_row , shown( c , &created.credential )? ) )
}

#[schema]
pub struct DisconnectPortalIn {
	/// The service account.
	pub user_id: u64,
}

#[schema]
pub struct DisconnectPortalOut {
	pub ok: bool,
	/// Its keys revoked. The keys and links they made went with them.
	pub revoked: u64,
}

/// Revokes every key of the service account user_id, and with them every key and link those keys
/// made. The account stays, with no way in, until Connect gives it a key again.
#[route(
	"POST /api/owner/portal/disconnect",
	summary = "Disconnect ProjectPortal",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "api_keys",
	guards = [ portal_is_on ],
)]
fn disconnect_portal( c: &Ctx , input: DisconnectPortalIn ) -> Result<DisconnectPortalOut> {
	let by = c.actor()?.by();
	let revoked = c.store()?.write( |tx| {
		owner::require_owner( tx , &by )?;
		let account = users::get( tx , input.user_id )?
			.filter( |user| user.is_service() )
			.ok_or_else( || not_found( "no such service account" ) )?;
		let mut revoked = 0;
		for key in api_keys::list_for_user( tx , account.id )? {
			if !key.is_revoked() {
				let ended = api_keys::revoke( tx , &by , &key.id )?;
				announce_revoked( tx , &by , &ended.key );
				revoked += 1;
			}
		}
		Ok( revoked )
	} )?;
	note( c , false , "portal disconnected" , json!( { "user_id": input.user_id , "revoked": revoked } ) );
	Ok( DisconnectPortalOut { ok: true , revoked } )
}

#[schema]
pub struct SetPortalOwnerSignInIn {
	/// true lets it make one-time login links for you; false stops it.
	pub on: bool,
	/// The service account.
	#[field( minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
}

#[schema]
pub struct SetPortalOwnerSignInOut {
	pub ok: bool,
}

/// on true lets the service account user_id make one-time, 15-minute login links for you, the
/// owner, so Join and Open in ProjectPortal sign you in as yourself. on false stops it. Links it
/// already made still work until used or expired; Disconnect voids them.
#[route(
	"POST /api/owner/portal/owner-sign-in",
	summary = "Let ProjectPortal sign you in",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "api_keys",
	guards = [ portal_is_on ],
)]
fn set_portal_owner_sign_in(
	c: &Ctx,
	input: SetPortalOwnerSignInIn,
) -> Result<SetPortalOwnerSignInOut> {
	let by = c.actor()?.by();
	c.store()?.write( |tx| {
		users::get( tx , input.user_id )?
			.filter( |user| user.is_service() )
			.ok_or_else( || not_found( "no such service account" ) )?;
		users::set_signs_in_owner( tx , &by , input.user_id , input.on ).map( |_| () )
	} )?;
	note( c , false , "portal owner sign-in set" , json!( { "user_id": input.user_id , "on": input.on } ) );
	Ok( SetPortalOwnerSignInOut { ok: true } )
}

#[schema]
pub struct PortalOwnerLoginLinkOut {
	/// null when it never expires.
	pub expires_at: Option<Time>,
	/// 0 when it never expires.
	pub expires_in_seconds: u64,
	/// Path of the login link. A credential: treat it like a password.
	pub login_path: String,
	/// 0 when unlimited.
	pub max_uses: u64,
	pub unlimited: bool,
	/// The owner's account id here.
	pub user_id: u64,
}

/// Only a service account's key, and only once the owner switched on "Sign me in from
/// ProjectPortal" for that account (403 otherwise). Answers a login link for the owner that works
/// once, for 15 minutes, and user_id, the owner's id here. Two-factor sign-in still asks for a
/// code.
#[route(
	"POST /api/portal/owner-login-link",
	summary = "A login link for the owner, for ProjectPortal",
	tag = "Owner",
	access = KEY_ONLY,
	role = ADMIN,
	feature = "api_keys",
	guards = [ portal_is_on ],
	mcp_http = "ProjectPortal's own call: a way in as the owner is never an agent's tool.",
)]
fn portal_owner_login_link( c: &Ctx ) -> Result<PortalOwnerLoginLinkOut> {
	let key = {
		let actor = c.actor()?;
		if !actor.user.is_service() {
			return Err( forbidden(
				code::FORBIDDEN,
				"only ProjectPortal's service account may ask for this",
			)
			.into() );
		}
		actor.key().cloned().ok_or_else( guards::not_authenticated )?
	};
	// The slow hash is made before the transaction opens.
	let prepared = login_tokens::prepare();
	let issued = c.store()?.write( |tx| login_tokens::issue_for_portal( tx , &key , prepared ) )?;
	let link = &issued.link;
	note(
		c,
		true,
		"owner login link made for the portal",
		json!( { "service_id": key.user_id , "expires_at": link.expires_at } ),
	);
	let seconds = link.expires_at.map_or( 0 , |at| ( at.unix() - Time::now().unix() ).max( 0 ) as u64 );
	Ok( PortalOwnerLoginLinkOut {
		expires_at: link.expires_at,
		expires_in_seconds: seconds,
		login_path: format!( "/login/{}" , shown( c , &issued.credential )? ),
		max_uses: u64::from( link.max_uses ),
		unlimited: link.unlimited,
		user_id: link.user_id,
	} )
}

/// ProjectPortal's routes are not there while `auth.portal` is off.
fn portal_is_on( c: &Ctx ) -> Result<()> {
	if c.config().auth.portal { Ok( () ) } else { Err( crate::errors::not_found( "not found" ).into() ) }
}
