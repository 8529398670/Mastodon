use macros::{ route , schema };

use super::account::{ link_facts , link_options , login_link_of , name_changed , own_link };
use super::paging::{ Page , SortKey , contains , sort_rows };
use super::types::*;
use crate::config::Config;
use crate::db::LOGIN_TOKENS;
use crate::errors::Result;
use crate::errors::{ code , conflict , forbidden };
use crate::http::Ctx;
use crate::instances::Scope;
use crate::models::Role;
use crate::models::credentials::{ Ended , Marks };
use crate::models::login_tokens::{ self , LoginToken };
use crate::models::users::{ self , NewUser };
use crate::models::{ Kind as AccountKind , owner };
use crate::time::Time;

use crate::logs::Kind;

use serde_json::json;

use crate::models::webhooks::{ self , event };

use crate::models::two_factor;

/// Whether the instance may take one more account (INST-32). Its own limit,
/// else the container's default; 0 is no limit. The owner seat does not count.
/// Control has no limit.
pub( super ) fn account_room( tx: &crate::db::Tx , scope: &Scope , config: &Config ) -> Result<()> {
	if scope.is_control() {
		return Ok( () );
	}
	let limit = scope.instance.max_accounts( config );
	if limit == 0 {
		return Ok( () );
	}
	let count =
		users::list( tx )?.iter().filter( |user| user.kind != AccountKind::Owner ).count() as u64;
	if count >= limit {
		return Err( conflict( "this instance has as many accounts as it may" )
			.code( code::INSTANCE_FULL )
			.into() );
	}
	Ok( () )
}

/// What ending access ended, as the replies count it.
fn revoked_of( ended: &Ended ) -> Revoked {
	Revoked {
		api_keys: ended.api_keys as u64,
		login_links: ended.login_links as u64,
		passwords: ended.passwords as u64,
		sessions: ended.sessions as u64,
	}
}

/// The 403 for making a service account the person way (KEY-27).
fn service_refusal() -> crate::errors::Refusal {
	forbidden(
		code::SERVICE_ACCOUNT,
		"a service account has API keys only, and is never signed into",
	)
}

#[schema]
pub struct ListUsersIn {
	#[field( flatten )]
	pub page: Page,
	/// Keep accounts whose name or username contains this, in any case.
	#[field( query )]
	pub q: Option<String>,
	/// Field to sort the whole list by. Rows without it go last.
	#[field( query , one_of = [ "display_name" , "role" , "disabled" , "created_at" ] )]
	pub sort: Option<String>,
	/// Default asc.
	#[field( query , one_of = [ "asc" , "desc" ] , error = "dir must be asc or desc" )]
	pub dir: Option<String>,
}

#[schema]
pub struct ListUsersOut {
	/// Offset of the next page, or null on the last one.
	pub next: Option<u64>,
	pub total: u64,
	pub users: Vec<User>,
}

/// Accounts, a page at a time, including disabled ones, with each one's role and which is the
/// owner. next is the offset of the following page, or null on the last one.
#[route(
	"GET /api/admin/users",
	summary = "List users",
	tag = "Admin",
	role = ADMIN,
	mcp = "admin_list_users",
)]
fn list_users( c: &Ctx , input: ListUsersIn ) -> Result<ListUsersOut> {
	let mut rows = c.store()?.read( |tx| {
		let owner_id = owner::owner_id( tx )?;
		let links: Vec<LoginToken> =
			tx.list::<LoginToken>( LOGIN_TOKENS )?.into_iter().filter( LoginToken::is_live ).collect();
		let mut rows = Vec::new();
		for user in users::list( tx )? {
			let mut texts = vec![ user.display_name.as_str() ];
			texts.push( user.username.as_str() );
			if !contains( input.q.as_deref() , &texts ) {
				continue;
			}
			let link = links.iter().find( |link| link.user_id == user.id ).map( login_link_of );
			rows.push( User {
				created_at: user.created_at.unwrap_or_else( Time::now ),
				disabled: !user.is_live(),
				display_name: user.display_name.clone(),
				expired: user.expires_at.is_some_and( Time::is_past ),
				expires_at: user.expires_at,
				has_password: !user.password_hash.is_empty(),
				id: user.id,
				kind: kind_name( user.kind ).to_string(),
				login_link: link,
				owner: owner_id == Some( user.id ) || user.kind == AccountKind::Owner,
				password_blocked: user.password_blocked,
				role: user.role,
				two_factor: !user.totp_secret.is_empty(),
				username: user.username.clone(),
			} );
		}
		Ok( rows )
	} )?;
	let key = |row: &User| match input.sort.as_deref() {
		Some( "display_name" ) => SortKey::text( &row.display_name ),
		Some( "role" ) => SortKey::Number( f64::from( row.role as u8 ) ),
		Some( "disabled" ) => SortKey::Number( f64::from( u8::from( row.disabled ) ) ),
		Some( "created_at" ) => SortKey::time( Some( row.created_at ) ),
		_ => SortKey::Number( row.id as f64 ),
	};
	sort_rows( &mut rows , input.dir.as_deref() , key );
	let cut = input.page.cut( rows );
	Ok( ListUsersOut { next: cut.next , total: cut.total , users: cut.rows } )
}

#[schema]
pub struct CreateUserIn {
	/// When the account stops working (RFC 3339). Left out: never. expires_in_minutes is the login
	/// link's expiry, not this.
	#[field( omit , nullable , error = "account_expires_at must be an RFC 3339 time" )]
	pub account_expires_at: Option<Time>,
	#[field( min_length = 1 , max_length = 80 , error = "display name must be 1-80 characters" )]
	pub display_name: String,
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
	/// person, the default. service is refused (403 service_account): a service account is made by
	/// Connect on the owner's API keys screen.
	#[field( default = "person" , one_of = [ "person" , "service" ] )]
	pub kind: String,
	/// Sign-ins the link allows: 1-1000, or 0 for unlimited. Default 1.
	#[field(
		omit,
		nullable,
		minimum = 0,
		maximum = 1000,
		error = "max_uses must be 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"
	)]
	pub max_uses: Option<u64>,
	#[field( one_of = [ "admin" , "user" , "viewer" ] , error = "role must be admin, user or viewer" )]
	pub role: Role,
}

#[schema]
pub struct CreateUserOut {
	/// null when it never expires.
	pub expires_at: Option<Time>,
	/// 0 when it never expires.
	pub expires_in_seconds: u64,
	/// Path of the login link. A credential: treat it like a password.
	pub login_path: String,
	/// 0 when unlimited.
	pub max_uses: u64,
	pub unlimited: bool,
	pub user_id: u64,
}

/// Make a new account and its first login link, to hand to the person. role is admin, user or
/// viewer (reads only). account_expires_at, when given, is when the account stops working. Answers
/// with user_id and the link.
#[route(
	"POST /api/admin/users",
	summary = "Create an account",
	tag = "Admin",
	role = ADMIN,
	status = 201,
	errors = [ 409 ],
	mcp = "admin_create_user",
	call = created_with_url,
	mcp_note = "Answers with login_url (open it to sign in; it works once unless max_uses says otherwise), expires_at and max_uses. Any older link the account could still use stops working; its signed-in devices stay signed in. Revoking or deleting this API key voids the link while it is unused, and signs out every device it signed in.",
)]
fn create_user( c: &Ctx , input: CreateUserIn ) -> Result<CreateUserOut> {
	if input.kind == "service" {
		return Err( service_refusal().into() );
	}
	let options = link_options( c , input.max_uses , input.expires_in_minutes )?;
	let by = c.actor()?.by();
	let scope = c.scope()?;
	let config = c.config();
	let prepared = login_tokens::prepare();
	let new = NewUser {
		display_name: input.display_name,
		role: input.role,
		expires_at: input.account_expires_at,
	};
	let ( user , issued ) = scope.store.write( |tx| {
		account_room( tx , &scope , &config )?;
		let user = users::create( tx , &by , new )?;
		let issued = login_tokens::issue( tx , &user , prepared , &options , &Marks::lineage( &by ) )?;
		webhooks::emit(
			tx,
			&by,
			event::USER_CREATED,
			json!( { "user_id": user.id , "display_name": user.display_name , "role": user.role } ),
		);
		Ok( ( user , issued ) )
	} )?;
	c.audit(
		Kind::Admin,
		"user created",
		json!( { "user_id": user.id , "name": user.display_name , "role": user.role , "expires_at": user.expires_at } ),
	);
	let facts = link_facts( &scope , &issued );
	Ok( CreateUserOut {
		expires_at: facts.expires_at,
		expires_in_seconds: facts.expires_in_seconds,
		login_path: facts.login_path,
		max_uses: facts.max_uses,
		unlimited: facts.unlimited,
		user_id: user.id,
	} )
}

#[schema]
pub struct CancelLoginLinkIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
}

#[schema]
pub struct CancelLoginLinkOut {
	pub ok: bool,
	/// Links removed: 0 or 1.
	pub removed: u64,
}

/// Void an account's live login link without making a new one: a link that went somewhere it should
/// not have.
#[route(
	"POST /api/admin/users/{user_id}/cancel-login-link",
	summary = "Stop an account's login link working",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 ],
	bulk,
	mcp = "admin_cancel_login_link",
	mcp_note = "Devices it already signed in stay signed in; admin_revoke_access ends those too. Answers with removed: 0 or 1.",
	destructive,
)]
fn cancel_login_link( c: &Ctx , input: CancelLoginLinkIn ) -> Result<CancelLoginLinkOut> {
	let by = c.actor()?.by();
	let removed = c.store()?.write( |tx| login_tokens::cancel( tx , &by , input.user_id ) )?;
	c.audit(
		Kind::Admin,
		"login link cancelled",
		json!( { "user_id": input.user_id , "removed": removed } ),
	);
	Ok( CancelLoginLinkOut { ok: true , removed: removed as u64 } )
}

#[schema]
pub struct DeleteUserIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// true once the account moved to another instance and the import there answered: each kind of
	/// record then removes here what the move took along (AUTH-89).
	#[field( omit )]
	pub moved: Option<bool>,
}

#[schema]
pub struct DeleteUserOut {
	pub ok: bool,
	pub removed: Revoked,
}

/// Remove an account for good, with its sessions, login link and API keys.
#[route(
	"POST /api/admin/users/{user_id}/delete",
	summary = "Delete an account",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 ],
	bulk,
	mcp = "admin_delete_user",
	mcp_note = "Cannot be undone: admin_set_user_disabled is the reversible version. Only the owner deletes an admin; nobody deletes the owner or themselves.",
	destructive,
)]
fn delete_user( c: &Ctx , input: DeleteUserIn ) -> Result<DeleteUserOut> {
	let by = c.actor()?.by();
	let scope = c.scope()?;
	let moved = input.moved.unwrap_or( false );
	let places = crate::models::user_data::Places::new( &scope.folder );
	let change = scope.store.write( |tx| {
		let user = users::require( tx , input.user_id )?;
		// The ladder first: nothing below runs for an account this caller may not delete.
		owner::guard( tx , &by , &user , owner::Act::Delete )?;
		if moved {
			// What the move carried goes with it (AUTH-89).
			crate::models::user_data::left( tx , &places , &user )?;
		} else {
			crate::models::files::remove_account_files( tx , &places.files , user.id )?;
		}
		let change = users::delete( tx , &by , input.user_id )?;
		webhooks::emit( tx , &by , event::USER_DELETED , deleted_detail( input.user_id , moved ) );
		Ok( change )
	} )?;
	c.audit( Kind::Admin , "user deleted" , deleted_detail( input.user_id , moved ) );
	Ok( DeleteUserOut { ok: true , removed: revoked_of( &change.ended ) } )
}

#[schema]
pub struct SetUserDisabledIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	#[field( error = "disabled must be true or false" )]
	pub disabled: bool,
}

#[schema]
pub struct SetUserDisabledOut {
	pub ok: bool,
}

/// Switch an account off (disabled: true) or back on (false). Disabling signs it out everywhere and
/// voids its live login link; its API keys stop working while it is off. Reversible. The owner and
/// your own account cannot be disabled.
#[route(
	"POST /api/admin/users/{user_id}/disabled",
	summary = "Disable or enable a user",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 ],
	bulk,
	mcp = "admin_set_user_disabled",
)]
fn set_user_disabled( c: &Ctx , input: SetUserDisabledIn ) -> Result<SetUserDisabledOut> {
	let by = c.actor()?.by();
	c.store()?.write( |tx| {
		let change = users::set_disabled( tx , &by , input.user_id , input.disabled )?;
		if input.disabled && change.before.disabled_at.is_none() {
			webhooks::emit(
				tx,
				&by,
				event::USER_DISABLED,
				json!( { "user_id": input.user_id , "disabled": true } ),
			);
		}
		Ok( () )
	} )?;
	c.audit(
		Kind::Admin,
		"user disabled set",
		json!( { "user_id": input.user_id , "disabled": input.disabled } ),
	);
	Ok( SetUserDisabledOut { ok: true } )
}

#[schema]
pub struct SetUserExpiryIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// When the account stops working (RFC 3339), or null for never.
	#[field( error = "expires_at must be an RFC 3339 time or null" )]
	pub expires_at: Option<Time>,
}

#[schema]
pub struct SetUserExpiryOut {
	/// null when it never expires.
	pub expires_at: Option<Time>,
	pub ok: bool,
}

/// expires_at is when the account stops working (RFC 3339), or null for never. Once it passes the
/// account counts as disabled: sign-in, its sessions and its keys stop, and housekeeping disables
/// it and revokes its access. A later expiry does not re-enable an account housekeeping already
/// disabled. It must be in the future. The owner's account never expires, nobody sets their own,
/// and only the owner sets an admin's.
#[route(
	"POST /api/admin/users/{user_id}/expiry",
	summary = "Set when an account expires",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 ],
	mcp = "admin_set_user_expiry",
)]
fn set_user_expiry( c: &Ctx , input: SetUserExpiryIn ) -> Result<SetUserExpiryOut> {
	let by = c.actor()?.by();
	let change =
		c.store()?.write( |tx| users::set_expiry( tx , &by , input.user_id , input.expires_at ) )?;
	c.audit(
		Kind::Admin,
		"user expiry set",
		json!( { "user_id": input.user_id , "expires_at": change.after.expires_at } ),
	);
	Ok( SetUserExpiryOut { expires_at: change.after.expires_at , ok: true } )
}

#[schema]
pub struct ReissueLoginIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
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
pub struct ReissueLoginOut {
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

/// For someone who lost their device or their link: a fresh login link for their account.
#[route(
	"POST /api/admin/users/{user_id}/reissue-login",
	summary = "A new login link for an account",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 , 409 ],
	mcp = "admin_reissue_login",
	call = reissued_with_url,
	mcp_note = "Answers with login_url (open it to sign in; it works once unless max_uses says otherwise), expires_at and max_uses. Any older link the account could still use stops working; its signed-in devices stay signed in. Revoking or deleting this API key voids the link while it is unused, and signs out every device it signed in.",
)]
fn reissue_login( c: &Ctx , input: ReissueLoginIn ) -> Result<ReissueLoginOut> {
	// A key reissuing its own account's link is asking for its own: the same
	// rules as POST /api/account/login-link (KEY-18).
	let ( by , own_key , own_id ) = {
		let actor = c.actor()?;
		( actor.by() , actor.key().is_some() , actor.user.id )
	};
	if own_key && input.user_id == own_id {
		let own = own_link( c , input.max_uses , input.expires_in_minutes )?;
		return Ok( ReissueLoginOut {
			expires_at: own.expires_at,
			expires_in_seconds: own.expires_in_seconds,
			login_path: own.login_path,
			max_uses: own.max_uses,
			unlimited: own.unlimited,
		} );
	}
	let options = link_options( c , input.max_uses , input.expires_in_minutes )?;
	let scope = c.scope()?;
	let prepared = login_tokens::prepare();
	let issued = scope
		.store
		.write( |tx| login_tokens::reissue( tx , &by , input.user_id , prepared , &options ) )?;
	let facts = link_facts( &scope , &issued );
	c.audit(
		Kind::Admin,
		"login link reissued",
		json!( { "user_id": input.user_id , "max_uses": facts.max_uses , "expires_at": facts.expires_at } ),
	);
	Ok( ReissueLoginOut {
		expires_at: facts.expires_at,
		expires_in_seconds: facts.expires_in_seconds,
		login_path: facts.login_path,
		max_uses: facts.max_uses,
		unlimited: facts.unlimited,
	} )
}

#[schema]
pub struct RenameUserIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// 1-80 characters.
	#[field( min_length = 1 , max_length = 80 , error = "display name must be 1-80 characters" )]
	pub display_name: String,
	/// The name you think they have. Answers 409 if it is another.
	#[field( omit , nullable )]
	pub expect: Option<String>,
}

#[schema]
pub struct RenameUserOut {
	pub display_name: String,
	pub ok: bool,
}

/// Change another account's display name (1-80 characters). Only the owner, or an instance admin,
/// renames an admin. expect, when given, is the name you think it has now; if it changed meanwhile
/// the rename is refused with the current name.
#[route(
	"POST /api/admin/users/{user_id}/rename",
	summary = "Rename someone",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 , 409 ],
	mcp = "admin_rename_user",
)]
fn rename_user( c: &Ctx , input: RenameUserIn ) -> Result<RenameUserOut> {
	let by = c.actor()?.by();
	let change = c.store()?.write( |tx| {
		// The ladder first, so the current name goes only to someone who may rename.
		let target = owner::guard_id( tx , &by , input.user_id , owner::Act::Other )?;
		if let Some( expect ) = &input.expect
			&& target.display_name != expect.trim()
		{
			return Err( name_changed( target.display_name ).into() );
		}
		users::rename( tx , &by , input.user_id , &input.display_name )
	} )?;
	c.audit(
		Kind::Admin,
		"user renamed",
		json!( { "user_id": input.user_id , "name": change.after.display_name } ),
	);
	Ok( RenameUserOut { display_name: change.after.display_name , ok: true } )
}

#[schema]
pub struct ResetTwoFactorIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
}

#[schema]
pub struct ResetTwoFactorOut {
	pub ok: bool,
}

/// For someone who lost both their phone and their recovery codes: switches their two-factor
/// sign-in off so a login link lets them in again. Only the owner resets an admin's; the owner's is
/// reset from a shell.
#[route(
	"POST /api/admin/users/{user_id}/reset-two-factor",
	summary = "Turn off an account's two-factor",
	tag = "Admin",
	role = ADMIN,
	feature = "two_factor",
	bulk,
	mcp = "admin_reset_two_factor",
	destructive,
)]
fn reset_two_factor( c: &Ctx , input: ResetTwoFactorIn ) -> Result<ResetTwoFactorOut> {
	let by = c.actor()?.by();
	c.store()?.write( |tx| two_factor::reset( tx , &by , input.user_id ) )?;
	c.audit( Kind::Admin , "two-factor reset" , json!( { "user_id": input.user_id } ) );
	Ok( ResetTwoFactorOut { ok: true } )
}

#[schema]
pub struct RevokeAccessIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
}

#[schema]
pub struct RevokeAccessOut {
	pub ok: bool,
	pub revoked: Revoked,
}

/// For an account that may be compromised: ends every session and voids its live login link and
/// every API key it holds, at once.
#[route(
	"POST /api/admin/users/{user_id}/revoke-access",
	summary = "Revoke a user's access",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 ],
	bulk,
	mcp = "admin_revoke_access",
	mcp_note = "The account stays enabled; admin_reissue_login lets its owner back in. The owner and your own account cannot be revoked.",
	destructive,
)]
fn revoke_access( c: &Ctx , input: RevokeAccessIn ) -> Result<RevokeAccessOut> {
	let by = c.actor()?.by();
	let change = c.store()?.write( |tx| users::revoke_access( tx , &by , input.user_id ) )?;
	c.audit( Kind::Admin , "access revoked" , json!( { "user_id": input.user_id } ) );
	Ok( RevokeAccessOut { ok: true , revoked: revoked_of( &change.ended ) } )
}

#[schema]
pub struct SetUserRoleIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	#[field( error = "role must be instance_admin, admin, user or viewer" )]
	pub role: Role,
}

#[schema]
pub struct SetUserRoleOut {
	pub ok: bool,
	pub role: String,
}

/// Make an account an admin, an ordinary user, or a viewer, who may read but change nothing. Only
/// the owner takes an admin's rights away; the owner is always an admin, and nobody changes their
/// own role. Becoming an admin ends the account's sessions and live login link. Inside an instance,
/// only the owner makes or unmakes an instance_admin, and an instance_admin may take an admin's
/// rights away.
#[route(
	"POST /api/admin/users/{user_id}/role",
	summary = "Change an account's role",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 ],
	bulk,
	mcp = "admin_set_user_role",
)]
fn set_user_role( c: &Ctx , input: SetUserRoleIn ) -> Result<SetUserRoleOut> {
	let by = c.actor()?.by();
	let change = c.store()?.write( |tx| users::set_role( tx , &by , input.user_id , input.role ) )?;
	if change.before.role != change.after.role {
		c.audit(
			Kind::Admin,
			"user role changed",
			json!( { "user_id": input.user_id , "role": input.role } ),
		);
	}
	Ok( SetUserRoleOut { ok: true , role: input.role.to_string() } )
}

/// The tool answers with the whole address beside the path.
fn created_with_url( c: &Ctx , input: CreateUserIn ) -> Result<serde_json::Value> {
	crate::mcp::with_address( c , create_user( c , input )? , "login_path" , "login_url" )
}

/// See [`created_with_url`].
fn reissued_with_url( c: &Ctx , input: ReissueLoginIn ) -> Result<serde_json::Value> {
	crate::mcp::with_address( c , reissue_login( c , input )? , "login_path" , "login_url" )
}

fn kind_name( kind: AccountKind ) -> &'static str {
	match kind {
		AccountKind::Person => "person",
		AccountKind::Service => "service",
		AccountKind::Owner => "owner",
	}
}

/// What a deleted account's entry and webhook say (AUTH-89).
fn deleted_detail( user_id: u64 , moved: bool ) -> serde_json::Value {
	if moved { json!( { "user_id": user_id , "moved": true } ) } else { json!( { "user_id": user_id } ) }
}
