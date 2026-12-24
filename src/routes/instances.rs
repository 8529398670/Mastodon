use axum::http::header;
use macros::{ route , schema };
use serde_json::json;

use super::types::*;
use crate::app::App;
use crate::backup;
use crate::errors::Result;
use crate::http::{ Ctx , Response };
use crate::instances::{ self , Limits , Status , operations };
use crate::logs::Kind;
use crate::models;
use crate::models::login_tokens;
use crate::security::guards;
use crate::time::Time;

#[schema]
pub struct ReturnToControlOut {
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

#[route(
	"POST /api/owner/control",
	summary = "Go back to the Instances screen",
	tag = "Instances",
	access = SESSION_ONLY,
	role = OWNER,
)]
fn return_to_control( c: &Ctx ) -> Result<ReturnToControlOut> {
	let issued = operations::link_for_control_owner( &c.app )?;
	c.audit( Kind::Auth , "owner went back to control" , json!( {} ) );
	Ok( link_reply!( ReturnToControlOut , crate::instances::CONTROL , &issued ) )
}

#[schema]
pub struct ListInstancesOut {
	pub instances: Vec<Instance>,
	/// Links, keys and browsers from before instances still work in the instance they were moved
	/// into.
	pub legacy_credentials: bool,
	/// The instance they work in.
	#[field( omit )]
	pub legacy_instance: Option<String>,
	/// How many of them were used in the last 30 days: sessions, keys and links, each counted once.
	/// Only while they still work.
	#[field( omit , nullable )]
	pub legacy_used_30d: Option<u64>,
}

/// Every instance, for the owner's session in control, or a service account's admin key in control
/// (ProjectPortal's).
#[route(
	"GET /api/owner/instances",
	summary = "Every instance",
	tag = "Instances",
	role = ADMIN,
	errors = [ 404 ],
	guards = [ guards::owner_or_control_key ],
	mcp_http = "For ProjectPortal's control key, which calls the HTTP API; an MCP connection works inside one instance.",
)]
fn list_instances( c: &Ctx ) -> Result<ListInstancesOut> {
	let rows = c.app.instances.list();
	let instances = rows.iter().map( |row| wire( &c.app , row ) ).collect::<Result<Vec<_>>>()?;
	let legacy = operations::legacy( &c.app )?;
	Ok( ListInstancesOut {
		instances,
		legacy_credentials: legacy.on,
		legacy_instance: legacy.instance,
		legacy_used_30d: legacy.used_30d,
	} )
}

#[schema]
pub struct CreateInstanceIn {
	/// Name of its first instance admin. Defaults to Instance admin.
	#[field( omit , max_length = 80 )]
	pub admin_name: Option<String>,
	/// The instance's name. Only the owner sees it.
	#[field( min_length = 1 , max_length = 80 )]
	pub name: String,
}

#[schema]
pub struct CreateInstanceOut {
	pub admin_user_id: u64,
	/// null when it never expires.
	pub expires_at: Option<Time>,
	/// 0 when it never expires.
	pub expires_in_seconds: u64,
	pub iid: String,
	/// Path of the login link. A credential: treat it like a password.
	pub login_path: String,
	/// 0 when unlimited.
	pub max_uses: u64,
	/// Only when a control key made the instance: an admin key, shown only now, for a service
	/// account of the same name inside it.
	#[field( omit , nullable , feature = "api_keys" )]
	pub portal_key: Option<NewAPIKey>,
	pub unlimited: bool,
}

/// Makes an instance and its first instance admin, and answers that admin's one-use login link. For
/// the owner's session in control, or a service account's admin key in control (ProjectPortal's); a
/// key also gets portal_key, an admin key for a service account of the same name inside the new
/// instance, lasting as long as the calling key.
#[route(
	"POST /api/owner/instances",
	summary = "Create an instance",
	tag = "Instances",
	role = ADMIN,
	status = 201,
	errors = [ 404 ],
	guards = [ guards::owner_or_control_key ],
	mcp_http = "For ProjectPortal's control key, which calls the HTTP API; an MCP connection works inside one instance.",
)]
fn create_instance( c: &Ctx , input: CreateInstanceIn ) -> Result<CreateInstanceOut> {
	let portal = portal_caller( c )?;
	let made =
		operations::create( &c.app , &input.name , input.admin_name.as_deref() , portal.as_ref() )?;
	let iid = made.instance.iid.clone();
	c.audit(
		Kind::Admin,
		"instance created",
		json!( { "instance": iid , "admin_user_id": made.admin_user_id } ),
	);
	let link = link_reply!( EnterInstanceOut , &iid , &made.login );
	Ok( CreateInstanceOut {
		admin_user_id: made.admin_user_id,
		expires_at: link.expires_at,
		expires_in_seconds: link.expires_in_seconds,
		iid: iid.clone(),
		login_path: link.login_path,
		max_uses: link.max_uses,
		portal_key: made.portal_key.as_ref().map( |( created , _ )| new_key( &iid , created ) ),
		unlimited: link.unlimited,
	} )
}

#[schema]
pub struct EndLegacyCredentialsOut {
	pub ok: bool,
}

#[route(
	"POST /api/owner/instances/legacy-credentials/end",
	summary = "Stop credentials from before instances working",
	tag = "Instances",
	access = SESSION_ONLY,
	role = OWNER,
	guards = [ guards::in_control ],
)]
fn end_legacy_credentials( c: &Ctx ) -> Result<EndLegacyCredentialsOut> {
	operations::end_legacy_credentials( &c.app )?;
	c.audit( Kind::Admin , "credentials from before instances turned off" , json!( {} ) );
	Ok( EndLegacyCredentialsOut { ok: true } )
}

#[schema]
pub struct ListInstanceAccountsIn {
	/// The instance's id.
	#[field( path , pattern = r"^[A-Za-z0-9_-]{12}$" )]
	pub iid: String,
}

#[schema]
pub struct ListInstanceAccountsOut {
	pub users: Vec<User>,
}

#[route(
	"GET /api/owner/instances/{iid}/accounts",
	summary = "An instance's accounts",
	tag = "Instances",
	access = SESSION_ONLY,
	role = OWNER,
	guards = [ guards::in_control ],
)]
fn list_instance_accounts(
	c: &Ctx,
	input: ListInstanceAccountsIn,
) -> Result<ListInstanceAccountsOut> {
	let scope = operations::open_active( &c.app.instances , &input.iid )?;
	let users = scope.store.read( |tx| {
		let mut rows = Vec::new();
		for user in operations::accounts_in( tx )? {
			let link = login_tokens::live_for_user( tx , user.id )?;
			rows.push( user_wire( &user , link ) );
		}
		Ok( rows )
	} )?;
	Ok( ListInstanceAccountsOut { users } )
}

#[schema]
pub struct SetInstanceAdminIn {
	/// The instance's id.
	#[field( path , pattern = r"^[A-Za-z0-9_-]{12}$" )]
	pub iid: String,
	/// true makes the account an instance admin; false makes it an admin.
	pub on: bool,
	#[field( minimum = 1 )]
	pub user_id: u64,
}

#[schema]
pub struct SetInstanceAdminOut {
	pub ok: bool,
}

/// Makes an account of an instance its instance admin (on: true), or an admin again (on: false).
/// For the owner's session in control, or a service account's admin key in control
/// (ProjectPortal's).
#[route(
	"POST /api/owner/instances/{iid}/admins",
	summary = "Appoint or remove an instance admin",
	tag = "Instances",
	role = ADMIN,
	errors = [ 404 , 409 ],
	guards = [ guards::owner_or_control_key ],
	mcp_http = "For ProjectPortal's control key, which calls the HTTP API; an MCP connection works inside one instance.",
)]
fn set_instance_admin( c: &Ctx , input: SetInstanceAdminIn ) -> Result<SetInstanceAdminOut> {
	let scope = operations::open_active( &c.app.instances , &input.iid )?;
	operations::set_admin( &scope , input.user_id , input.on )?;
	c.audit(
		Kind::Admin,
		"instance admin changed",
		json!( { "instance": input.iid , "user_id": input.user_id , "on": input.on } ),
	);
	Ok( SetInstanceAdminOut { ok: true } )
}

#[schema]
pub struct ArchiveInstanceIn {
	/// The instance's id.
	#[field( path , pattern = r"^[A-Za-z0-9_-]{12}$" )]
	pub iid: String,
}

#[schema]
pub struct ArchiveInstanceOut {
	pub ok: bool,
}

#[route(
	"POST /api/owner/instances/{iid}/archive",
	summary = "Archive an instance",
	tag = "Instances",
	access = SESSION_ONLY,
	role = OWNER,
	errors = [ 410 ],
	guards = [ guards::in_control ],
)]
fn archive_instance( c: &Ctx , input: ArchiveInstanceIn ) -> Result<ArchiveInstanceOut> {
	operations::archive( &c.app , &input.iid )?;
	c.audit( Kind::Admin , "instance archived" , json!( { "instance": input.iid } ) );
	Ok( ArchiveInstanceOut { ok: true } )
}

#[schema]
pub struct SetInstanceOverridesIn {
	/// The instance's id.
	#[field( path , pattern = r"^[A-Za-z0-9_-]{12}$" )]
	pub iid: String,
	#[field( omit )]
	pub api_keys_off: Option<bool>,
	#[field( omit )]
	pub invite_links_off: Option<bool>,
	#[field( omit )]
	pub passwords_off: Option<bool>,
}

#[schema]
pub struct SetInstanceOverridesOut {
	pub ok: bool,
}

#[route(
	"POST /api/owner/instances/{iid}/auth-overrides",
	summary = "Tighten sign-in for one instance",
	tag = "Instances",
	access = SESSION_ONLY,
	role = OWNER,
	errors = [ 410 ],
	guards = [ guards::in_control ],
)]
fn set_instance_overrides(
	c: &Ctx,
	input: SetInstanceOverridesIn,
) -> Result<SetInstanceOverridesOut> {
	let row = operations::row_of( &c.app.instances , &input.iid )?;
	let mut overrides = row.auth_overrides;
	if let Some( on ) = input.api_keys_off {
		overrides.api_keys_off = on;
	}
	if let Some( on ) = input.invite_links_off {
		overrides.invite_links_off = on;
	}
	if let Some( on ) = input.passwords_off {
		overrides.passwords_off = on;
	}
	operations::set_overrides( &c.app , &input.iid , overrides )?;
	c.audit( Kind::Admin , "instance sign-in overrides set" , json!( { "instance": input.iid , "api_keys_off": overrides.api_keys_off , "invite_links_off": overrides.invite_links_off , "passwords_off": overrides.passwords_off } ) );
	Ok( SetInstanceOverridesOut { ok: true } )
}

#[schema]
pub struct EnterInstanceIn {
	/// The instance's id.
	#[field( path , pattern = r"^[A-Za-z0-9_-]{12}$" )]
	pub iid: String,
}

#[schema]
pub struct EnterInstanceOut {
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

#[route(
	"POST /api/owner/instances/{iid}/enter",
	summary = "Go into an instance as its owner",
	tag = "Instances",
	access = SESSION_ONLY,
	role = OWNER,
	guards = [ guards::in_control ],
)]
fn enter_instance( c: &Ctx , input: EnterInstanceIn ) -> Result<EnterInstanceOut> {
	let scope = operations::open_active( &c.app.instances , &input.iid )?;
	let issued = operations::link_for_seat( &scope )?;
	c.audit( Kind::Auth , "owner entered an instance" , json!( { "instance": input.iid } ) );
	Ok( link_reply!( EnterInstanceOut , &input.iid , &issued ) )
}

#[schema]
pub struct ExportInstanceIn {
	/// The instance's id.
	#[field( path , pattern = r"^[A-Za-z0-9_-]{12}$" )]
	pub iid: String,
	/// Put the instance's own key in the file, so it opens without this container. Never
	/// secret.key.
	#[field( omit )]
	pub include_key: Option<bool>,
}

#[route(
	"POST /api/owner/instances/{iid}/export",
	summary = "Download one instance",
	tag = "Instances",
	access = SESSION_ONLY,
	role = OWNER,
	errors = [ 410 ],
	reply_type = "application/gzip",
	guards = [ guards::in_control ],
)]
fn export_instance( c: &Ctx , input: ExportInstanceIn ) -> Result<Response> {
	let include_key = input.include_key.unwrap_or( false );
	let export =
		backup::export_instance( &c.app.instances , c.app.root_key() , &input.iid , include_key )?;
	let name = export.file_name();
	let stream = backup::pipe::produce( move |sink| export.write_to( sink ) );
	c.audit(
		Kind::Admin,
		"instance exported",
		json!( { "instance": input.iid , "include_key": include_key } ),
	);
	Ok( Response::reader( "application/gzip" , stream )
		.header( header::CONTENT_DISPOSITION , format!( "attachment; filename=\"{name}\"" ) )
		.header( header::CACHE_CONTROL , "no-store" ) )
}

#[schema]
pub struct SetInstanceLimitsIn {
	/// The instance's id.
	#[field( path , pattern = r"^[A-Za-z0-9_-]{12}$" )]
	pub iid: String,
	/// Accounts allowed. 0 uses the server's default.
	#[field( minimum = 0 )]
	pub max_accounts: u64,
	/// Requests per minute. 0 uses the server's default.
	#[field( minimum = 0 )]
	pub requests_per_minute: u64,
	/// File bytes allowed. 0 uses the server's default.
	#[field( minimum = 0 )]
	pub storage_bytes: u64,
}

#[schema]
pub struct SetInstanceLimitsOut {
	pub ok: bool,
}

#[route(
	"POST /api/owner/instances/{iid}/limits",
	summary = "Set an instance's limits",
	tag = "Instances",
	access = SESSION_ONLY,
	role = OWNER,
	errors = [ 410 ],
	guards = [ guards::in_control ],
)]
fn set_instance_limits( c: &Ctx , input: SetInstanceLimitsIn ) -> Result<SetInstanceLimitsOut> {
	let limits = Limits {
		max_accounts: input.max_accounts,
		storage_bytes: input.storage_bytes,
		requests_per_minute: i64::try_from( input.requests_per_minute ).unwrap_or( i64::MAX ),
	};
	operations::set_limits( &c.app , &input.iid , limits )?;
	c.audit( Kind::Admin , "instance limits set" , json!( { "instance": input.iid , "max_accounts": input.max_accounts , "requests_per_minute": input.requests_per_minute , "storage_bytes": input.storage_bytes } ) );
	Ok( SetInstanceLimitsOut { ok: true } )
}

#[schema]
pub struct RenameInstanceIn {
	/// The instance's id.
	#[field( path , pattern = r"^[A-Za-z0-9_-]{12}$" )]
	pub iid: String,
	#[field( min_length = 1 , max_length = 80 )]
	pub name: String,
}

#[schema]
pub struct RenameInstanceOut {
	pub ok: bool,
}

/// Renames an instance. For the owner's session in control, or a service account's admin key in
/// control (ProjectPortal's).
#[route(
	"POST /api/owner/instances/{iid}/rename",
	summary = "Rename an instance",
	tag = "Instances",
	role = ADMIN,
	errors = [ 404 , 410 ],
	guards = [ guards::owner_or_control_key ],
	mcp_http = "For ProjectPortal's control key, which calls the HTTP API; an MCP connection works inside one instance.",
)]
fn rename_instance( c: &Ctx , input: RenameInstanceIn ) -> Result<RenameInstanceOut> {
	operations::rename( &c.app , &input.iid , &input.name )?;
	c.audit( Kind::Admin , "instance renamed" , json!( { "instance": input.iid } ) );
	Ok( RenameInstanceOut { ok: true } )
}

#[schema]
pub struct SetInstanceAddressIn {
	/// The instance's id.
	#[field( path , pattern = r"^[A-Za-z0-9_-]{12}$" )]
	pub iid: String,
	/// A host name alone, like family.example.com. Empty takes it away.
	#[field( max_length = 253 )]
	pub address: String,
}

#[schema]
pub struct SetInstanceAddressOut {
	pub address: String,
}

/// Phone apps and other servers name no instance: they reach the one whose address they were
/// given. The name also has to lead to this server, which is set up outside it.
#[route(
	"POST /api/owner/instances/{iid}/address",
	summary = "Give an instance its own address",
	tag = "Instances",
	access = SESSION_ONLY,
	role = OWNER,
	errors = [ 409 , 410 ],
	guards = [ guards::in_control ],
)]
fn set_instance_address( c: &Ctx , input: SetInstanceAddressIn ) -> Result<SetInstanceAddressOut> {
	let row = operations::set_address( &c.app.instances , &input.iid , &input.address )?;
	c.audit( Kind::Admin , "instance address set" , json!( { "instance": input.iid , "address": row.address } ) );
	Ok( SetInstanceAddressOut { address: row.address } )
}

#[schema]
pub struct RestoreInstanceIn {
	/// The instance's id.
	#[field( path , pattern = r"^[A-Za-z0-9_-]{12}$" )]
	pub iid: String,
}

#[schema]
pub struct RestoreInstanceOut {
	pub ok: bool,
}

#[route(
	"POST /api/owner/instances/{iid}/restore",
	summary = "Bring an archived instance back",
	tag = "Instances",
	access = SESSION_ONLY,
	role = OWNER,
	errors = [ 409 , 410 ],
	guards = [ guards::in_control ],
)]
fn restore_instance( c: &Ctx , input: RestoreInstanceIn ) -> Result<RestoreInstanceOut> {
	operations::unarchive( &c.app , &input.iid )?;
	c.audit( Kind::Admin , "instance restored" , json!( { "instance": input.iid } ) );
	Ok( RestoreInstanceOut { ok: true } )
}

#[schema]
pub struct OwnerStorageOutInstance {
	/// Everything in the instance's folder: database, files and log.
	pub bytes: u64,
	pub iid: String,
}

#[schema]
pub struct OwnerStorageOut {
	/// Left out where the system will not say.
	#[field( omit )]
	pub disk_free_bytes: Option<u64>,
	/// Left out where the system will not say.
	#[field( omit )]
	pub disk_total_bytes: Option<u64>,
	pub instances: Vec<OwnerStorageOutInstance>,
}

#[route(
	"GET /api/owner/storage",
	summary = "The disk, and each instance's share",
	tag = "Instances",
	access = SESSION_ONLY,
	role = OWNER,
	guards = [ guards::in_control ],
)]
fn owner_storage( c: &Ctx ) -> Result<OwnerStorageOut> {
	let rows = c.app.instances.list();
	let instances = rows
		.iter()
		.filter( |row| row.status != Status::Purged )
		.map( |row| OwnerStorageOutInstance {
			bytes: operations::folder_bytes( &c.app.instances.folder( &row.iid ) ),
			iid: row.iid.clone(),
		} )
		.collect();
	#[allow( unused_mut )]
	let ( mut disk_free_bytes , mut disk_total_bytes ) = ( None , None );
	if let Some( space ) = crate::disk::space( &c.app.layout.app_dir ) {
		disk_free_bytes = Some( space.free_bytes );
		disk_total_bytes = Some( space.total_bytes );
	}
	Ok( OwnerStorageOut { disk_free_bytes , disk_total_bytes , instances } )
}

// ---------------------------------------------------------------------------
// Helpers

/// The wire fields of a login link: `login_path` carries the scope the link is
/// for (INST-22).
macro_rules! link_reply {
	( $out:ident , $scope:expr , $issued:expr ) => { {
		let link = &$issued.link;
		let expires_in_seconds =
			link.expires_at.map( |at| at.seconds_since( Time::now() ).max( 0 ) as u64 ).unwrap_or( 0 );
		$out {
			expires_at: link.expires_at,
			expires_in_seconds,
			login_path: format!( "/login/{}.{}" , $scope , $issued.credential ),
			max_uses: link.allowed_uses().map( u64::from ).unwrap_or( 0 ),
			unlimited: link.unlimited,
		}
	} };
}
use link_reply;

fn status_name( status: Status ) -> &'static str {
	match status {
		Status::Active => "active",
		Status::Archived => "archived",
		Status::Offline => "offline",
		Status::Purged => "purged",
	}
}

fn wire( app: &App , row: &instances::Instance ) -> Result<Instance> {
	let accounts = if row.status == Status::Active {
		match app.instances.enter( &row.iid )? {
			Some( scope ) => Some( scope.store.read( operations::account_count )? ),
			None => None,
		}
	} else {
		None
	};
	Ok( Instance {
		address: row.address.clone(),
		accounts,
		archived_at: row.archived_at,
		auth_overrides: InstanceAuthOverrides {
			api_keys_off: Some( row.auth_overrides.api_keys_off ),
			invite_links_off: Some( row.auth_overrides.invite_links_off ),
			passwords_off: Some( row.auth_overrides.passwords_off ),
		},
		created_at: row.created_at.unwrap_or( Time::ZERO ),
		iid: row.iid.clone(),
		limits: InstanceLimits {
			max_accounts: row.limits.max_accounts,
			requests_per_minute: row.limits.requests_per_minute.max( 0 ) as u64,
			storage_bytes: row.limits.storage_bytes,
		},
		name: row.name.clone(),
		status: status_name( row.status ).to_string(),
	} )
}

/// The control key asking, whose account gets a twin inside a new instance
/// (INST-33). A session asks for none.
fn portal_caller( c: &Ctx ) -> Result<Option<operations::PortalCaller>> {
	let actor = c.actor()?;
	Ok( actor.key().map( |key| operations::PortalCaller {
		name: actor.user.display_name.clone(),
		expires_at: key.expires_at,
	} ) )
}

/// A key made for another scope, its credential carrying that scope.
fn new_key( scope: &str , created: &models::api_keys::Created ) -> NewAPIKey {
	let key = &created.key;
	NewAPIKey {
		agent_key: key.agent_key,
		created_at: key.created_at.unwrap_or( Time::ZERO ),
		created_by: ( key.created_by != 0 ).then_some( key.created_by ),
		created_by_name: None,
		credential: format!( "{scope}.{}" , created.credential ),
		display_name: None,
		expired: key.is_expired(),
		expires_at: key.expires_at,
		id: key.id.clone(),
		last_used_at: key.last_used_at,
		live: !key.is_dead(),
		may_mint_keys: key.may_mint_keys,
		may_sign_in: key.may_sign_in,
		minted_by_key: key.minted_by_key.clone(),
		name: key.name.clone(),
		revoked: key.is_revoked(),
		revoked_at: key.revoked_at,
		role: key.role,
		user_id: key.user_id,
	}
}

fn user_wire( user: &models::User , link: Option<login_tokens::LoginToken> ) -> User {
	User {
		created_at: user.created_at.unwrap_or( Time::ZERO ),
		disabled: !user.is_live(),
		display_name: user.display_name.clone(),
		expired: user.expires_at.is_some_and( Time::is_past ),
		expires_at: user.expires_at,
		has_password: !user.password_hash.is_empty(),
		id: user.id,
		kind: match user.kind {
			models::Kind::Person => "person",
			models::Kind::Service => "service",
			models::Kind::Owner => "owner",
		}
		.to_string(),
		login_link: link.map( |link| LoginLink {
			created_at: link.created_at.unwrap_or( Time::ZERO ),
			expires_at: link.expires_at,
			last_used_at: link.used_at,
			max_uses: link.allowed_uses().map( u64::from ).unwrap_or( 0 ),
			unlimited: link.unlimited,
			uses: u64::from( link.used() ),
		} ),
		owner: user.kind == models::Kind::Owner,
		password_blocked: user.password_blocked,
		role: user.role,
		two_factor: !user.totp_secret.is_empty(),
		username: user.username.clone(),
	}
}
