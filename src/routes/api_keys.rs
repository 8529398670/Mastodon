use macros::{ route , schema };
use serde_json::{ Value , json };
use std::collections::HashMap;

use super::paging::{ self , Page , SortKey };
use super::types::*;
use crate::db::Tx;
use crate::errors::{ Refusal , Result , code , conflict , forbidden , not_found };
use crate::http::Ctx;
use crate::logs::Kind;
use crate::models::api_keys::{ self , AgentRequest , ApiKey , Lifetime , MintRequest , NewKey };
use crate::models::owner::{ self , Act , By };
use crate::models::webhooks;
use crate::models::{ Role , users };
use crate::security::guards;
use crate::time::Time;

/// Writes down what an account did (LOG-6), where there is a log.
#[allow( unused_variables )]
pub( super ) fn note( c: &Ctx , is_auth: bool , message: &str , detail: Value ) {
	c.audit( if is_auth { Kind::Auth } else { Kind::Admin } , message , detail );
}

/// Queues `api_key.created` (HOOK-3), where there are webhooks.
#[allow( unused_variables )]
pub( super ) fn announce_created( tx: &Tx , by: &By , key: &ApiKey ) {
	let mut data =
		json!( { "key_id": key.id , "user_id": key.user_id , "name": key.name , "role": key.role } );
	if key.created_by != 0 {
		data[ "created_by" ] = json!( key.created_by );
	}
	webhooks::emit( tx , by , webhooks::event::API_KEY_CREATED , data );
}

/// Queues `api_key.revoked` (HOOK-3), where there are webhooks.
#[allow( unused_variables )]
pub( super ) fn announce_revoked( tx: &Tx , by: &By , key: &ApiKey ) {
	let data = json!( { "key_id": key.id , "user_id": key.user_id } );
	webhooks::emit( tx , by , webhooks::event::API_KEY_REVOKED , data );
}

fn no_such_key() -> Refusal {
	not_found( "no such key" )
}

/// A credential as it leaves the server: with its scope (INST-14).
pub( super ) fn shown( c: &Ctx , credential: &str ) -> Result<String> {
	Ok( format!( "{}.{credential}" , c.scope()?.id ) )
}

/// A key without `may_mint_keys` may not use the routes that make, list or
/// revoke other accounts' keys (KEY-20). A browser session passes.
fn key_minting_off( c: &Ctx ) -> Result<()> {
	let actor = c.actor()?;
	if actor.key().is_some_and( |key| !key.may_mint_keys ) {
		return Err( forbidden( code::KEY_MINTING_OFF , "key_minting_off" ).into() );
	}
	Ok( () )
}

/// Every account's name by id.
fn names_of( tx: &Tx ) -> Result<HashMap<u64 , String>> {
	Ok( users::list( tx )?.into_iter().map( |user| ( user.id , user.display_name ) ).collect() )
}

/// A key as the API shows it, never with its secret (KEY-15).
pub( super ) fn row(
	key: &ApiKey,
	display_name: Option<String>,
	names: &HashMap<u64 , String>,
) -> APIKey {
	let made_for = key.created_by != 0;
	APIKey {
		agent_key: key.agent_key,
		created_at: key.created_at.unwrap_or( Time::ZERO ),
		created_by: made_for.then_some( key.created_by ),
		created_by_name: names.get( &key.created_by ).filter( |_| made_for ).cloned(),
		display_name,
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

/// A key just made, with its credential, shown once (KEY-1).
pub( super ) fn new_key( key: APIKey , credential: String ) -> NewAPIKey {
	NewAPIKey {
		agent_key: key.agent_key,
		created_at: key.created_at,
		created_by: key.created_by,
		created_by_name: key.created_by_name,
		credential,
		display_name: key.display_name,
		expired: key.expired,
		expires_at: key.expires_at,
		id: key.id,
		last_used_at: key.last_used_at,
		live: key.live,
		may_mint_keys: key.may_mint_keys,
		may_sign_in: key.may_sign_in,
		minted_by_key: key.minted_by_key,
		name: key.name,
		revoked: key.revoked,
		revoked_at: key.revoked_at,
		role: key.role,
		user_id: key.user_id,
	}
}

/// Filters, sorts and cuts a list of keys (HTTP-20).
fn paged(
	mut rows: Vec<APIKey>,
	page: &Page,
	q: Option<&str>,
	live: Option<&str>,
	sort: Option<&str>,
	dir: Option<&str>,
) -> ( Vec<APIKey> , Option<u64> , u64 ) {
	rows.retain( |row| {
		paging::contains( q , &[ &row.name , row.display_name.as_deref().unwrap_or_default() ] )
			&& ( live != Some( "true" ) || row.live )
	} );
	match sort {
		None => rows.sort_by( |a , b| b.created_at.cmp( &a.created_at ) ),
		Some( by ) => paging::sort_rows( &mut rows , dir , |row| match by {
			"display_name" => SortKey::text( row.display_name.as_deref().unwrap_or_default() ),
			"name" => SortKey::text( &row.name ),
			"role" => SortKey::Number( f64::from( row.role as u8 ) ),
			"last_used_at" => SortKey::time( row.last_used_at ),
			"expires_at" => SortKey::time( row.expires_at ),
			"created_at" => SortKey::time( Some( row.created_at ) ),
			_ => SortKey::Missing,
		} ),
	}
	let cut = page.cut( rows );
	( cut.rows , cut.next , cut.total )
}

fn days_of( days: Option<u64> ) -> Result<Lifetime> {
	Lifetime::from_days( days.map( |days| days as i64 ) )
}

/// Renames a key, for both rename routes. `expect`, when given, is the name
/// the caller thinks it has (KEY-11).
fn rename(
	c: &Ctx,
	key_id: &str,
	name: &str,
	expect: Option<&str>,
	own_only: bool,
) -> Result<String> {
	let by = c.actor()?.by();
	let stored = c.store()?.write( |tx| {
		let key = api_keys::get( tx , key_id )?
			.filter( |key| !own_only || key.user_id == by.id() )
			.ok_or_else( no_such_key )?;
		if let Some( expected ) = expect
			&& key.name != expected
		{
			return Err( conflict( "the name was changed somewhere else in the meantime" )
				.with( "name" , key.name.clone() )
				.into() );
		}
		Ok( api_keys::rename( tx , &by , key_id , name )?.name )
	} )?;
	note( c , false , "api key renamed" , json!( { "key_id": key_id , "name": stored } ) );
	Ok( stored )
}

/// Changes when a key ends, for both expiry routes (KEY-11).
fn expire( c: &Ctx , key_id: &str , days: u64 , own_only: bool ) -> Result<APIKey> {
	let by = c.actor()?.by();
	let ttl = c.config().auth.api_key_ttl_seconds;
	let lifetime = days_of( Some( days ) )?;
	let key = c.store()?.write( |tx| {
		api_keys::get( tx , key_id )?
			.filter( |key| !own_only || key.user_id == by.id() )
			.ok_or_else( no_such_key )?;
		api_keys::set_expiry( tx , &by , key_id , lifetime , ttl )
	} )?;
	note( c , false , "api key expiry changed" , json!( { "key_id": key_id , "expires_in_days": days } ) );
	Ok( row( &key , None , &HashMap::new() ) )
}

/// Deletes a key, restorable for a while, for both delete routes (KEY-11).
fn remove( c: &Ctx , key_id: &str , own_only: bool ) -> Result<()> {
	let by = c.actor()?.by();
	c.store()?.write( |tx| {
		api_keys::get( tx , key_id )?
			.filter( |key| !own_only || key.user_id == by.id() )
			.ok_or_else( no_such_key )?;
		api_keys::delete( tx , &by , key_id ).map( |_| () )
	} )?;
	note( c , false , "api key deleted" , json!( { "key_id": key_id } ) );
	Ok( () )
}

/// Brings a deleted key back, for both restore routes (KEY-11).
fn bring_back( c: &Ctx , key_id: &str , own_only: bool ) -> Result<APIKey> {
	let by = c.actor()?.by();
	let key = c.store()?.write( |tx| {
		api_keys::get_any( tx , key_id )?
			.filter( |key| !own_only || key.user_id == by.id() )
			.ok_or_else( no_such_key )?;
		api_keys::restore( tx , &by , key_id )
	} )?;
	note( c , false , "api key restored" , json!( { "key_id": key_id } ) );
	Ok( row( &key , None , &HashMap::new() ) )
}

#[schema]
pub struct ListAllApiKeysIn {
	#[field( flatten )]
	pub page: Page,
	/// Keep keys whose name or owner contains this, in any case.
	#[field( query )]
	pub q: Option<String>,
	/// Leave out revoked and expired keys.
	#[field( query , one_of = [ "true" ] )]
	pub live: Option<String>,
	/// Field to sort the whole list by. Rows without it go last.
	#[field( query , one_of = [ "display_name" , "name" , "role" , "last_used_at" , "expires_at" , "created_at" ] )]
	pub sort: Option<String>,
	/// Default asc.
	#[field( query , one_of = [ "asc" , "desc" ] , error = "dir must be asc or desc" )]
	pub dir: Option<String>,
}

#[schema]
pub struct ListAllApiKeysOut {
	pub keys: Vec<APIKey>,
	/// Offset of the next page, or null on the last one.
	pub next: Option<u64>,
	pub total: u64,
}

#[route(
	"GET /api/admin/keys",
	summary = "Every key in the app",
	tag = "API keys",
	access = SESSION_ONLY,
	role = ADMIN,
	feature = "api_keys",
)]
fn list_all_api_keys( c: &Ctx , input: ListAllApiKeysIn ) -> Result<ListAllApiKeysOut> {
	let ( keys , names ) = c.store()?.read( |tx| Ok( ( api_keys::list_all( tx )? , names_of( tx )? ) ) )?;
	let rows = keys.iter().map( |key| row( key , names.get( &key.user_id ).cloned() , &names ) ).collect();
	let ( keys , next , total ) = paged(
		rows,
		&input.page,
		input.q.as_deref(),
		input.live.as_deref(),
		input.sort.as_deref(),
		input.dir.as_deref(),
	);
	Ok( ListAllApiKeysOut { keys , next , total } )
}

#[schema]
pub struct CreateApiKeyForUserIn {
	/// Absent or null: the configured default. 0: never expires.
	#[field(
		omit,
		nullable,
		minimum = 0,
		maximum = 3650,
		error = "expires_in_days must be 0 (never) or up to 3650"
	)]
	pub expires_in_days: Option<u64>,
	#[field( min_length = 1 , max_length = 80 , error = "name must be 1-80 characters" )]
	pub name: String,
	#[field( default = "user" , one_of = [ "admin" , "user" , "viewer" ] , error = "role must be admin, user or viewer" )]
	pub role: Role,
	#[field( minimum = 1 , error = "user_id is required" )]
	pub user_id: u64,
}

/// Any admin may do this for an ordinary user, and only the owner for another admin. Nobody may do
/// it for the owner. The key records who made it and shows that to the person it acts as.
#[route(
	"POST /api/admin/keys",
	summary = "Create a key that acts as someone else",
	tag = "API keys",
	access = SESSION_ONLY,
	role = ADMIN,
	feature = "api_keys",
	status = 201,
)]
fn create_api_key_for_user( c: &Ctx , input: CreateApiKeyForUserIn ) -> Result<NewAPIKey> {
	let by = c.actor()?.by();
	let ttl = c.config().auth.api_key_ttl_seconds;
	let new =
		NewKey { name: input.name , role: input.role , lifetime: days_of( input.expires_in_days )? };
	let created = c.store()?.write( |tx| {
		let created = api_keys::create_for_user( tx , &by , input.user_id , ttl , new )?;
		announce_created( tx , &by , &created.key );
		Ok( created )
	} )?;
	let key = &created.key;
	note(
		c,
		false,
		"api key created",
		json!( { "key_id": key.id , "name": key.name , "role": key.role , "user_id": key.user_id , "created_by": by.id() } ),
	);
	Ok( new_key( row( key , None , &HashMap::new() ) , shown( c , &created.credential )? ) )
}

#[schema]
pub struct DeleteAnyApiKeyIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
}

#[schema]
pub struct DeleteAnyApiKeyOut {
	pub ok: bool,
}

#[route(
	"POST /api/admin/keys/{key_id}/delete",
	summary = "Delete anyone's key",
	tag = "API keys",
	access = SESSION_ONLY,
	role = ADMIN,
	feature = "api_keys",
)]
fn delete_any_api_key( c: &Ctx , input: DeleteAnyApiKeyIn ) -> Result<DeleteAnyApiKeyOut> {
	remove( c , &input.key_id , false )?;
	Ok( DeleteAnyApiKeyOut { ok: true } )
}

#[schema]
pub struct SetAnyApiKeyExpiryIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
	/// Counted from now. 0 means it never expires.
	#[field(
		minimum = 0,
		maximum = 3650,
		error = "expires_in_days must be 0 (never) or up to 3650"
	)]
	pub expires_in_days: u64,
}

#[route(
	"POST /api/admin/keys/{key_id}/expiry",
	summary = "Change when anyone's key expires",
	tag = "API keys",
	access = SESSION_ONLY,
	role = ADMIN,
	feature = "api_keys",
)]
fn set_any_api_key_expiry( c: &Ctx , input: SetAnyApiKeyExpiryIn ) -> Result<APIKey> {
	expire( c , &input.key_id , input.expires_in_days , false )
}

#[schema]
pub struct RenameAnyApiKeyIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
	/// The name you think it has. Answers 409 if it has another.
	#[field( omit , nullable )]
	pub expect: Option<String>,
	/// 1-80 characters.
	#[field( min_length = 1 , max_length = 80 , error = "name must be 1-80 characters" )]
	pub name: String,
}

#[schema]
pub struct RenameAnyApiKeyOut {
	pub name: String,
	pub ok: bool,
}

#[route(
	"POST /api/admin/keys/{key_id}/rename",
	summary = "Rename anyone's key",
	tag = "API keys",
	access = SESSION_ONLY,
	role = ADMIN,
	feature = "api_keys",
	errors = [ 409 ],
)]
fn rename_any_api_key( c: &Ctx , input: RenameAnyApiKeyIn ) -> Result<RenameAnyApiKeyOut> {
	let name = rename( c , &input.key_id , &input.name , input.expect.as_deref() , false )?;
	Ok( RenameAnyApiKeyOut { name , ok: true } )
}

#[schema]
pub struct RestoreAnyApiKeyIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
}

#[route(
	"POST /api/admin/keys/{key_id}/restore",
	summary = "Undo deleting anyone's key",
	tag = "API keys",
	access = SESSION_ONLY,
	role = ADMIN,
	feature = "api_keys",
	errors = [ 409 ],
)]
fn restore_any_api_key( c: &Ctx , input: RestoreAnyApiKeyIn ) -> Result<APIKey> {
	bring_back( c , &input.key_id , false )
}

#[schema]
pub struct RevokeAnyApiKeyIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
}

#[schema]
pub struct RevokeAnyApiKeyOut {
	pub ok: bool,
}

/// Stops the key at once, and every key it made, down the chain. Needs a browser session or a key
/// with may_mint_keys (any other key gets 403 key_minting_off), which may not revoke the owner's
/// keys.
#[route(
	"POST /api/admin/keys/{key_id}/revoke",
	summary = "Revoke anyone's key",
	tag = "API keys",
	role = ADMIN,
	feature = "api_keys",
	mcp_http = "Manages API keys, which no MCP tool does.",
)]
fn revoke_any_api_key( c: &Ctx , input: RevokeAnyApiKeyIn ) -> Result<RevokeAnyApiKeyOut> {
	key_minting_off( c )?;
	let by = c.actor()?.by();
	let via_key = c.actor()?.key().is_some();
	c.store()?.write( |tx| {
		let key = api_keys::get( tx , &input.key_id )?.ok_or_else( no_such_key )?;
		// A key never revokes the owner's keys (KEY-20).
		if via_key && owner::owner_id( tx )? == Some( key.user_id ) {
			return Err( forbidden(
				code::OWNER_PROTECTED,
				"the owner's keys cannot be minted or revoked this way",
			)
			.into() );
		}
		let ended = api_keys::revoke( tx , &by , &input.key_id )?;
		announce_revoked( tx , &by , &ended.key );
		Ok( () )
	} )?;
	note( c , false , "api key revoked" , json!( { "key_id": input.key_id } ) );
	Ok( RevokeAnyApiKeyOut { ok: true } )
}

#[schema]
pub struct ListUserApiKeysIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
}

#[schema]
pub struct ListUserApiKeysOut {
	pub keys: Vec<APIKey>,
}

/// One account's keys, revoked and expired ones included, newest first. Each row says which key
/// minted it (minted_by_key, empty when a person made it). Needs a browser session or a key with
/// may_mint_keys; any other key gets 403 key_minting_off. Follows the owner ladder: nobody lists
/// the owner's keys this way, and only the owner lists another admin's.
#[route(
	"GET /api/admin/users/{user_id}/keys",
	summary = "An account's keys",
	tag = "API keys",
	role = ADMIN,
	feature = "api_keys",
	mcp_http = "Manages API keys, which no MCP tool does.",
)]
fn list_user_api_keys( c: &Ctx , input: ListUserApiKeysIn ) -> Result<ListUserApiKeysOut> {
	key_minting_off( c )?;
	let by = c.actor()?.by();
	let keys = c.store()?.read( |tx| {
		let user = owner::guard_id( tx , &by , input.user_id , Act::Other )?;
		let keys = api_keys::list_for_user( tx , user.id )?;
		let name = user.display_name;
		Ok( keys.iter().map( |key| row( key , Some( name.clone() ) , &HashMap::new() ) ).collect() )
	} )?;
	Ok( ListUserApiKeysOut { keys } )
}

#[schema]
pub struct MintKeyForUserIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// Required: 1-365. A minted key always expires.
	#[field( minimum = 1 , maximum = 365 , error = "expires_in_days must be 1-365" )]
	pub expires_in_days: u64,
	#[field( min_length = 1 , max_length = 80 , error = "name must be 1-80 characters" )]
	pub name: String,
	/// Capped at the account's own role.
	#[field( one_of = [ "admin" , "user" , "viewer" ] , error = "role must be admin, user or viewer" )]
	pub role: Role,
}

/// Needs a browser session or a key the owner allowed to make keys (may_mint_keys); any other key
/// gets 403 key_minting_off. The role is capped at the account's own; expires_in_days is required
/// (1-365). Never for the owner. The new key records the key that made it, can never make keys or
/// sign-in links itself, and is revoked when that key is revoked or deleted. Answers with the key
/// and its credential, shown only now.
#[route(
	"POST /api/admin/users/{user_id}/keys",
	summary = "Make a key for an account",
	tag = "API keys",
	role = ADMIN,
	feature = "api_keys",
	status = 201,
	mcp_http = "Makes an API key, which no MCP tool does.",
)]
fn mint_key_for_user( c: &Ctx , input: MintKeyForUserIn ) -> Result<NewAPIKey> {
	key_minting_off( c )?;
	let by = c.actor()?.by();
	let calling = c.actor()?.key().map( |key| key.id.clone() );
	let request = MintRequest {
		name: input.name,
		role: Some( input.role ),
		expires_in_days: input.expires_in_days as i64,
	};
	let created = c.store()?.write( |tx| {
		let created = api_keys::mint( tx , &by , calling.as_deref() , input.user_id , request )?;
		announce_created( tx , &by , &created.key );
		Ok( created )
	} )?;
	let key = &created.key;
	note(
		c,
		false,
		"api key minted",
		json!( { "key_id": key.id , "name": key.name , "role": key.role , "user_id": key.user_id , "minted_by_key": key.minted_by_key } ),
	);
	Ok( new_key( row( key , None , &HashMap::new() ) , shown( c , &created.credential )? ) )
}

#[schema]
pub struct ListMyApiKeysIn {
	#[field( flatten )]
	pub page: Page,
	/// Keep keys whose name contains this, in any case.
	#[field( query )]
	pub q: Option<String>,
	/// Leave out revoked and expired keys.
	#[field( query , one_of = [ "true" ] )]
	pub live: Option<String>,
	/// Field to sort the whole list by. Rows without it go last.
	#[field( query , one_of = [ "name" , "role" , "last_used_at" , "expires_at" , "created_at" ] )]
	pub sort: Option<String>,
	/// Default asc.
	#[field( query , one_of = [ "asc" , "desc" ] , error = "dir must be asc or desc" )]
	pub dir: Option<String>,
}

#[schema]
pub struct ListMyApiKeysOut {
	pub keys: Vec<APIKey>,
	/// Offset of the next page, or null on the last one.
	pub next: Option<u64>,
	pub total: u64,
}

#[route(
	"GET /api/keys",
	summary = "Your API keys",
	tag = "API keys",
	access = SESSION_ONLY,
	feature = "api_keys",
)]
fn list_my_api_keys( c: &Ctx , input: ListMyApiKeysIn ) -> Result<ListMyApiKeysOut> {
	let user_id = c.user_id()?;
	let ( keys , names ) = c.store()?.read( |tx| {
		let keys = api_keys::list_for_user( tx , user_id )?;
		// Most people have no key someone else made: the names are loaded only then.
		let names =
			if keys.iter().any( |key| key.created_by != 0 ) { names_of( tx )? } else { HashMap::new() };
		Ok( ( keys , names ) )
	} )?;
	let rows = keys.iter().map( |key| row( key , None , &names ) ).collect();
	let ( keys , next , total ) = paged(
		rows,
		&input.page,
		input.q.as_deref(),
		input.live.as_deref(),
		input.sort.as_deref(),
		input.dir.as_deref(),
	);
	Ok( ListMyApiKeysOut { keys , next , total } )
}

#[schema]
pub struct CreateMyApiKeyIn {
	/// Absent or null: the configured default. 0: never expires.
	#[field(
		omit,
		nullable,
		minimum = 0,
		maximum = 3650,
		error = "expires_in_days must be 0 (never) or up to 3650"
	)]
	pub expires_in_days: Option<u64>,
	#[field( min_length = 1 , max_length = 80 , error = "name must be 1-80 characters" )]
	pub name: String,
	#[field( default = "user" , one_of = [ "admin" , "user" , "viewer" ] , error = "role must be admin, user or viewer" )]
	pub role: Role,
}

#[route(
	"POST /api/keys",
	summary = "Create an API key",
	tag = "API keys",
	access = SESSION_ONLY,
	feature = "api_keys",
	status = 201,
)]
fn create_my_api_key( c: &Ctx , input: CreateMyApiKeyIn ) -> Result<NewAPIKey> {
	let by = c.actor()?.by();
	let ttl = c.config().auth.api_key_ttl_seconds;
	let new =
		NewKey { name: input.name , role: input.role , lifetime: days_of( input.expires_in_days )? };
	let created = c.store()?.write( |tx| {
		let created = api_keys::create_own( tx , &by , ttl , new )?;
		announce_created( tx , &by , &created.key );
		Ok( created )
	} )?;
	let key = &created.key;
	note(
		c,
		false,
		"api key created",
		json!( { "key_id": key.id , "name": key.name , "role": key.role } ),
	);
	Ok( new_key( row( key , None , &HashMap::new() ) , shown( c , &created.credential )? ) )
}

#[schema]
pub struct MintAgentKeyIn {
	/// 1-1440 (24 hours). Default 60. Never later than the calling key's own expiry.
	#[field(
		omit,
		nullable,
		minimum = 1,
		maximum = 1440,
		error = "expires_in_minutes must be 1-1440"
	)]
	pub expires_in_minutes: Option<u64>,
	/// A label for the key list. Default: Agent key.
	#[field( omit , max_length = 80 , error = "name must be 1-80 characters" )]
	pub name: Option<String>,
	/// Default: the calling key's role. May be lower, never higher.
	#[field( omit , one_of = [ "admin" , "user" , "viewer" ] , error = "role must be admin, user or viewer" )]
	pub role: Option<Role>,
}

/// Makes an agent key: acts as the same account as the calling key, an hour by default
/// (expires_in_minutes, 1-1440, never past the calling key's expiry), with the calling key's role
/// or a lower one. Use it to call this HTTP API directly, with Authorization: Bearer <credential>,
/// for bulk work, large data or a route that has no MCP tool. It is revoked with the calling key,
/// cannot make agent keys itself, and a key holds at most 5 live ones. Answers the key and its
/// credential (shown only now), the server's base_url, the API reference's address and the address
/// that revokes it.
#[route(
	"POST /api/keys/self/mint",
	summary = "Make a short-lived key for an agent",
	tag = "API keys",
	access = KEY_ONLY,
	feature = "api_keys",
	status = 201,
	mcp = "mint_api_key",
)]
fn mint_agent_key( c: &Ctx , input: MintAgentKeyIn ) -> Result<AgentKey> {
	let ( by , calling ) = {
		let actor = c.actor()?;
		( actor.by() , actor.key().map( |key| key.id.clone() ).ok_or_else( guards::not_authenticated )? )
	};
	let name = input.name.as_deref().map( str::trim ).filter( |name| !name.is_empty() );
	let request = AgentRequest {
		name: name.map( str::to_string ),
		role: input.role,
		expires_in_minutes: input.expires_in_minutes.map( |minutes| minutes as i64 ),
	};
	let created = c.store()?.write( |tx| {
		let created = api_keys::mint_agent( tx , &calling , request )?;
		announce_created( tx , &by , &created.key );
		Ok( created )
	} )?;
	let key = &created.key;
	note(
		c,
		false,
		"agent key minted",
		json!( { "key_id": key.id , "name": key.name , "role": key.role , "minted_by_key": key.minted_by_key } ),
	);
	let made = new_key( row( key , None , &HashMap::new() ) , shown( c , &created.credential )? );
	let base = c.base_url();
	Ok( AgentKey {
		agent_key: made.agent_key,
		api_doc_url: Some( format!( "{base}/api/api.md" ) ),
		base_url: base.clone(),
		created_at: made.created_at,
		created_by: made.created_by,
		created_by_name: made.created_by_name,
		credential: made.credential,
		display_name: made.display_name,
		expired: made.expired,
		expires_at: made.expires_at,
		id: made.id,
		last_used_at: made.last_used_at,
		live: made.live,
		may_mint_keys: made.may_mint_keys,
		may_sign_in: made.may_sign_in,
		minted_by_key: made.minted_by_key,
		name: made.name,
		revoke_url: format!( "{base}/api/keys/self/revoke" ),
		revoked: made.revoked,
		revoked_at: made.revoked_at,
		role: made.role,
		usage: "Send Authorization: Bearer <credential> to any route under base_url, as described in the API reference. POST {} to revoke_url with this key when the job is done.".to_string(),
		user_id: made.user_id,
	} )
}

#[schema]
pub struct RevokeSelfOut {
	pub ok: bool,
}

/// Revokes the calling key at once, with the keys, login links and invite links it made. A viewer
/// key may call it.
#[route(
	"POST /api/keys/self/revoke",
	summary = "Revoke the calling key",
	tag = "API keys",
	access = KEY_ONLY,
	feature = "api_keys",
	mcp_http = "Revokes the calling key: over MCP it would end the connection's own key.",
)]
fn revoke_self( c: &Ctx ) -> Result<RevokeSelfOut> {
	let ( by , key_id ) = {
		let actor = c.actor()?;
		( actor.by() , actor.key().map( |key| key.id.clone() ).ok_or_else( guards::not_authenticated )? )
	};
	c.store()?.write( |tx| {
		let ended = api_keys::revoke_self( tx , &key_id )?;
		announce_revoked( tx , &by , &ended.key );
		Ok( () )
	} )?;
	note( c , false , "api key revoked" , json!( { "key_id": key_id , "self": true } ) );
	Ok( RevokeSelfOut { ok: true } )
}

/// Gives the calling key a new secret and answers its new credential, shown only now. The old
/// secret stops working at once. The key's id, name, role, grants, lineage and expiry stay as they
/// are, so the keys and links it made keep working; rotating never extends the expiry. A viewer key
/// may call it.
#[route(
	"POST /api/keys/self/rotate",
	summary = "Rotate the calling key",
	tag = "API keys",
	access = KEY_ONLY,
	feature = "api_keys",
	mcp_http = "Makes an API key's credential, which no MCP tool does.",
)]
fn rotate_self( c: &Ctx ) -> Result<RotatedKey> {
	let ( by , key_id ) = {
		let actor = c.actor()?;
		( actor.by() , actor.key().map( |key| key.id.clone() ).ok_or_else( guards::not_authenticated )? )
	};
	let credential = c.store()?.write( |tx| api_keys::rotate( tx , &by , &key_id ) )?;
	note( c , true , "api key rotated" , json!( { "key_id": key_id } ) );
	Ok( RotatedKey { credential: shown( c , &credential )? } )
}

#[schema]
pub struct DeleteMyApiKeyIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
}

#[schema]
pub struct DeleteMyApiKeyOut {
	pub ok: bool,
}

#[route(
	"POST /api/keys/{key_id}/delete",
	summary = "Delete one of your keys",
	tag = "API keys",
	access = SESSION_ONLY,
	feature = "api_keys",
)]
fn delete_my_api_key( c: &Ctx , input: DeleteMyApiKeyIn ) -> Result<DeleteMyApiKeyOut> {
	remove( c , &input.key_id , true )?;
	Ok( DeleteMyApiKeyOut { ok: true } )
}

#[schema]
pub struct SetMyApiKeyExpiryIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
	/// Counted from now. 0 means it never expires.
	#[field(
		minimum = 0,
		maximum = 3650,
		error = "expires_in_days must be 0 (never) or up to 3650"
	)]
	pub expires_in_days: u64,
}

#[route(
	"POST /api/keys/{key_id}/expiry",
	summary = "Change when one of your keys expires",
	tag = "API keys",
	access = SESSION_ONLY,
	feature = "api_keys",
)]
fn set_my_api_key_expiry( c: &Ctx , input: SetMyApiKeyExpiryIn ) -> Result<APIKey> {
	expire( c , &input.key_id , input.expires_in_days , true )
}

#[schema]
pub struct SetMyApiKeyMintingIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
	/// true lets this key make, list and revoke other accounts' keys, each recording this key and
	/// revoked with it.
	pub may_mint_keys: bool,
}

/// The owner or an instance admin, on one of your own admin-role keys. When on, the key may make
/// keys for other accounts (never the owner's) through POST /api/admin/users/{user_id}/keys, list
/// them, and revoke them. Each key it makes records it, and revoking or deleting this key revokes
/// them all.
#[route(
	"POST /api/keys/{key_id}/mint-keys",
	summary = "Let one of your keys make keys",
	tag = "API keys",
	access = SESSION_ONLY,
	feature = "api_keys",
)]
fn set_my_api_key_minting( c: &Ctx , input: SetMyApiKeyMintingIn ) -> Result<APIKey> {
	let by = c.actor()?.by();
	let key = c.store()?.write( |tx| {
		api_keys::get( tx , &input.key_id )?
			.filter( |key| key.user_id == by.id() )
			.ok_or_else( no_such_key )?;
		api_keys::set_may_mint_keys( tx , &by , &input.key_id , input.may_mint_keys )
	} )?;
	note(
		c,
		true,
		"api key minting changed",
		json!( { "key_id": key.id , "may_mint_keys": key.may_mint_keys } ),
	);
	Ok( row( &key , None , &HashMap::new() ) )
}

#[schema]
pub struct RenameMyApiKeyIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
	/// The name you think it has. Answers 409 if it has another.
	#[field( omit , nullable )]
	pub expect: Option<String>,
	/// 1-80 characters.
	#[field( min_length = 1 , max_length = 80 , error = "name must be 1-80 characters" )]
	pub name: String,
}

#[schema]
pub struct RenameMyApiKeyOut {
	pub name: String,
	pub ok: bool,
}

#[route(
	"POST /api/keys/{key_id}/rename",
	summary = "Rename one of your keys",
	tag = "API keys",
	access = SESSION_ONLY,
	feature = "api_keys",
	errors = [ 409 ],
)]
fn rename_my_api_key( c: &Ctx , input: RenameMyApiKeyIn ) -> Result<RenameMyApiKeyOut> {
	let name = rename( c , &input.key_id , &input.name , input.expect.as_deref() , true )?;
	Ok( RenameMyApiKeyOut { name , ok: true } )
}

#[schema]
pub struct RestoreMyApiKeyIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
}

#[route(
	"POST /api/keys/{key_id}/restore",
	summary = "Undo deleting one of your keys",
	tag = "API keys",
	access = SESSION_ONLY,
	feature = "api_keys",
	errors = [ 409 ],
)]
fn restore_my_api_key( c: &Ctx , input: RestoreMyApiKeyIn ) -> Result<APIKey> {
	bring_back( c , &input.key_id , true )
}

#[schema]
pub struct RevokeMyApiKeyIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
}

#[schema]
pub struct RevokeMyApiKeyOut {
	pub ok: bool,
}

#[route(
	"POST /api/keys/{key_id}/revoke",
	summary = "Revoke one of your keys",
	tag = "API keys",
	access = SESSION_ONLY,
	feature = "api_keys",
)]
fn revoke_my_api_key( c: &Ctx , input: RevokeMyApiKeyIn ) -> Result<RevokeMyApiKeyOut> {
	let by = c.actor()?.by();
	c.store()?.write( |tx| {
		api_keys::get( tx , &input.key_id )?
			.filter( |key| key.user_id == by.id() )
			.ok_or_else( no_such_key )?;
		let ended = api_keys::revoke( tx , &by , &input.key_id )?;
		announce_revoked( tx , &by , &ended.key );
		Ok( () )
	} )?;
	note( c , false , "api key revoked" , json!( { "key_id": input.key_id } ) );
	Ok( RevokeMyApiKeyOut { ok: true } )
}

#[schema]
pub struct RotateMyApiKeyIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
}

/// The owner only: gives one of the owner's own keys a new secret and answers its new credential,
/// shown only now. The old secret stops working at once; nothing else about the key changes.
#[route(
	"POST /api/keys/{key_id}/rotate",
	summary = "Rotate one of your keys",
	tag = "API keys",
	access = SESSION_ONLY,
	feature = "api_keys",
)]
fn rotate_my_api_key( c: &Ctx , input: RotateMyApiKeyIn ) -> Result<RotatedKey> {
	// A session a key's login link opened may not make credentials (KEY-17).
	if c.actor()?.is_key_born() {
		return Err( guards::session_only().into() );
	}
	let by = c.actor()?.by();
	let credential = c.store()?.write( |tx| {
		api_keys::get( tx , &input.key_id )?
			.filter( |key| key.user_id == by.id() )
			.ok_or_else( no_such_key )?;
		if owner::owner_id( tx )? != Some( by.id() ) {
			return Err( forbidden(
				code::OWNER_REQUIRED,
				"only the owner rotates a key from here; any key rotates itself",
			)
			.into() );
		}
		api_keys::rotate( tx , &by , &input.key_id )
	} )?;
	note( c , true , "api key rotated" , json!( { "key_id": input.key_id } ) );
	Ok( RotatedKey { credential: shown( c , &credential )? } )
}

#[schema]
pub struct SetMyApiKeySignInIn {
	/// The key's id, from GET /api/keys (GET /api/admin/keys for anyone's).
	#[field( path )]
	pub key_id: String,
	/// true lets the key make a login link for your account: one that works once, for at most 15
	/// minutes.
	pub may_sign_in: bool,
}

/// Off by default. When on, the key may ask POST /api/account/login-link for a link that signs your
/// account in on a browser, which then can do everything you can, including what keys may not. The
/// link works once, for at most 15 minutes.
#[route(
	"POST /api/keys/{key_id}/sign-in",
	summary = "Let one of your keys make sign-in links",
	tag = "API keys",
	access = SESSION_ONLY,
	feature = "api_keys",
)]
fn set_my_api_key_sign_in( c: &Ctx , input: SetMyApiKeySignInIn ) -> Result<APIKey> {
	let by = c.actor()?.by();
	let key = c.store()?.write( |tx| {
		api_keys::get( tx , &input.key_id )?
			.filter( |key| key.user_id == by.id() )
			.ok_or_else( no_such_key )?;
		api_keys::set_may_sign_in( tx , &by , &input.key_id , input.may_sign_in )
	} )?;
	note(
		c,
		true,
		"api key sign-in links changed",
		json!( { "key_id": key.id , "may_sign_in": key.may_sign_in } ),
	);
	Ok( row( &key , None , &HashMap::new() ) )
}
