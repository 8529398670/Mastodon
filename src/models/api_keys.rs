//! API keys (spec 04): minting, narrowing, lineage and what a key may see.

use serde::{ Deserialize , Serialize };

use super::credentials::{ self , Ended };
use super::owner::{ self , Act };
use super::soft_delete::{ self , SoftDelete };
use super::{ By , Role , User , login_tokens , users };
use crate::db::{ API_KEYS , Tx };
use crate::encryption;
use crate::errors::{ Result , code , conflict , forbidden , invalid , invalid_field , not_found };
use crate::time::Time;

/// Live keys an account may hold (`APIKeyMaxPerUser`, KEY-10).
pub const MAX_LIVE_PER_ACCOUNT: usize = 25;
/// Rows kept per account; the oldest dead ones go first (KEY-10).
pub const MAX_ROWS_PER_ACCOUNT: usize = 100;
/// Live agent keys one key may hold (KEY-32).
pub const MAX_LIVE_AGENT_KEYS: usize = 5;
/// `last_used_at` is written at most this often (KEY-5).
const TOUCH_EVERY_SECONDS: i64 = 15 * 60;
/// Dead keys are purged this long after they die (KEY-12).
const DEAD_KEPT_DAYS: i64 = 30;

/// One key, as it is stored under its id. The secret itself is never kept.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct ApiKey {
	pub id: String,
	pub user_id: u64,
	pub name: String,
	pub role: Role,
	pub secret_hash: String,
	pub created_at: Option<Time>,
	pub expires_at: Option<Time>,
	pub last_used_at: Option<Time>,
	pub revoked_at: Option<Time>,
	/// The admin who made it for this account; 0 when its owner did.
	pub created_by: u64,
	pub may_sign_in: bool,
	pub may_mint_keys: bool,
	/// The key that made it (KEY-22); empty when a person did.
	pub minted_by_key: String,
	/// It made itself for a short job (KEY-31).
	pub agent_key: bool,
	pub deleted_at: Option<Time>,
	pub deleted_by: u64,
}

impl SoftDelete for ApiKey {
	fn deleted_at( &self ) -> Option<Time> {
		self.deleted_at
	}
	fn deleted_by( &self ) -> u64 {
		self.deleted_by
	}
	fn set_deleted( &mut self , at: Option<Time> , by: u64 ) {
		self.deleted_at = at;
		self.deleted_by = by;
	}
}

impl ApiKey {
	pub fn is_revoked( &self ) -> bool {
		self.revoked_at.is_some()
	}

	pub fn is_expired( &self ) -> bool {
		self.expires_at.is_some_and( Time::is_past )
	}

	/// Revoked, expired or deleted: it cannot be used and cannot be changed.
	pub fn is_dead( &self ) -> bool {
		self.is_revoked() || self.is_expired() || self.is_deleted()
	}

	/// Whether this key is something a minted key hangs from: made by a person.
	pub fn is_minted( &self ) -> bool {
		!self.minted_by_key.is_empty()
	}
}

/// A key that signed a request in, with its account and the role it acts with.
#[derive( Debug , Clone )]
pub struct Authed {
	pub key: ApiKey,
	pub user: User,
	/// The lower of the account's role and the key's (KEY-6).
	pub role: Role,
}

/// A key just made. The credential is shown once (KEY-1).
#[derive( Debug , Clone )]
pub struct Created {
	pub key: ApiKey,
	pub credential: String,
}

/// How long a new key lasts (KEY-9).
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Lifetime {
	/// `auth.api_key_ttl_seconds`.
	Default,
	Never,
	Days( i64 ),
}

impl Lifetime {
	/// Reads `expires_in_days`: absent is the default, 0 never, 1 to 3650 days.
	pub fn from_days( days: Option<i64> ) -> Result<Lifetime> {
		match days {
			None => Ok( Lifetime::Default ),
			Some( 0 ) => Ok( Lifetime::Never ),
			Some( n ) if ( 1..=3650 ).contains( &n ) => Ok( Lifetime::Days( n ) ),
			Some( _ ) => Err( invalid_field(
				"expires_in_days",
				"expires_in_days must be 0 (never) or up to 3650",
			)
			.into() ),
		}
	}

	fn resolve( self , now: Time , default_ttl_seconds: i64 ) -> Option<Time> {
		match self {
			Lifetime::Default => Some( now.plus_seconds( default_ttl_seconds ) ),
			Lifetime::Never => None,
			Lifetime::Days( days ) => Some( now.plus_days( days ) ),
		}
	}
}

/// What a person asks for when making a key of their own.
#[derive( Debug , Clone )]
pub struct NewKey {
	pub name: String,
	pub role: Role,
	pub lifetime: Lifetime,
}

/// The mint route's request (KEY-20).
#[derive( Debug , Clone )]
pub struct MintRequest {
	pub name: String,
	/// Capped at the account's role; absent is the account's role.
	pub role: Option<Role>,
	/// 1 to 365, required.
	pub expires_in_days: i64,
}

/// The agent key request (KEY-31); everything is optional.
#[derive( Debug , Clone , Default )]
pub struct AgentRequest {
	pub name: Option<String>,
	pub role: Option<Role>,
	pub expires_in_minutes: Option<i64>,
}

fn clean_name( name: &str ) -> Result<String> {
	let name = name.trim();
	if name.is_empty() || name.chars().count() > 80 {
		return Err( invalid_field( "name" , "name must be 1-80 characters" ).into() );
	}
	Ok( name.to_string() )
}

/// The key, unless it is gone or soft-deleted (DATA-15).
pub fn get( tx: &Tx , id: &str ) -> Result<Option<ApiKey>> {
	Ok( get_any( tx , id )?.filter( |key| !key.is_deleted() ) )
}

/// The key, soft-deleted or not: for restore.
pub fn get_any( tx: &Tx , id: &str ) -> Result<Option<ApiKey>> {
	tx.get( API_KEYS , id )
}

/// Whether the key works (KEY-5): not revoked, deleted or past its end, and its
/// account is live.
pub fn is_live( tx: &Tx , key: &ApiKey ) -> Result<bool> {
	if key.is_dead() {
		return Ok( false );
	}
	Ok( users::get( tx , key.user_id )?.is_some_and( |user| user.is_live() ) )
}

/// Reads `Authorization: Bearer` credentials: the key, if the secret matches
/// and it is live. Every failure is alike (KEY-4).
pub fn authenticate( tx: &Tx , credential: &str ) -> Result<Option<Authed>> {
	let Some( parts ) = credentials::parse( credential ) else { return Ok( None ) };
	let Some( key ) = get( tx , parts.id )? else { return Ok( None ) };
	if !encryption::token_matches( parts.secret , &key.secret_hash ) || key.is_dead() {
		return Ok( None );
	}
	let Some( user ) = users::get( tx , key.user_id )? else { return Ok( None ) };
	if !user.is_live() {
		return Ok( None );
	}
	let role = user.role.narrowed_to( key.role );
	Ok( Some( Authed { key , user , role } ) )
}

/// Whether `last_used_at` is due to be written (KEY-5).
pub fn needs_touch( key: &ApiKey ) -> bool {
	key.last_used_at.is_none_or( |at| Time::now().seconds_since( at ) >= TOUCH_EVERY_SECONDS )
}

/// Writes `last_used_at`, at most once every 15 minutes. Answers whether it
/// wrote.
pub fn touch( tx: &Tx , id: &str ) -> Result<bool> {
	let mut wrote = false;
	tx.update::<ApiKey>( API_KEYS , id , |key| {
		if needs_touch( key ) {
			key.last_used_at = Some( Time::now() );
			wrote = true;
		}
		Ok( () )
	} )?;
	Ok( wrote )
}

fn rows_of( tx: &Tx , user_id: u64 ) -> Result<Vec<ApiKey>> {
	Ok( tx.list::<ApiKey>( API_KEYS )?.into_iter().filter( |key| key.user_id == user_id ).collect() )
}

/// The account's keys, newest first, soft-deleted ones left out (DATA-15).
pub fn list_for_user( tx: &Tx , user_id: u64 ) -> Result<Vec<ApiKey>> {
	let mut keys: Vec<ApiKey> =
		rows_of( tx , user_id )?.into_iter().filter( |key| !key.is_deleted() ).collect();
	keys.sort_by( |a , b| b.created_at.cmp( &a.created_at ) );
	Ok( keys )
}

/// Live keys of the account.
pub fn live_count( tx: &Tx , user_id: u64 ) -> Result<usize> {
	Ok( rows_of( tx , user_id )?.iter().filter( |key| !key.is_dead() ).count() )
}

fn too_many_keys() -> crate::errors::Refusal {
	invalid( "you already have the maximum number of live API keys -- revoke one first" )
}

/// What a new row carries beyond what was asked.
struct Stamp {
	created_by: u64,
	minted_by_key: String,
	agent_key: bool,
	may_mint_keys: bool,
	/// The most a key made through another may last: its parent's end.
	end_cap: Option<Time>,
}

impl Stamp {
	fn plain() -> Stamp {
		Stamp {
			created_by: 0,
			minted_by_key: String::new(),
			agent_key: false,
			may_mint_keys: false,
			end_cap: None,
		}
	}
}

/// Writes the row, keeping the caps of KEY-10 (checked in this transaction).
fn insert(
	tx: &Tx,
	user: &User,
	name: &str,
	role: Role,
	expires_at: Option<Time>,
	stamp: Stamp,
) -> Result<Created> {
	if !user.is_live() {
		return Err( conflict( "cannot issue an API key for a disabled account" ).into() );
	}
	let rows = rows_of( tx , user.id )?;
	if rows.iter().filter( |key| !key.is_dead() ).count() >= MAX_LIVE_PER_ACCOUNT {
		return Err( too_many_keys().into() );
	}
	if rows.len() >= MAX_ROWS_PER_ACCOUNT {
		let mut dead: Vec<&ApiKey> = rows.iter().filter( |key| key.is_dead() ).collect();
		dead.sort_by_key( |key| key.created_at );
		let drop = rows.len() + 1 - MAX_ROWS_PER_ACCOUNT;
		for key in dead.into_iter().take( drop ) {
			tx.delete( API_KEYS , &key.id )?;
		}
	}
	let now = Time::now();
	let expires_at = match ( expires_at , stamp.end_cap ) {
		( Some( at ) , Some( cap ) ) => Some( at.min( cap ) ),
		( None , cap ) => cap,
		( at , None ) => at,
	};
	let secret = encryption::random_token::<32>();
	let key = ApiKey {
		id: encryption::random_token::<12>(),
		user_id: user.id,
		name: name.to_string(),
		role,
		secret_hash: encryption::hash_token( &secret ),
		created_at: Some( now ),
		expires_at,
		created_by: stamp.created_by,
		minted_by_key: stamp.minted_by_key,
		agent_key: stamp.agent_key,
		may_mint_keys: stamp.may_mint_keys,
		..ApiKey::default()
	};
	tx.put( API_KEYS , &key.id , &key )?;
	Ok( Created { credential: credentials::join( &key.id , &secret ) , key } )
}

/// A key a person makes for their own account (a browser session). Its role
/// may not be above the account's (KEY-7), and a key never carries
/// `instance_admin`.
pub fn create_own( tx: &Tx , by: &By , default_ttl_seconds: i64 , new: NewKey ) -> Result<Created> {
	let user = users::require( tx , by.id() )?;
	let name = clean_name( &new.name )?;
	if new.role > Role::Admin || new.role < Role::Viewer {
		return Err( invalid_field( "role" , "role must be admin, user or viewer" ).into() );
	}
	if new.role > user.role {
		return Err( forbidden(
			code::FORBIDDEN,
			"an API key cannot be given a role its owner does not have",
		)
		.into() );
	}
	let expires_at = new.lifetime.resolve( Time::now() , default_ttl_seconds );
	let stamp = Stamp { minted_by_key: by.key().to_string() , ..Stamp::plain() };
	insert( tx , &user , &name , new.role , expires_at , stamp )
}

/// A key an admin makes for another account (KEY-7, KEY-13): the role may not
/// be above the account's, the owner ladder applies, and the key records who
/// made it and ends no later than the key the request answers to. For oneself
/// it is [`create_own`].
pub fn create_for_user(
	tx: &Tx,
	by: &By,
	user_id: u64,
	default_ttl_seconds: i64,
	new: NewKey,
) -> Result<Created> {
	if user_id == by.id() {
		return create_own( tx , by , default_ttl_seconds , new );
	}
	let target = owner::guard_id( tx , by , user_id , Act::Other )?;
	let name = clean_name( &new.name )?;
	if new.role > Role::Admin || new.role < Role::Viewer {
		return Err( invalid_field( "role" , "role must be admin, user or viewer" ).into() );
	}
	if new.role > target.role {
		return Err( forbidden(
			code::FORBIDDEN,
			"a key cannot have more permission than the account it belongs to",
		)
		.into() );
	}
	let mut end_cap = None;
	if !by.key().is_empty() {
		let parent = get( tx , by.key() )?.filter( |key| !key.is_dead() );
		let Some( parent ) = parent else {
			return Err( forbidden(
				code::FORBIDDEN,
				"the API key this request answers to no longer works",
			)
			.into() );
		};
		end_cap = parent.expires_at;
	}
	let expires_at = new.lifetime.resolve( Time::now() , default_ttl_seconds );
	let stamp = Stamp {
		created_by: by.id(),
		minted_by_key: by.key().to_string(),
		end_cap,
		..Stamp::plain()
	};
	insert( tx , &target , &name , new.role , expires_at , stamp )
}

/// Every key that is not deleted, for the admin list.
pub fn list_all( tx: &Tx ) -> Result<Vec<ApiKey>> {
	Ok( tx.list::<ApiKey>( API_KEYS )?.into_iter().filter( |key| !key.is_deleted() ).collect() )
}

/// The owner's key for a service account, the portal's (KEY-28): admin, with
/// the right to mint when asked.
pub fn create_for_service(
	tx: &Tx,
	by: &By,
	service_id: u64,
	name: &str,
	may_mint_keys: bool,
	default_ttl_seconds: i64,
) -> Result<Created> {
	owner::require_owner( tx , by )?;
	let service = users::require( tx , service_id )?;
	if !service.is_service() {
		return Err( invalid( "not a service account" ).into() );
	}
	let name = clean_name( name )?;
	let expires_at = Lifetime::Default.resolve( Time::now() , default_ttl_seconds );
	let stamp = Stamp { created_by: by.id() , may_mint_keys , ..Stamp::plain() };
	insert( tx , &service , &name , Role::Admin , expires_at , stamp )
}

/// Makes a key for someone else, the mint route (KEY-20). `calling_key` is the
/// key making the request, none for a browser session; a key needs
/// `may_mint_keys`. The key made records its lineage and ends no later than
/// that lineage key.
pub fn mint(
	tx: &Tx,
	by: &By,
	calling_key: Option<&str>,
	user_id: u64,
	request: MintRequest,
) -> Result<Created> {
	let target = owner::guard_id( tx , by , user_id , Act::Other )?;
	let name = clean_name( &request.name )?;
	if !( 1..=365 ).contains( &request.expires_in_days ) {
		return Err( invalid_field( "expires_in_days" , "expires_in_days must be 1 to 365" ).into() );
	}
	let mut end_cap = None;
	if !by.key().is_empty() {
		let parent = get( tx , by.key() )?;
		let Some( parent ) = parent.filter( |key| !key.is_dead() ) else {
			return Err( forbidden(
				code::FORBIDDEN,
				"the API key this request answers to no longer works",
			)
			.into() );
		};
		end_cap = parent.expires_at;
		if calling_key.is_some() && !parent.may_mint_keys {
			return Err( forbidden( code::KEY_MINTING_OFF , "this key may not make keys" ).into() );
		}
	}
	let wanted = request.role.unwrap_or( target.role );
	if !wanted.is_known() {
		return Err( invalid_field( "role" , "role must be admin, user or viewer" ).into() );
	}
	let role = wanted.min( target.role ).min( Role::Admin ).max( Role::Viewer );
	let expires_at = Some( Time::now().plus_days( request.expires_in_days ) );
	let stamp = Stamp {
		created_by: by.id(),
		minted_by_key: by.key().to_string(),
		end_cap,
		..Stamp::plain()
	};
	insert( tx , &target , &name , role , expires_at , stamp )
}

/// An agent key: a short-lived key a key makes for itself (KEY-31, KEY-32).
pub fn mint_agent( tx: &Tx , calling_key: &str , request: AgentRequest ) -> Result<Created> {
	let calling = get( tx , calling_key )?.filter( |key| !key.is_dead() );
	let Some( calling ) = calling else {
		return Err( forbidden(
			code::FORBIDDEN,
			"the API key this request answers to no longer works",
		)
		.into() );
	};
	if calling.agent_key {
		return Err( forbidden( code::KEY_MINTING_OFF , "an agent key cannot make agent keys" ).into() );
	}
	let user = users::require( tx , calling.user_id )?;
	if !user.is_live() {
		return Err( forbidden(
			code::FORBIDDEN,
			"the API key this request answers to no longer works",
		)
		.into() );
	}
	let effective = user.role.narrowed_to( calling.role );
	let role = request.role.unwrap_or( effective );
	if !role.is_known() || role > effective {
		return Err( invalid_field( "role" , "role cannot be higher than the calling key's" ).into() );
	}
	let name = clean_name( request.name.as_deref().unwrap_or( "Agent key" ) )?;
	let minutes = request.expires_in_minutes.unwrap_or( 60 );
	if !( 1..=1440 ).contains( &minutes ) {
		return Err(
			invalid_field( "expires_in_minutes" , "expires_in_minutes must be 1 to 1440" ).into()
		);
	}
	let held = tx
		.list::<ApiKey>( API_KEYS )?
		.iter()
		.filter( |key| key.agent_key && key.minted_by_key == calling.id && !key.is_dead() )
		.count();
	if held >= MAX_LIVE_AGENT_KEYS {
		return Err( invalid(
			"this key already has the maximum number of live agent keys -- revoke one or let it expire",
		)
		.into() );
	}
	let stamp = Stamp {
		minted_by_key: calling.id.clone(),
		agent_key: true,
		end_cap: calling.expires_at,
		..Stamp::plain()
	};
	let expires_at = Some( Time::now().plus_minutes( minutes ) );
	insert( tx , &user , &name , role , expires_at , stamp )
}

fn no_such_key() -> crate::errors::Refusal {
	not_found( "no such key" )
}

/// The key and its account, after the ladder: nobody acts on the owner's keys
/// but the owner, and only the owner acts on another admin's (KEY-13).
fn load_guarded( tx: &Tx , by: &By , key_id: &str ) -> Result<( ApiKey , User )> {
	let key = get( tx , key_id )?.ok_or_else( no_such_key )?;
	let user = users::require( tx , key.user_id )?;
	if key.user_id != by.id() {
		owner::guard( tx , by , &user , Act::Other )?;
	}
	Ok( ( key , user ) )
}

fn dead_key_refusal( what: &str ) -> crate::errors::Refusal {
	conflict( format!( "only a live API key can {what}" ) )
}

/// Renames a key.
pub fn rename( tx: &Tx , by: &By , key_id: &str , name: &str ) -> Result<ApiKey> {
	load_guarded( tx , by , key_id )?;
	let name = clean_name( name )?;
	let key = tx.update::<ApiKey>( API_KEYS , key_id , |key| {
		key.name = name;
		Ok( () )
	} )?;
	key.ok_or_else( || no_such_key().into() )
}

/// Changes when a key ends. A dead key's is not changed (KEY-11), and a key
/// made through another never outlasts it.
pub fn set_expiry(
	tx: &Tx,
	by: &By,
	key_id: &str,
	lifetime: Lifetime,
	default_ttl_seconds: i64,
) -> Result<ApiKey> {
	let ( key , _ ) = load_guarded( tx , by , key_id )?;
	if key.is_dead() {
		return Err( dead_key_refusal( "have its expiry changed" ).into() );
	}
	let mut expires_at = lifetime.resolve( Time::now() , default_ttl_seconds );
	if key.is_minted()
		&& let Some( parent ) = get( tx , &key.minted_by_key )?
		&& let Some( cap ) = parent.expires_at
	{
		expires_at = Some( expires_at.map_or( cap , |at| at.min( cap ) ) );
	}
	let key = tx.update::<ApiKey>( API_KEYS , key_id , |key| {
		key.expires_at = expires_at;
		Ok( () )
	} )?;
	key.ok_or_else( || no_such_key().into() )
}

/// Replaces a key's secret and nothing else (KEY-16). Answers the new
/// credential.
pub fn rotate( tx: &Tx , by: &By , key_id: &str ) -> Result<String> {
	let ( key , _ ) = load_guarded( tx , by , key_id )?;
	if key.is_dead() {
		return Err( dead_key_refusal( "be rotated" ).into() );
	}
	let secret = encryption::random_token::<32>();
	let hash = encryption::hash_token( &secret );
	tx.update::<ApiKey>( API_KEYS , key_id , |key| {
		key.secret_hash = hash;
		Ok( () )
	} )?;
	Ok( credentials::join( key_id , &secret ) )
}

/// What ending a key ended: the key itself and what it made (KEY-22).
#[derive( Debug , Clone )]
pub struct KeyEnded {
	pub key: ApiKey,
	#[cfg_attr( not( test ) , allow( dead_code ) )] // a test asserts what revoking a key ended
	pub ended: Ended,
}

/// Revokes a key for good (DATA-18) and everything it made. Revoking a key
/// already revoked keeps the first mark.
pub fn revoke( tx: &Tx , by: &By , key_id: &str ) -> Result<KeyEnded> {
	load_guarded( tx , by , key_id )?;
	revoke_unchecked( tx , key_id )
}

/// A key revoking itself (KEY-34).
pub fn revoke_self( tx: &Tx , key_id: &str ) -> Result<KeyEnded> {
	revoke_unchecked( tx , key_id )
}

fn revoke_unchecked( tx: &Tx , key_id: &str ) -> Result<KeyEnded> {
	let key = tx
		.update::<ApiKey>( API_KEYS , key_id , |key| {
			if key.revoked_at.is_none() {
				key.revoked_at = Some( Time::now() );
			}
			Ok( () )
		} )?
		.ok_or_else( no_such_key )?;
	let mut ended = credentials::void_made_by( tx , std::slice::from_ref( &key.id ) )?;
	ended.api_keys += 1;
	Ok( KeyEnded { key , ended } )
}

/// Deletes a key, restorable for a while (DATA-14), and ends what it made.
pub fn delete( tx: &Tx , by: &By , key_id: &str ) -> Result<KeyEnded> {
	load_guarded( tx , by , key_id )?;
	let mut marked = false;
	let key = tx
		.update::<ApiKey>( API_KEYS , key_id , |key| {
			marked = soft_delete::mark_deleted( key , by.id() );
			Ok( () )
		} )?
		.ok_or_else( no_such_key )?;
	let mut ended = credentials::void_made_by( tx , std::slice::from_ref( &key.id ) )?;
	ended.api_keys += 1;
	Ok( KeyEnded { key , ended } )
}

/// Removes a key outright: the shell has no Undo (DATA-18).
pub fn delete_for_good( tx: &Tx , key_id: &str ) -> Result<KeyEnded> {
	let key = get_any( tx , key_id )?.ok_or_else( no_such_key )?;
	let mut ended = credentials::void_made_by( tx , std::slice::from_ref( &key.id ) )?;
	tx.delete( API_KEYS , key_id )?;
	ended.api_keys += 1;
	Ok( KeyEnded { key , ended } )
}

/// Puts a deleted key back (DATA-16). It is exactly what it was; what it made
/// does not come back (KEY-22). Restoring is held to the live-key cap.
pub fn restore( tx: &Tx , by: &By , key_id: &str ) -> Result<ApiKey> {
	let key = get_any( tx , key_id )?.ok_or_else( no_such_key )?;
	soft_delete::check_restore( tx , &key , by )?;
	let user = users::require( tx , key.user_id )?;
	if key.user_id != by.id() {
		owner::guard( tx , by , &user , Act::Other )?;
	}
	let comes_back_live = !key.is_revoked() && !key.is_expired();
	if comes_back_live && live_count( tx , key.user_id )? >= MAX_LIVE_PER_ACCOUNT {
		return Err( conflict(
			"you already have the maximum number of live API keys -- revoke one first",
		)
		.into() );
	}
	let restored = tx.update::<ApiKey>( API_KEYS , key_id , |key| {
		soft_delete::unmark_deleted( key );
		Ok( () )
	} )?;
	restored.ok_or_else( || no_such_key().into() )
}

/// Lets a key make sign-in links for its own account, or stops it (KEY-18).
/// Only that account, from a browser session; not for a key an admin made for
/// someone else, not a minted key, not a service account's.
pub fn set_may_sign_in( tx: &Tx , by: &By , key_id: &str , on: bool ) -> Result<ApiKey> {
	let key = get( tx , key_id )?.ok_or_else( no_such_key )?;
	let user = users::require( tx , key.user_id )?;
	if key.user_id != by.id() {
		return Err( forbidden(
			code::FORBIDDEN,
			"only the account a key acts as may let it make sign-in links",
		)
		.into() );
	}
	if user.is_service() {
		return Err( forbidden(
			code::SERVICE_ACCOUNT,
			"a service account has API keys only, and is never signed into",
		)
		.into() );
	}
	if on {
		if key.is_dead() {
			return Err( dead_key_refusal( "be switched on for sign-in" ).into() );
		}
		if key.created_by != 0 || key.is_minted() || key.agent_key {
			return Err(
				forbidden( code::FORBIDDEN , "a minted key can never make sign-in links" ).into()
			);
		}
	}
	let key = tx.update::<ApiKey>( API_KEYS , key_id , |key| {
		key.may_sign_in = on;
		Ok( () )
	} )?;
	if !on {
		login_tokens::delete_unused_made_by_key( tx , key_id )?;
	}
	key.ok_or_else( || no_such_key().into() )
}

/// Lets a key make keys for other accounts, or stops it (KEY-19). Only the
/// owner, or an instance admin (INST-29), switches it on, and only on its own
/// admin key or a service account's, live, and never on a minted key.
pub fn set_may_mint_keys( tx: &Tx , by: &By , key_id: &str , on: bool ) -> Result<ApiKey> {
	owner::require_owner_or_instance_admin( tx , by )?;
	let key = get( tx , key_id )?.ok_or_else( no_such_key )?;
	let user = users::require( tx , key.user_id )?;
	if on {
		if key.is_dead() {
			return Err( dead_key_refusal( "be switched on for minting" ).into() );
		}
		if key.is_minted() || key.agent_key {
			return Err( forbidden( code::KEY_MINTING_OFF , "a minted key can never mint keys" ).into() );
		}
		let own = key.user_id == by.id() || by == &By::Operator;
		if key.role < Role::Admin || !( own || user.is_service() ) {
			return Err( forbidden( code::FORBIDDEN , "only an admin key can mint keys" ).into() );
		}
	}
	let key = tx.update::<ApiKey>( API_KEYS , key_id , |key| {
		key.may_mint_keys = on;
		Ok( () )
	} )?;
	key.ok_or_else( || no_such_key().into() )
}

/// Revokes every live key minted by `parent` and answers their ids, for
/// [`credentials::void_made_by`] to follow down.
pub( super ) fn revoke_minted_by( tx: &Tx , parent: &str ) -> Result<Vec<String>> {
	let mut revoked = Vec::new();
	for key in tx.list::<ApiKey>( API_KEYS )? {
		if key.minted_by_key == parent && !key.is_revoked() && !key.is_deleted() {
			tx.update::<ApiKey>( API_KEYS , &key.id , |key| {
				key.revoked_at = Some( Time::now() );
				Ok( () )
			} )?;
			revoked.push( key.id );
		}
	}
	Ok( revoked )
}

/// Revokes the account's own live keys, for revoke access (AUTH-21). Answers how
/// many.
pub( super ) fn revoke_all_of( tx: &Tx , user_id: u64 ) -> Result<usize> {
	let mut count = 0;
	for key in rows_of( tx , user_id )? {
		if !key.is_revoked() && !key.is_deleted() {
			tx.update::<ApiKey>( API_KEYS , &key.id , |key| {
				key.revoked_at = Some( Time::now() );
				Ok( () )
			} )?;
			count += 1;
		}
	}
	Ok( count )
}

/// Removes the account's key rows, for delete (AUTH-21). Answers how many.
pub( super ) fn delete_all_of( tx: &Tx , user_id: u64 ) -> Result<usize> {
	Ok( tx.delete_where::<ApiKey>( API_KEYS , |key| key.user_id == user_id )? )
}

/// Drops keys revoked or expired more than 30 days ago, and deleted ones past
/// the restore window (DATA-20).
pub fn purge( tx: &Tx ) -> Result<usize> {
	let cutoff = Time::now().plus_days( -DEAD_KEPT_DAYS );
	Ok( tx.delete_where::<ApiKey>( API_KEYS , |key| {
		key.revoked_at.is_some_and( |at| at < cutoff )
			|| key.expires_at.is_some_and( |at| at < cutoff )
			|| soft_delete::deleted_long_ago( key )
	} )? )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::db::Store;
	use crate::models::credentials::test_support::{ account , by , make_owner , store };

	const TTL: i64 = 7_776_000;

	fn own_key( store: &Store , user: &User , role: Role ) -> Created {
		store
			.write( |tx| {
				create_own(
					tx,
					&by( user ),
					TTL,
					NewKey { name: "k".into() , role , lifetime: Lifetime::Default },
				)
			} )
			.unwrap()
	}

	fn refusal_code( err: &crate::errors::Error ) -> Option<&'static str> {
		crate::errors::as_refusal( err ).and_then( |r| r.sent_code() )
	}

	#[test]
	fn a_key_authenticates_and_acts_with_the_lower_role() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let made = own_key( &store , &ann , Role::Viewer );
		let authed = store.read( |tx| authenticate( tx , &made.credential ) ).unwrap().unwrap();
		assert_eq!( authed.role , Role::Viewer );
		store
			.write( |tx| {
				tx.update::<User>( crate::db::USERS , ann.id , |u| {
					u.role = Role::Viewer;
					Ok( () )
				} )
			} )
			.unwrap();
		assert!( store.read( |tx| authenticate( tx , &made.credential ) ).unwrap().is_some() );
	}

	#[test]
	fn a_key_is_refused_the_same_way_for_every_fault() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let made = own_key( &store , &ann , Role::User );
		let id = made.key.id.clone();
		for text in [ format!( "{id}.wrong" ) , "x".into() , format!( "zzz.{}" , "a".repeat( 43 ) ) ] {
			assert!( store.read( |tx| authenticate( tx , &text ) ).unwrap().is_none() );
		}
		store.write( |tx| revoke( tx , &by( &ann ) , &id ) ).unwrap();
		assert!( store.read( |tx| authenticate( tx , &made.credential ) ).unwrap().is_none() );
	}

	#[test]
	fn a_role_above_the_account_is_refused() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let err = store
			.write( |tx| {
				create_own(
					tx,
					&by( &ann ),
					TTL,
					NewKey { name: "k".into() , role: Role::Admin , lifetime: Lifetime::Never },
				)
			} )
			.unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().status , 403 );
	}

	#[test]
	fn the_twenty_sixth_live_key_is_refused() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		for _ in 0..25 {
			own_key( &store , &ann , Role::User );
		}
		let err = store
			.write( |tx| {
				create_own(
					tx,
					&by( &ann ),
					TTL,
					NewKey { name: "k".into() , role: Role::User , lifetime: Lifetime::Never },
				)
			} )
			.unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().status , 400 );
	}

	#[test]
	fn lifetimes_are_read_as_the_spec_says() {
		assert_eq!( Lifetime::from_days( None ).unwrap() , Lifetime::Default );
		assert_eq!( Lifetime::from_days( Some( 0 ) ).unwrap() , Lifetime::Never );
		assert_eq!( Lifetime::from_days( Some( 3650 ) ).unwrap() , Lifetime::Days( 3650 ) );
		assert!( Lifetime::from_days( Some( 3651 ) ).is_err() );
		assert!( Lifetime::from_days( Some( -1 ) ).is_err() );
	}

	#[test]
	fn last_used_is_written_at_most_every_fifteen_minutes() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let made = own_key( &store , &ann , Role::User );
		assert!( store.write( |tx| touch( tx , &made.key.id ) ).unwrap() );
		assert!( !store.write( |tx| touch( tx , &made.key.id ) ).unwrap() );
	}

	#[test]
	fn rotating_changes_only_the_secret_and_never_extends() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let made = own_key( &store , &ann , Role::User );
		let fresh = store.write( |tx| rotate( tx , &by( &ann ) , &made.key.id ) ).unwrap();
		assert!( store.read( |tx| authenticate( tx , &made.credential ) ).unwrap().is_none() );
		let authed = store.read( |tx| authenticate( tx , &fresh ) ).unwrap().unwrap();
		assert_eq!( authed.key.expires_at , made.key.expires_at );
		assert_eq!( authed.key.name , made.key.name );
	}

	#[test]
	fn a_dead_key_cannot_be_rotated_or_given_a_new_expiry() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let made = own_key( &store , &ann , Role::User );
		store.write( |tx| revoke( tx , &by( &ann ) , &made.key.id ) ).unwrap();
		assert!( store.write( |tx| rotate( tx , &by( &ann ) , &made.key.id ) ).is_err() );
		assert!(
			store
				.write( |tx| set_expiry( tx , &by( &ann ) , &made.key.id , Lifetime::Never , TTL ) )
				.is_err()
		);
	}

	#[test]
	fn nobody_acts_on_the_owners_keys_and_only_the_owner_on_an_admins() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let admin = account( &store , "Adam" , Role::Admin );
		let other = account( &store , "Bea" , Role::Admin );
		let owners_key = own_key( &store , &owner , Role::Admin );
		let admins_key = own_key( &store , &other , Role::Admin );
		let err = store.write( |tx| revoke( tx , &by( &admin ) , &owners_key.key.id ) ).unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "owner_protected" ) );
		let err = store.write( |tx| revoke( tx , &by( &admin ) , &admins_key.key.id ) ).unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "owner_required" ) );
		assert!( store.write( |tx| revoke( tx , &by( &owner ) , &admins_key.key.id ) ).is_ok() );
	}

	#[test]
	fn minting_for_someone_stamps_lineage_and_caps_the_role() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let ann = account( &store , "Ann" , Role::User );
		let made = store
			.write( |tx| {
				mint(
					tx,
					&by( &owner ),
					None,
					ann.id,
					MintRequest { name: "m".into() , role: Some( Role::Admin ) , expires_in_days: 30 },
				)
			} )
			.unwrap();
		assert_eq!( made.key.role , Role::User );
		assert_eq!( made.key.created_by , owner.id );
		assert!( !made.key.may_mint_keys && !made.key.may_sign_in );
	}

	#[test]
	fn minting_never_reaches_the_owner() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let admin = account( &store , "Adam" , Role::Admin );
		let err = store
			.write( |tx| {
				mint(
					tx,
					&by( &admin ),
					None,
					owner.id,
					MintRequest { name: "m".into() , role: None , expires_in_days: 3 },
				)
			} )
			.unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "owner_protected" ) );
	}

	#[test]
	fn a_key_mints_only_with_the_right_and_its_keys_end_with_it() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let ann = account( &store , "Ann" , Role::User );
		let parent = own_key( &store , &owner , Role::Admin );
		let as_key = By::Account { id: owner.id , key: parent.key.id.clone() };
		let request = || MintRequest { name: "m".into() , role: None , expires_in_days: 3 };
		let err = store
			.write( |tx| mint( tx , &as_key , Some( &parent.key.id ) , ann.id , request() ) )
			.unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "key_minting_off" ) );
		store.write( |tx| set_may_mint_keys( tx , &by( &owner ) , &parent.key.id , true ) ).unwrap();
		let child =
			store.write( |tx| mint( tx , &as_key , Some( &parent.key.id ) , ann.id , request() ) ).unwrap();
		assert_eq!( child.key.minted_by_key , parent.key.id );
		let ended = store.write( |tx| revoke( tx , &by( &owner ) , &parent.key.id ) ).unwrap();
		assert_eq!( ended.ended.api_keys , 2 );
		assert!( store.read( |tx| authenticate( tx , &child.credential ) ).unwrap().is_none() );
	}

	#[test]
	fn may_mint_keys_is_only_for_the_owners_own_admin_key() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let admin = account( &store , "Adam" , Role::Admin );
		let user_key = own_key( &store , &owner , Role::User );
		let admin_key = own_key( &store , &admin , Role::Admin );
		assert!(
			store.write( |tx| set_may_mint_keys( tx , &by( &owner ) , &user_key.key.id , true ) ).is_err()
		);
		let err = store
			.write( |tx| set_may_mint_keys( tx , &by( &admin ) , &admin_key.key.id , true ) )
			.unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "owner_required" ) );
	}

	#[test]
	fn an_agent_key_is_capped_by_its_maker_and_cannot_make_agents() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let parent = own_key( &store , &ann , Role::User );
		let agent =
			store.write( |tx| mint_agent( tx , &parent.key.id , AgentRequest::default() ) ).unwrap();
		assert!( agent.key.agent_key );
		assert_eq!( agent.key.minted_by_key , parent.key.id );
		assert_eq!( agent.key.name , "Agent key" );
		let err =
			store.write( |tx| mint_agent( tx , &agent.key.id , AgentRequest::default() ) ).unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "key_minting_off" ) );
		let err = store
			.write( |tx| {
				mint_agent(
					tx,
					&parent.key.id,
					AgentRequest { role: Some( Role::Admin ) , ..AgentRequest::default() },
				)
			} )
			.unwrap_err();
		let refusal = crate::errors::as_refusal( &err ).unwrap();
		assert_eq!( ( refusal.status , refusal.field.as_deref() ) , ( 400 , Some( "role" ) ) );
	}

	#[test]
	fn a_key_holds_at_most_five_live_agent_keys() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let parent = own_key( &store , &ann , Role::User );
		for _ in 0..5 {
			store.write( |tx| mint_agent( tx , &parent.key.id , AgentRequest::default() ) ).unwrap();
		}
		assert!( store.write( |tx| mint_agent( tx , &parent.key.id , AgentRequest::default() ) ).is_err() );
	}

	#[test]
	fn revoking_a_parent_revokes_its_agent_keys() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let parent = own_key( &store , &ann , Role::User );
		let agent =
			store.write( |tx| mint_agent( tx , &parent.key.id , AgentRequest::default() ) ).unwrap();
		store.write( |tx| revoke_self( tx , &parent.key.id ) ).unwrap();
		assert!( store.read( |tx| authenticate( tx , &agent.credential ) ).unwrap().is_none() );
	}

	#[test]
	fn a_deleted_key_is_dead_at_once_and_comes_back_within_the_window() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let made = own_key( &store , &ann , Role::User );
		store.write( |tx| delete( tx , &by( &ann ) , &made.key.id ) ).unwrap();
		assert!( store.read( |tx| authenticate( tx , &made.credential ) ).unwrap().is_none() );
		assert!( store.read( |tx| list_for_user( tx , ann.id ) ).unwrap().is_empty() );
		store.write( |tx| restore( tx , &by( &ann ) , &made.key.id ) ).unwrap();
		assert!( store.read( |tx| authenticate( tx , &made.credential ) ).unwrap().is_some() );
	}

	#[test]
	fn restore_is_refused_in_the_order_the_spec_gives() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let ann = account( &store , "Ann" , Role::User );
		let bob = account( &store , "Bob" , Role::User );
		let made = own_key( &store , &ann , Role::User );
		let message =
			|err: crate::errors::Error| crate::errors::as_refusal( &err ).unwrap().message.clone();
		let err = store.write( |tx| restore( tx , &by( &ann ) , &made.key.id ) ).unwrap_err();
		assert_eq!( message( err ) , "it is not there to restore" );
		store.write( |tx| delete( tx , &by( &ann ) , &made.key.id ) ).unwrap();
		let err = store.write( |tx| restore( tx , &by( &bob ) , &made.key.id ) ).unwrap_err();
		assert_eq!( message( err ) , "only whoever deleted it, or an admin, can put it back" );
		store
			.write( |tx| {
				tx.update::<ApiKey>( API_KEYS , &made.key.id , |key| {
					key.deleted_at = Some( Time::now().plus_seconds( -601 ) );
					Ok( () )
				} )
			} )
			.unwrap();
		let err = store.write( |tx| restore( tx , &by( &ann ) , &made.key.id ) ).unwrap_err();
		assert_eq!( message( err ) , "it was deleted too long ago to put back" );
	}

	#[test]
	fn what_the_owner_deleted_only_the_owner_restores() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let admin = account( &store , "Adam" , Role::Admin );
		let made = own_key( &store , &admin , Role::User );
		store.write( |tx| delete( tx , &by( &owner ) , &made.key.id ) ).unwrap();
		let err = store.write( |tx| restore( tx , &by( &admin ) , &made.key.id ) ).unwrap_err();
		assert_eq!(
			crate::errors::as_refusal( &err ).unwrap().message,
			"the owner deleted it, so only the owner can put it back"
		);
		assert!( store.write( |tx| restore( tx , &by( &owner ) , &made.key.id ) ).is_ok() );
	}

	#[test]
	fn switching_sign_in_off_voids_the_keys_unused_links() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let made = own_key( &store , &ann , Role::User );
		store.write( |tx| set_may_sign_in( tx , &by( &ann ) , &made.key.id , true ) ).unwrap();
		let as_key = By::Account { id: ann.id , key: made.key.id.clone() };
		let prepared = login_tokens::prepare();
		store
			.write( |tx| {
				login_tokens::issue_own(
					tx,
					&as_key,
					Some( &made.key.id ),
					prepared,
					&login_tokens::LinkOptions::once( 3600 ),
				)
			} )
			.unwrap();
		assert!( store.read( |tx| login_tokens::live_for_user( tx , ann.id ) ).unwrap().is_some() );
		store.write( |tx| set_may_sign_in( tx , &by( &ann ) , &made.key.id , false ) ).unwrap();
		assert!( store.read( |tx| login_tokens::live_for_user( tx , ann.id ) ).unwrap().is_none() );
	}

	#[test]
	fn a_key_without_the_right_cannot_make_a_link() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let made = own_key( &store , &ann , Role::User );
		let as_key = By::Account { id: ann.id , key: made.key.id.clone() };
		let prepared = login_tokens::prepare();
		let result = store.write( |tx| {
			login_tokens::issue_own(
				tx,
				&as_key,
				Some( &made.key.id ),
				prepared,
				&login_tokens::LinkOptions::once( 60 ),
			)
		} );
		assert!( result.is_err() );
	}

	#[test]
	fn purge_drops_old_dead_keys_and_deleted_ones_past_the_window() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let old = own_key( &store , &ann , Role::User );
		let gone = own_key( &store , &ann , Role::User );
		let fresh = own_key( &store , &ann , Role::User );
		store
			.write( |tx| {
				tx.update::<ApiKey>( API_KEYS , &old.key.id , |k| {
					k.revoked_at = Some( Time::now().plus_days( -31 ) );
					Ok( () )
				} )?;
				tx.update::<ApiKey>( API_KEYS , &gone.key.id , |k| {
					k.deleted_at = Some( Time::now().plus_seconds( -700 ) );
					Ok( () )
				} )?;
				Ok( () )
			} )
			.unwrap();
		assert_eq!( store.write( purge ).unwrap() , 2 );
		assert!( store.read( |tx| get( tx , &fresh.key.id ) ).unwrap().is_some() );
	}
}
