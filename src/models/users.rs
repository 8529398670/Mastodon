//! Accounts.

use std::collections::BTreeMap;

use serde::{ Deserialize , Serialize };
use serde_json::Value;

use super::credentials::{ self , Ended };
use super::owner::{ self , Act };
use super::{ By , Role , api_keys , login_tokens , sessions , view_links };
use crate::db::{ MIRROR_LINKS , MIRRORS , Tx , USERS };
use crate::errors::{ Result , code , conflict , forbidden , invalid , invalid_field , not_found };
use crate::time::Time;

/// What an account stands for. Empty in an old record means a person.
#[derive( Debug , Clone , Copy , PartialEq , Eq , Default , Serialize , Deserialize )]
#[serde( rename_all = "snake_case" )]
pub enum Kind {
	#[default]
	Person,
	/// Acts only through keys and is never signed into (KEY-27).
	Service,
	/// The owner's seat inside an instance (INST-21).
	Owner,
}

/// One account, as it is stored.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct User {
	pub id: u64,
	pub display_name: String,
	pub role: Role,
	pub created_at: Option<Time>,
	pub disabled_at: Option<Time>,
	/// Past this the account counts as disabled (AUTH-23).
	pub expires_at: Option<Time>,
	pub kind: Kind,
	/// This service account may make login links for the owner (KEY-29).
	pub signs_in_owner: bool,
	/// A control key made this service account (KEY-38).
	pub made_by_control: bool,
	pub pin_hash: String,
	pub username: String,
	pub password_hash: String,
	/// The owner blocked this account's password (AUTH-45).
	pub password_blocked: bool,
	/// Sealed with the `totp` subkey. Two-factor is on while it is not empty.
	pub totp_secret: String,
	pub totp_pending: String,
	pub totp_last_step: i64,
	pub recovery_hashes: Vec<String>,
	pub shortcuts: BTreeMap<String , String>,
	pub themes: Vec<Value>,
	pub themes_builtins: i32,
	pub theme_id: String,
}

impl User {
	/// Whether the account works now: neither disabled nor expired.
	pub fn is_live( &self ) -> bool {
		self.disabled_at.is_none() && self.expires_at.is_none_or( |at| !at.is_past() )
	}

	pub fn is_service( &self ) -> bool {
		self.kind == Kind::Service
	}
}

/// The longest display name, in characters (AUTH-33).
pub const NAME_MAX_CHARS: usize = 80;

pub fn get( tx: &Tx , id: u64 ) -> Result<Option<User>> {
	tx.get( USERS , id )
}

/// The account, or 404 `no such user`.
pub fn require( tx: &Tx , id: u64 ) -> Result<User> {
	get( tx , id )?.ok_or_else( || not_found( "no such user" ).into() )
}

/// Every account, by id.
pub fn list( tx: &Tx ) -> Result<Vec<User>> {
	tx.list( USERS )
}

/// A display name, trimmed: 1 to 80 characters.
pub fn clean_name( text: &str ) -> Result<String> {
	let name = text.trim();
	if name.is_empty() || name.chars().count() > NAME_MAX_CHARS {
		return Err( invalid_field(
			"display_name",
			format!( "name must be 1 to {NAME_MAX_CHARS} characters" ),
		)
		.into() );
	}
	Ok( name.to_string() )
}

fn service_refusal() -> crate::errors::Refusal {
	forbidden(
		code::SERVICE_ACCOUNT,
		"a service account has API keys only, and is never signed into",
	)
}

fn must_be_future( expires_at: Option<Time> ) -> Result<()> {
	if expires_at.is_some_and( Time::is_past ) {
		return Err( invalid( "expires_at must be in the future" ).into() );
	}
	Ok( () )
}

/// What an account is made with.
#[derive( Debug , Clone )]
pub struct NewUser {
	pub display_name: String,
	pub role: Role,
	pub expires_at: Option<Time>,
}

/// What a change did, for the activity entry the caller writes: the account
/// before and after, and what the change ended.
#[derive( Debug , Clone )]
pub struct Change {
	pub before: User,
	pub after: User,
	pub ended: Ended,
}

/// Makes an account. An admin may make another admin (AUTH-27); `instance_admin`
/// is made only by the owner, and only inside an instance (INST-26).
pub fn create( tx: &Tx , by: &By , new: NewUser ) -> Result<User> {
	let name = clean_name( &new.display_name )?;
	if !new.role.is_known() {
		return Err( invalid_field( "role" , "role must be admin, user or viewer" ).into() );
	}
	must_be_future( new.expires_at )?;
	if let By::Account { id , .. } = by {
		let actor = require( tx , *id )?;
		if actor.role < Role::Admin {
			return Err( forbidden( code::NOT_ADMIN , "only an admin can do this" ).into() );
		}
	}
	if new.role == Role::InstanceAdmin {
		if !owner::is_instance( tx )? {
			return Err( invalid_field( "role" , "role must be admin, user or viewer" ).into() );
		}
		owner::require_owner( tx , by ).map_err( |_| {
			forbidden( code::OWNER_REQUIRED , "only the owner can make an instance admin" )
		} )?;
	}
	let user = User {
		id: tx.next_id( USERS )?,
		display_name: name,
		role: new.role,
		created_at: Some( Time::now() ),
		expires_at: new.expires_at,
		..User::default()
	};
	tx.put( USERS , user.id , &user )?;
	Ok( user )
}

/// Makes a service account (KEY-27, KEY-28): always admin, never the owner,
/// made by the owner. `made_by_control` marks the account a control key makes
/// inside an instance (KEY-38).
pub fn create_service( tx: &Tx , by: &By , name: &str , made_by_control: bool ) -> Result<User> {
	owner::require_owner( tx , by )?;
	let user = User {
		id: tx.next_id( USERS )?,
		display_name: clean_name( name )?,
		role: Role::Admin,
		kind: Kind::Service,
		created_at: Some( Time::now() ),
		made_by_control,
		signs_in_owner: made_by_control,
		..User::default()
	};
	tx.put( USERS , user.id , &user )?;
	Ok( user )
}

/// Lets a service account make login links for the owner, or stops it
/// (KEY-28). Only the owner.
pub fn set_signs_in_owner( tx: &Tx , by: &By , service_id: u64 , on: bool ) -> Result<User> {
	owner::require_owner( tx , by )?;
	let user = require( tx , service_id )?;
	if !user.is_service() {
		return Err( invalid( "not a service account" ).into() );
	}
	let updated = tx.update::<User>( USERS , service_id , |user| {
		user.signs_in_owner = on;
		Ok( () )
	} )?;
	updated.ok_or_else( || not_found( "no such user" ).into() )
}

/// Changes a display name (AUTH-26): your own, or one the ladder lets you.
pub fn rename( tx: &Tx , by: &By , user_id: u64 , name: &str ) -> Result<Change> {
	let before = owner::guard_id( tx , by , user_id , Act::Other )?;
	let name = clean_name( name )?;
	let after = tx
		.update::<User>( USERS , user_id , |user| {
			user.display_name = name;
			Ok( () )
		} )?
		.ok_or_else( || not_found( "no such user" ) )?;
	Ok( Change { before , after , ended: Ended::default() } )
}

/// Sets when an account stops working, `None` for never (AUTH-23). The time
/// must be in the future: ending an account now is disabling it. Not the owner's,
/// not your own.
pub fn set_expiry( tx: &Tx , by: &By , user_id: u64 , expires_at: Option<Time> ) -> Result<Change> {
	must_be_future( expires_at )?;
	let target = require( tx , user_id )?;
	if owner::is_owner( tx , &target )? {
		return Err( forbidden( code::OWNER_PROTECTED , "the owner account never expires" ).into() );
	}
	if by.id() != 0 && by.id() == user_id {
		return Err( invalid( "you cannot change when your own account expires" ).into() );
	}
	let before = owner::guard_id( tx , by , user_id , Act::Other )?;
	let after = tx
		.update::<User>( USERS , user_id , |user| {
			user.expires_at = expires_at;
			Ok( () )
		} )?
		.ok_or_else( || not_found( "no such user" ) )?;
	Ok( Change { before , after , ended: Ended::default() } )
}

/// What disabling or revoking ends for an account, in this transaction.
fn end_access( tx: &Tx , user_id: u64 ) -> Result<Ended> {
	let mut ended = Ended {
		login_links: login_tokens::delete_for_user( tx , user_id )?,
		sessions: sessions::end_all_for_user( tx , user_id )?,
		..Ended::default()
	};
	ended.challenges += super::two_factor::delete_challenges_of( tx , user_id )?;
	ended += credentials::void_made_by_keys_of( tx , user_id )?;
	Ok( ended )
}

/// Disables or enables an account (AUTH-21, AUTH-26). Disabling deletes its
/// link and its sessions and voids what its keys made; the keys themselves
/// are refused while it is disabled. Not your own, not the owner's.
pub fn set_disabled( tx: &Tx , by: &By , user_id: u64 , disabled: bool ) -> Result<Change> {
	let before = owner::guard_id( tx , by , user_id , Act::Disable )?;
	let mut ended = Ended::default();
	if disabled && before.disabled_at.is_none() {
		ended = end_access( tx , user_id )?;
	}
	let after = tx
		.update::<User>( USERS , user_id , |user| {
			if disabled {
				user.disabled_at.get_or_insert_with( Time::now );
			} else {
				user.disabled_at = None;
			}
			Ok( () )
		} )?
		.ok_or_else( || not_found( "no such user" ) )?;
	Ok( Change { before , after , ended } )
}

/// Changes an account's role (AUTH-26, AUTH-27, AUTH-28, INST-27). Becoming
/// admin ends its sessions and live link; losing admin voids what its keys
/// made. Not your own, not the owner's; a service account stays admin.
pub fn set_role( tx: &Tx , by: &By , user_id: u64 , role: Role ) -> Result<Change> {
	let before = owner::guard_id( tx , by , user_id , Act::Role )?;
	if before.is_service() {
		return Err( service_refusal().into() );
	}
	if !role.is_known() {
		return Err( invalid_field( "role" , "role must be admin, user or viewer" ).into() );
	}
	if role == Role::InstanceAdmin {
		if !owner::is_instance( tx )? {
			return Err( invalid( "instance_admin exists only inside an instance" ).into() );
		}
		owner::require_owner( tx , by )?;
	}
	if before.role == Role::InstanceAdmin || role == Role::InstanceAdmin {
		owner::require_owner( tx , by )?;
	}
	let mut ended = Ended::default();
	if before.role < Role::Admin && role >= Role::Admin {
		ended.login_links = login_tokens::delete_for_user( tx , user_id )?;
		ended.sessions = sessions::end_all_for_user( tx , user_id )?;
	} else if before.role >= Role::Admin && role < Role::Admin {
		ended = credentials::void_made_by_keys_of( tx , user_id )?;
	}
	let after = tx
		.update::<User>( USERS , user_id , |user| {
			user.role = role;
			Ok( () )
		} )?
		.ok_or_else( || not_found( "no such user" ) )?;
	Ok( Change { before , after , ended } )
}

/// Revoke access (AUTH-21): the link, the sessions, the challenges and the view
/// links end, the keys are revoked, the password is removed, and what the keys
/// made is voided. The account stays and stays enabled; two-factor is left
/// alone (AUTH-52). The operator may do this to the owner (AUTH-30).
pub fn revoke_access( tx: &Tx , by: &By , user_id: u64 ) -> Result<Change> {
	let before = owner::guard_id( tx , by , user_id , Act::Revoke )?;
	let mut ended = end_access( tx , user_id )?;
	ended.api_keys += api_keys::revoke_all_of( tx , user_id )?;
	ended.view_links += view_links::revoke_all_of( tx , user_id )?;
	#[allow( unused_mut )]
	let mut passwords = 0;
	let after = tx
		.update::<User>( USERS , user_id , |user| {
			passwords = super::passwords::remove_from( user );
			Ok( () )
		} )?
		.ok_or_else( || not_found( "no such user" ) )?;
	ended.passwords = passwords;
	Ok( Change { before , after , ended } )
}

/// Deletes an account (AUTH-21, AUTH-24): its links, sessions, challenges, view
/// links and key rows go with it, and what its keys made is voided. App records
/// are the app's to remove in the same transaction. Mirrors it was on are
/// deleted, leaving their copies (AUTH-76). Never your own, never the owner's,
/// not even by the operator.
pub fn delete( tx: &Tx , by: &By , user_id: u64 ) -> Result<Change> {
	let before = owner::guard_id( tx , by , user_id , Act::Delete )?;
	let mut ended = end_access( tx , user_id )?;
	ended.view_links += view_links::delete_all_of( tx , user_id )?;
	ended.api_keys += api_keys::delete_all_of( tx , user_id )?;
	delete_mirrors_of( tx , user_id )?;
	super::social::accounts::user_deleted( tx , user_id )?;
	tx.delete( USERS , user_id )?;
	Ok( Change { after: before.clone() , before , ended } )
}

/// Deletes the mirrors an account is on, with their links. Their records belong
/// to the mirror module; here they are read as plain objects.
fn delete_mirrors_of( tx: &Tx , user_id: u64 ) -> Result<()> {
	let ours = |side: &str , row: &Value| row.get( side ).and_then( Value::as_u64 ) == Some( user_id );
	for ( key , row ) in tx.entries::<Value>( MIRRORS )? {
		if ours( "from_user_id" , &row ) || ours( "to_user_id" , &row ) {
			tx.delete( MIRRORS , key.as_slice() )?;
			if let Some( id ) = row.get( "id" ).and_then( Value::as_u64 ) {
				let prefix = format!( "{id:020}|" );
				for ( link_key , _ ) in tx.entries_from::<Value>( MIRROR_LINKS , prefix.as_bytes() )? {
					tx.delete( MIRROR_LINKS , link_key.as_slice() )?;
				}
			}
		}
	}
	Ok( () )
}

/// An account that stopped working at its end (DATA-20).
#[derive( Debug , Clone )]
pub struct Expired {
	pub change: Change,
}

/// The first step of purge: disables every account past its `expires_at` and
/// revokes its access, as an admin would (AUTH-23). The owner never expires.
pub fn expire_due( tx: &Tx ) -> Result<Vec<Expired>> {
	let mut done = Vec::new();
	for user in list( tx )? {
		let due = user.disabled_at.is_none() && user.expires_at.is_some_and( Time::is_past );
		if !due || owner::is_owner( tx , &user )? {
			continue;
		}
		let mut ended = end_access( tx , user.id )?;
		ended.api_keys += api_keys::revoke_all_of( tx , user.id )?;
		ended.view_links += view_links::revoke_all_of( tx , user.id )?;
		let after = tx
			.update::<User>( USERS , user.id , |account| {
				account.disabled_at = Some( Time::now() );
				ended.passwords = super::passwords::remove_from( account );
				Ok( () )
			} )?
			.ok_or_else( || not_found( "no such user" ) )?;
		done.push( Expired { change: Change { before: user , after , ended } } );
	}
	Ok( done )
}

/// A conflict for the things a service account or the seat does not hold.
pub fn not_for_service() -> crate::errors::Refusal {
	conflict( "a service account has API keys only, and is never signed into" )
		.code( code::SERVICE_ACCOUNT )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::credentials::test_support::{ account , by , make_owner , policy , store };
	use crate::models::sessions::SignIn;

	fn refusal_code( err: &crate::errors::Error ) -> Option<&'static str> {
		crate::errors::as_refusal( err ).and_then( |r| r.sent_code() )
	}

	fn signed_in( store: &crate::db::Store , user: &User ) -> sessions::Created {
		store
			.write( |tx| {
				match sessions::sign_in( tx , &policy() , user , &credentials::Marks::default() , None )?
				{
					SignIn::Session( created ) => Ok( created ),
					#[allow( unreachable_patterns )]
					_ => panic!( "challenge" ),
				}
			} )
			.unwrap()
	}

	fn setup() -> ( tempfile::TempDir , crate::db::Store , User , User , User ) {
		let ( folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let admin = account( &store , "Adam" , Role::Admin );
		let user = account( &store , "Ann" , Role::User );
		( folder , store , owner , admin , user )
	}

	#[test]
	fn names_are_trimmed_and_limited() {
		assert_eq!( clean_name( "  Ann " ).unwrap() , "Ann" );
		assert!( clean_name( "   " ).is_err() );
		assert!( clean_name( &"x".repeat( 81 ) ).is_err() );
		assert!( clean_name( &"x".repeat( 80 ) ).is_ok() );
	}

	#[test]
	fn ids_grow_and_are_never_reused() {
		let ( _folder , store , _owner , _admin , user ) = setup();
		store.write( |tx| delete( tx , &By::Operator , user.id ) ).unwrap();
		let next = account( &store , "Next" , Role::User );
		assert!( next.id > user.id );
	}

	#[test]
	fn disabling_ends_sessions_and_links_and_keeps_the_keys_refused() {
		let ( _folder , store , _owner , admin , user ) = setup();
		let created = signed_in( &store , &user );
		let prepared = login_tokens::prepare();
		store
			.write( |tx| {
				login_tokens::reissue(
					tx,
					&by( &admin ),
					user.id,
					prepared,
					&login_tokens::LinkOptions::once( 60 ),
				)
			} )
			.unwrap();
		let key = store
			.write( |tx| {
				api_keys::create_own(
					tx,
					&by( &user ),
					100,
					api_keys::NewKey {
						name: "k".into(),
						role: Role::User,
						lifetime: api_keys::Lifetime::Never,
					},
				)
			} )
			.unwrap();
		let change = store.write( |tx| set_disabled( tx , &by( &admin ) , user.id , true ) ).unwrap();
		assert_eq!( ( change.ended.sessions , change.ended.login_links ) , ( 1 , 1 ) );
		assert!( matches!(
			store.read( |tx| sessions::lookup( tx , &created.credential ) ).unwrap(),
			sessions::Lookup::Dead
		) );
		assert!( store.read( |tx| api_keys::authenticate( tx , &key.credential ) ).unwrap().is_none() );
		store.write( |tx| set_disabled( tx , &by( &admin ) , user.id , false ) ).unwrap();
		assert!( store.read( |tx| api_keys::authenticate( tx , &key.credential ) ).unwrap().is_some() );
	}

	#[test]
	fn nobody_disables_revokes_deletes_or_re_roles_themselves() {
		let ( _folder , store , _owner , admin , _user ) = setup();
		let me = by( &admin );
		for result in [
			store.write( |tx| set_disabled( tx , &me , admin.id , true ) ).map( |_| () ),
			store.write( |tx| revoke_access( tx , &me , admin.id ) ).map( |_| () ),
			store.write( |tx| delete( tx , &me , admin.id ) ).map( |_| () ),
			store.write( |tx| set_role( tx , &me , admin.id , Role::User ) ).map( |_| () ),
		] {
			let err = result.unwrap_err();
			assert_eq!( crate::errors::as_refusal( &err ).unwrap().status , 400 );
		}
	}

	#[test]
	fn nobody_acts_on_the_owner_and_only_the_owner_acts_on_admins() {
		let ( _folder , store , owner , admin , user ) = setup();
		let err = store.write( |tx| set_disabled( tx , &by( &admin ) , owner.id , true ) ).unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "owner_protected" ) );
		let err = store.write( |tx| rename( tx , &by( &user ) , admin.id , "x" ) ).unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "not_admin" ) );
		let other = account( &store , "Bea" , Role::Admin );
		let err = store.write( |tx| rename( tx , &by( &admin ) , other.id , "x" ) ).unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "owner_required" ) );
		assert!( store.write( |tx| rename( tx , &by( &owner ) , other.id , "Bee" ) ).is_ok() );
		assert!( store.write( |tx| rename( tx , &by( &admin ) , user.id , "Anna" ) ).is_ok() );
	}

	#[test]
	fn the_operator_may_revoke_the_owner_but_not_delete_or_disable_it() {
		let ( _folder , store , owner , _admin , _user ) = setup();
		assert!( store.write( |tx| revoke_access( tx , &By::Operator , owner.id ) ).is_ok() );
		for result in [
			store.write( |tx| delete( tx , &By::Operator , owner.id ) ).map( |_| () ),
			store.write( |tx| set_disabled( tx , &By::Operator , owner.id , true ) ).map( |_| () ),
		] {
			assert_eq!( refusal_code( &result.unwrap_err() ) , Some( "owner_protected" ) );
		}
	}

	#[test]
	fn becoming_admin_ends_sessions_and_the_live_link() {
		let ( _folder , store , owner , _admin , user ) = setup();
		let created = signed_in( &store , &user );
		let change = store.write( |tx| set_role( tx , &by( &owner ) , user.id , Role::Admin ) ).unwrap();
		assert_eq!( change.ended.sessions , 1 );
		assert!( matches!(
			store.read( |tx| sessions::lookup( tx , &created.credential ) ).unwrap(),
			sessions::Lookup::Dead
		) );
	}

	#[test]
	fn losing_admin_ends_nothing_but_voids_what_keys_made() {
		let ( _folder , store , owner , admin , _user ) = setup();
		let created = signed_in( &store , &admin );
		let change = store.write( |tx| set_role( tx , &by( &owner ) , admin.id , Role::User ) ).unwrap();
		assert_eq!( change.ended.sessions , 0 );
		assert!( matches!(
			store.read( |tx| sessions::lookup( tx , &created.credential ) ).unwrap(),
			sessions::Lookup::Live( _ )
		) );
	}

	#[test]
	fn instance_admin_exists_only_inside_an_instance() {
		let ( _folder , store , owner , _admin , user ) = setup();
		let err =
			store.write( |tx| set_role( tx , &by( &owner ) , user.id , Role::InstanceAdmin ) ).unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().status , 400 );
	}

	#[test]
	fn in_an_instance_only_the_seat_makes_and_acts_on_instance_admins() {
		let ( _folder , store ) = store();
		let seat = store.write( owner::ensure_seat ).unwrap();
		let seat = store.read( |tx| require( tx , seat ) ).unwrap();
		let ia = store
			.write( |tx| {
				create(
					tx,
					&by( &seat ),
					NewUser {
						display_name: "IA".into(),
						role: Role::InstanceAdmin,
						expires_at: None,
					},
				)
			} )
			.unwrap();
		let ia2 = store
			.write( |tx| {
				create(
					tx,
					&by( &seat ),
					NewUser {
						display_name: "IA2".into(),
						role: Role::InstanceAdmin,
						expires_at: None,
					},
				)
			} )
			.unwrap();
		let admin = store
			.write( |tx| {
				create(
					tx,
					&by( &ia ),
					NewUser { display_name: "A".into() , role: Role::Admin , expires_at: None },
				)
			} )
			.unwrap();
		let err = store.write( |tx| rename( tx , &by( &ia ) , ia2.id , "x" ) ).unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "owner_required" ) );
		assert!( store.write( |tx| rename( tx , &by( &ia ) , admin.id , "Alf" ) ).is_ok() );
		let err = store.write( |tx| rename( tx , &by( &admin ) , ia.id , "x" ) ).unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "owner_required" ) );
		let err = store.write( |tx| rename( tx , &by( &ia ) , seat.id , "x" ) ).unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "owner_protected" ) );
		let err = store
			.write( |tx| {
				create(
					tx,
					&by( &ia ),
					NewUser {
						display_name: "IA3".into(),
						role: Role::InstanceAdmin,
						expires_at: None,
					},
				)
			} )
			.unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "owner_required" ) );
	}

	#[test]
	fn a_service_account_keeps_its_admin_role() {
		let ( _folder , store , owner , _admin , _user ) = setup();
		let service = store.write( |tx| create_service( tx , &by( &owner ) , "Portal" , false ) ).unwrap();
		let err = store.write( |tx| set_role( tx , &by( &owner ) , service.id , Role::User ) ).unwrap_err();
		assert_eq!( refusal_code( &err ) , Some( "service_account" ) );
	}

	#[test]
	fn revoke_access_revokes_keys_and_removes_the_password_but_keeps_the_account() {
		let ( _folder , store , _owner , admin , user ) = setup();
		let key = store
			.write( |tx| {
				api_keys::create_own(
					tx,
					&by( &user ),
					100,
					api_keys::NewKey {
						name: "k".into(),
						role: Role::User,
						lifetime: api_keys::Lifetime::Never,
					},
				)
			} )
			.unwrap();
		store
			.write( |tx| {
				tx.update::<User>( USERS , user.id , |u| {
					u.password_hash = "x".into();
					u.username = "ann".into();
					Ok( () )
				} )
			} )
			.unwrap();
		let change = store.write( |tx| revoke_access( tx , &by( &admin ) , user.id ) ).unwrap();
		assert_eq!( change.ended.api_keys , 1 );
		assert!( change.after.is_live() );
		assert_eq!( change.ended.passwords , 1 );
		assert!( change.after.password_hash.is_empty() );
		assert!( store.read( |tx| api_keys::authenticate( tx , &key.credential ) ).unwrap().is_none() );
	}

	#[test]
	fn deleting_removes_the_account_its_sessions_and_its_key_rows() {
		let ( _folder , store , _owner , admin , user ) = setup();
		let created = signed_in( &store , &user );
		let key = store
			.write( |tx| {
				api_keys::create_own(
					tx,
					&by( &user ),
					100,
					api_keys::NewKey {
						name: "k".into(),
						role: Role::User,
						lifetime: api_keys::Lifetime::Never,
					},
				)
			} )
			.unwrap();
		store.write( |tx| delete( tx , &by( &admin ) , user.id ) ).unwrap();
		assert!( store.read( |tx| get( tx , user.id ) ).unwrap().is_none() );
		assert!( store.read( |tx| sessions::get( tx , &created.session.id ) ).unwrap().is_none() );
		assert!( store.read( |tx| api_keys::get_any( tx , &key.key.id ) ).unwrap().is_none() );
	}

	#[test]
	fn revoking_what_a_key_made_ends_the_session_its_link_opened() {
		let ( _folder , store , _owner , _admin , user ) = setup();
		let key = store
			.write( |tx| {
				api_keys::create_own(
					tx,
					&by( &user ),
					100,
					api_keys::NewKey {
						name: "k".into(),
						role: Role::User,
						lifetime: api_keys::Lifetime::Never,
					},
				)
			} )
			.unwrap();
		store.write( |tx| api_keys::set_may_sign_in( tx , &by( &user ) , &key.key.id , true ) ).unwrap();
		let as_key = By::Account { id: user.id , key: key.key.id.clone() };
		let prepared = login_tokens::prepare();
		let issued = store
			.write( |tx| {
				login_tokens::issue_own(
					tx,
					&as_key,
					Some( &key.key.id ),
					prepared,
					&login_tokens::LinkOptions::once( 60 ),
				)
			} )
			.unwrap();
		let redeemed = login_tokens::redeem( &store , &policy() , &issued.credential , None ).unwrap();
		let SignIn::Session( session ) = redeemed.sign_in else { panic!( "challenge" ) };
		assert!( matches!(
			store.read( |tx| sessions::lookup( tx , &session.credential ) ).unwrap(),
			sessions::Lookup::Live( _ )
		) );
		store.write( |tx| api_keys::revoke( tx , &by( &user ) , &key.key.id ) ).unwrap();
		assert!( matches!(
			store.read( |tx| sessions::lookup( tx , &session.credential ) ).unwrap(),
			sessions::Lookup::Dead
		) );
		assert!( store.read( |tx| sessions::get( tx , &session.session.id ) ).unwrap().is_none() );
	}

	#[test]
	fn expiry_must_be_future_and_not_your_own() {
		let ( _folder , store , owner , admin , user ) = setup();
		let soon = Time::now().plus_days( 1 );
		assert!( store.write( |tx| set_expiry( tx , &by( &admin ) , user.id , Some( soon ) ) ).is_ok() );
		assert!(
			store
				.write( |tx| set_expiry( tx , &by( &admin ) , user.id , Some( Time::now().plus_days( -1 ) ) ) )
				.is_err()
		);
		assert!( store.write( |tx| set_expiry( tx , &by( &user ) , user.id , None ) ).is_err() );
		assert_eq!(
			refusal_code(
				&store.write( |tx| set_expiry( tx , &by( &admin ) , owner.id , Some( soon ) ) ).unwrap_err()
			),
			Some( "owner_protected" )
		);
	}

	#[test]
	fn purge_disables_expired_accounts_and_revokes_their_access() {
		let ( _folder , store , _owner , _admin , user ) = setup();
		let created = signed_in( &store , &user );
		store
			.write( |tx| {
				tx.update::<User>( USERS , user.id , |u| {
					u.expires_at = Some( Time::now().plus_seconds( -5 ) );
					Ok( () )
				} )
			} )
			.unwrap();
		let expired = store.write( expire_due ).unwrap();
		assert_eq!( expired.len() , 1 );
		assert!( expired[ 0 ].change.after.disabled_at.is_some() );
		assert!( store.read( |tx| sessions::get( tx , &created.session.id ) ).unwrap().is_none() );
		assert!( store.write( expire_due ).unwrap().is_empty() );
	}

	#[test]
	fn the_first_run_makes_an_owner_once() {
		let ( _folder , store ) = store();
		let made = owner::first_run( &store , "Owner" , 1800 ).unwrap().expect( "first run" );
		assert_eq!( made.user.role , Role::Admin );
		assert_eq!( store.read( |tx| owner::owner_id( tx ) ).unwrap() , Some( made.user.id ) );
		assert!( owner::first_run( &store , "Owner" , 1800 ).unwrap().is_none() );
		let redeemed = login_tokens::redeem( &store , &policy() , &made.credential , None ).unwrap();
		assert_eq!( redeemed.user.id , made.user.id );
	}

	#[test]
	fn a_database_with_no_owner_gets_its_lowest_enabled_admin() {
		let ( _folder , store ) = store();
		account( &store , "Ann" , Role::User );
		let first = account( &store , "Adam" , Role::Admin );
		account( &store , "Bea" , Role::Admin );
		assert_eq!( store.write( owner::ensure_owner ).unwrap() , Some( first.id ) );
		assert_eq!( store.write( owner::ensure_owner ).unwrap() , None );
	}

	#[test]
	fn ownership_moves_only_to_an_enabled_admin() {
		let ( _folder , store , owner , admin , user ) = setup();
		assert!( store.write( |tx| owner::transfer( tx , user.id ) ).is_err() );
		assert_eq!( store.write( |tx| owner::transfer( tx , admin.id ) ).unwrap() , owner.id );
	}
}
