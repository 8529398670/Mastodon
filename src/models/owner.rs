//! The owner, and who may act on whom (AUTH-25 to AUTH-30, INST-21, INST-26).

use super::login_tokens::{ self , LinkOptions };
use super::{ Kind , Role , User , users };
use crate::db::{ META , Store , Tx , USERS };
use crate::errors::{ Result , code , forbidden , invalid , not_found };
use crate::time::Time;

/// The `meta` key of the owner's id (DATA-22).
const OWNER_KEY: &str = "owner_user_id";

/// Who is making a change.
#[derive( Debug , Clone , PartialEq , Eq )]
pub enum By {
	/// The command line or the control socket (AUTH-30).
	Operator,
	Account {
		id: u64,
		/// The key behind the request: the calling key, or the one whose login
		/// link opened the session (KEY-22). Empty when there is none.
		key: String,
	},
}

impl By {
	/// The account's id, 0 for the operator.
	pub fn id( &self ) -> u64 {
		match self {
			By::Operator => 0,
			By::Account { id , .. } => *id,
		}
	}

	/// The key everything this change makes is stamped with, or empty.
	pub fn key( &self ) -> &str {
		match self {
			By::Operator => "",
			By::Account { key , .. } => key,
		}
	}
}

/// What a change does to the account it acts on. The ladder asks different
/// things of different changes (AUTH-26, AUTH-27, AUTH-30).
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Act {
	Disable,
	Revoke,
	Delete,
	ResetTwoFactor,
	Role,
	/// Reissuing a login link: the one change the portal's control-made
	/// account may make on an instance admin (INST-26).
	ReissueLogin,
	/// Rename, expiry, cancel a link, end a session, a key of the account.
	Other,
}

impl Act {
	/// Changes nobody makes to their own account (AUTH-27).
	fn refused_on_self( self ) -> bool {
		matches!( self , Act::Disable | Act::Revoke | Act::Delete | Act::ResetTwoFactor | Act::Role )
	}
}

/// The owner's id, if there is one.
pub fn owner_id( tx: &Tx ) -> Result<Option<u64>> {
	Ok( tx.get::<u64>( META , OWNER_KEY )?.filter( |id| *id != 0 ) )
}

pub fn set_owner( tx: &Tx , user_id: u64 ) -> Result<()> {
	tx.put( META , OWNER_KEY , &user_id )
}

/// Whether the account is the owner, or this database's owner seat.
pub fn is_owner( tx: &Tx , user: &User ) -> Result<bool> {
	Ok( user.kind == Kind::Owner || owner_id( tx )? == Some( user.id ) )
}

/// Whether this database is an instance: its owner is a seat (INST-21).
pub fn is_instance( tx: &Tx ) -> Result<bool> {
	let Some( id ) = owner_id( tx )? else { return Ok( false ) };
	Ok( users::get( tx , id )?.is_some_and( |owner| owner.kind == Kind::Owner ) )
}

fn protected( act: Act ) -> crate::errors::Refusal {
	let message = match act {
		Act::Role => "the owner is always an admin",
		Act::Delete => "the owner account cannot be deleted",
		_ => {
			"the owner account cannot be deleted, disabled, or have its access revoked -- transfer ownership first (manage transfer-owner)"
		}
	};
	forbidden( code::OWNER_PROTECTED , message )
}

fn required( act: Act ) -> crate::errors::Refusal {
	let message = match act {
		Act::Role => "only the owner can take away an admin's rights",
		_ => "only the owner can do this to an admin account",
	};
	forbidden( code::OWNER_REQUIRED , message )
}

fn refused_on_self( act: Act ) -> crate::errors::Refusal {
	let message = match act {
		Act::Disable => "you cannot disable your own account",
		Act::Revoke => "you cannot revoke your own access",
		Act::Delete => "you cannot delete your own account",
		Act::ResetTwoFactor => "you cannot reset your own two-factor sign-in",
		_ => "you cannot change your own role",
	};
	invalid( message )
}

/// The ladder, read inside the change's own transaction (AUTH-26, INST-26):
///
/// - nobody acts on the owner (or the seat);
/// - only the owner acts on an instance admin, and on an admin only the owner
///   or an instance admin;
/// - an admin acts on users and viewers.
///
/// Nobody disables, revokes, deletes, resets or re-roles themselves (AUTH-27).
/// The operator is held only where AUTH-30 says: it may not delete, disable or
/// re-role the owner.
pub fn guard( tx: &Tx , by: &By , target: &User , act: Act ) -> Result<()> {
	let owner = owner_id( tx )?;
	let target_is_owner = owner == Some( target.id ) || target.kind == Kind::Owner;
	let actor_id = match by {
		By::Operator => {
			if target_is_owner && matches!( act , Act::Disable | Act::Delete | Act::Role ) {
				return Err( protected( act ).into() );
			}
			return Ok( () );
		}
		By::Account { id , .. } => *id,
	};
	if actor_id == target.id {
		return if act.refused_on_self() { Err( refused_on_self( act ).into() ) } else { Ok( () ) };
	}
	if target_is_owner {
		return Err( protected( act ).into() );
	}
	let Some( actor ) = users::get( tx , actor_id )? else {
		return Err( forbidden( code::NOT_ADMIN , "only an admin can do this" ).into() );
	};
	if owner == Some( actor_id ) {
		return Ok( () );
	}
	if actor.role < Role::Admin {
		return Err( forbidden( code::NOT_ADMIN , "only an admin can do this" ).into() );
	}
	// One instance admin never acts on another (INST-26).
	let control_made_service = actor.is_service() && actor.made_by_control;
	if target.role >= Role::InstanceAdmin {
		if act == Act::ReissueLogin && control_made_service && target.role == Role::InstanceAdmin {
			return Ok( () );
		}
		return Err( required( act ).into() );
	}
	if target.role >= Role::Admin {
		return if actor.role >= Role::InstanceAdmin { Ok( () ) } else { Err( required( act ).into() ) };
	}
	Ok( () )
}

/// [`guard`] for a caller holding only the target's id. A missing account is
/// 404 `no such user`. Answers the account.
pub fn guard_id( tx: &Tx , by: &By , user_id: u64 , act: Act ) -> Result<User> {
	let target = users::get( tx , user_id )?.ok_or_else( || not_found( "no such user" ) )?;
	guard( tx , by , &target , act )?;
	Ok( target )
}

/// Passes only the owner (or the operator): the changes only the owner makes.
pub fn require_owner( tx: &Tx , by: &By ) -> Result<()> {
	match by {
		By::Operator => Ok( () ),
		By::Account { id , .. } => {
			if owner_id( tx )? == Some( *id ) {
				Ok( () )
			} else {
				Err( forbidden( code::OWNER_REQUIRED , "only the owner can do this" ).into() )
			}
		}
	}
}

/// Passes the owner, the operator and an instance admin (INST-29).
pub fn require_owner_or_instance_admin( tx: &Tx , by: &By ) -> Result<()> {
	if let By::Account { id , .. } = by
		&& owner_id( tx )? != Some( *id )
	{
		let allowed = users::get( tx , *id )?
			.is_some_and( |user| user.role >= Role::InstanceAdmin && user.is_live() );
		if !allowed {
			return Err( forbidden( code::OWNER_REQUIRED , "only the owner can do this" ).into() );
		}
	}
	Ok( () )
}

/// Gives a database with no owner its lowest-id enabled admin (AUTH-25).
/// Answers the new owner. A service account is never the owner.
pub fn ensure_owner( tx: &Tx ) -> Result<Option<u64>> {
	if let Some( id ) = owner_id( tx )?
		&& users::get( tx , id )?.is_some()
	{
		return Ok( None );
	}
	let chosen = users::list( tx )?.into_iter().find( eligible );
	match chosen {
		Some( user ) => {
			set_owner( tx , user.id )?;
			Ok( Some( user.id ) )
		}
		None => Ok( None ),
	}
}

/// An enabled admin that a person can be: not a service account.
fn eligible( user: &User ) -> bool {
	user.role >= Role::Admin && user.is_live() && !user.is_service()
}

/// Moves ownership to an enabled admin (AUTH-29): only from a shell.
pub fn transfer( tx: &Tx , to: u64 ) -> Result<u64> {
	let from = owner_id( tx )?.ok_or_else( || invalid( "the database has no owner to move" ) )?;
	let target = users::get( tx , to )?.ok_or_else( || not_found( "no such user" ) )?;
	if target.is_service() {
		return Err( forbidden(
			code::SERVICE_ACCOUNT,
			"a service account has API keys only, and is never signed into",
		)
		.into() );
	}
	if target.kind == Kind::Owner || !eligible( &target ) {
		return Err( invalid( "the owner must be an enabled admin" ).into() );
	}
	set_owner( tx , to )?;
	Ok( from )
}

/// An instance's owner seat, made once (INST-21): an admin named `Owner` of kind
/// `owner`, marked as the owner. Answers its id.
pub fn ensure_seat( tx: &Tx ) -> Result<u64> {
	if let Some( id ) = owner_id( tx )? {
		let seat = users::get( tx , id )?;
		return match seat {
			Some( user ) if user.kind == Kind::Owner => Ok( id ),
			_ => Err( invalid( "this database's owner is not an owner seat" ).into() ),
		};
	}
	let seat = User {
		id: tx.next_id( USERS )?,
		display_name: "Owner".into(),
		role: Role::Admin,
		kind: Kind::Owner,
		created_at: Some( Time::now() ),
		..User::default()
	};
	tx.put( USERS , seat.id , &seat )?;
	set_owner( tx , seat.id )?;
	Ok( seat.id )
}

/// What the first run made (AUTH-20).
#[derive( Debug , Clone )]
pub struct FirstRun {
	pub user: User,
	/// The login credential, to be printed once as `/login/<credential>`.
	pub credential: String,
}

/// Makes the first admin, who becomes owner, and a one-use login link for it,
/// when no enabled admin exists. `None` when one does: it never fires again.
pub fn first_run(
	store: &Store,
	display_name: &str,
	link_ttl_seconds: i64,
) -> Result<Option<FirstRun>> {
	if store.read( |tx| has_admin( tx ) )? {
		return Ok( None );
	}
	let prepared = login_tokens::prepare();
	store.write( |tx| {
		if has_admin( tx )? {
			return Ok( None );
		}
		let user = users::create(
			tx,
			&By::Operator,
			users::NewUser {
				display_name: display_name.to_string(),
				role: Role::Admin,
				expires_at: None,
			},
		)?;
		if owner_id( tx )?.is_none() {
			set_owner( tx , user.id )?;
		}
		let options = LinkOptions::once( link_ttl_seconds );
		let issued = login_tokens::issue( tx , &user , prepared , &options , &Default::default() )?;
		Ok( Some( FirstRun { user , credential: issued.credential } ) )
	} )
}

fn has_admin( tx: &Tx ) -> Result<bool> {
	Ok( users::list( tx )?
		.iter()
		.any( |user| eligible( user ) || ( user.kind == Kind::Owner && user.is_live() ) ) )
}
