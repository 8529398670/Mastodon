//! Delete that can be undone for a while (DATA-14 to DATA-17), for the
//! records that carry `deleted_at` and `deleted_by`.

use super::{ By , Role };
use crate::db::Tx;
use crate::errors::{ Result , code , conflict , forbidden , not_found };
use crate::models::owner;
use crate::time::Time;

/// How long after a delete a restore is still allowed (`RestoreWindow`).
pub const RESTORE_WINDOW_SECONDS: i64 = 10 * 60;

/// A record with the two soft-delete fields.
pub trait SoftDelete {
	fn deleted_at( &self ) -> Option<Time>;
	fn deleted_by( &self ) -> u64;
	fn set_deleted( &mut self , at: Option<Time> , by: u64 );

	fn is_deleted( &self ) -> bool {
		self.deleted_at().is_some()
	}
}

/// Marks a row deleted. A row already marked keeps its first mark, and the
/// answer is false.
pub fn mark_deleted( row: &mut impl SoftDelete , by: u64 ) -> bool {
	if row.is_deleted() {
		return false;
	}
	row.set_deleted( Some( Time::now() ) , by );
	true
}

/// Clears the mark.
pub fn unmark_deleted( row: &mut impl SoftDelete ) {
	row.set_deleted( None , 0 );
}

/// Whether purge may remove the row: deleted past the restore window.
pub fn deleted_long_ago( row: &impl SoftDelete ) -> bool {
	row.deleted_at().is_some_and( |at| Time::now().seconds_since( at ) > RESTORE_WINDOW_SECONDS )
}

/// The refusals of a restore, in the order DATA-16 gives them.
pub fn check_restore( tx: &Tx , row: &impl SoftDelete , by: &By ) -> Result<()> {
	let Some( deleted_at ) = row.deleted_at() else {
		return Err( not_found( "it is not there to restore" ).into() );
	};
	let owner_id = owner::owner_id( tx )?;
	let actor_is_owner = match by {
		By::Operator => true,
		By::Account { id , .. } => owner_id == Some( *id ),
	};
	let actor_is_admin = match by {
		By::Operator => true,
		By::Account { id , .. } => {
			super::users::get( tx , *id )?.is_some_and( |user| user.role >= Role::Admin )
		}
	};
	if by.id() != row.deleted_by() && !actor_is_admin {
		return Err( forbidden(
			code::FORBIDDEN,
			"only whoever deleted it, or an admin, can put it back",
		)
		.into() );
	}
	if owner_id == Some( row.deleted_by() ) && !actor_is_owner {
		return Err( forbidden(
			code::OWNER_REQUIRED,
			"the owner deleted it, so only the owner can put it back",
		)
		.into() );
	}
	if Time::now().seconds_since( deleted_at ) > RESTORE_WINDOW_SECONDS {
		return Err( conflict( "it was deleted too long ago to put back" ).into() );
	}
	Ok( () )
}
