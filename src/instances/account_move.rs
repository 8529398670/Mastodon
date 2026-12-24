//! Moving an account from one instance to another (spec 03 AUTH-79 to AUTH-89,
//! spec 14 INST-42 to INST-46).
//!
//! The move is three steps that can each be told apart: plan (every refusal
//! that can be known before anything is written), import (the export of the
//! source piped into the import of the target, one transaction there), and
//! finish (the source account removed in a transaction of its own). A move that
//! stops after the import leaves the account in both instances, which the reply
//! says (`source_deleted: false`); running the move again, with the receiving
//! account as `into_user_id`, merges into it and finishes.

use crate::app::App;
use crate::db::{ Store , USERS };
use crate::errors::{ Result , code , conflict , invalid_field , not_found };
use crate::instances::Scope;
use crate::instances::operations::open_active;
use crate::models::transfer::{ self , NewAccount , Receiver };
use crate::models::user_data::{ self , ImportedPart , NotCopied , OnNameClash , Places };
use crate::models::{ By , Kind , User };

/// What to move.
#[derive( Debug , Clone )]
pub struct MoveRequest {
	pub iid: String,
	pub user_id: u64,
	pub to_iid: String,
	/// An account of the target to merge into. `None` makes one (INST-43).
	pub into_user_id: Option<u64>,
	/// Leave the source account where it is (INST-44).
	pub keep_source: bool,
	/// Run everything and keep nothing (INST-45).
	pub dry_run: bool,
	/// `suffix`, `merge` or `skip`; `None` is `suffix`.
	pub on_name_clash: Option<String>,
}

/// What a move did.
#[derive( Debug , Clone )]
pub struct MoveReply {
	pub created: bool,
	pub dry_run: bool,
	pub not_transferred: Vec<NotCopied>,
	pub parts: Vec<ImportedPart>,
	pub source_deleted: bool,
	/// The receiving account: 0 on a dry run that would have made it.
	pub user_id: u64,
}

/// Everything known before the first write.
struct Plan {
	source: Scope,
	target: Scope,
	user: User,
	receiver: Receiver,
	room: Option<u64>,
	on_name_clash: OnNameClash,
}

/// Moves the account. Refusals come in a fixed order (INST-44): an unknown
/// instance or account 404, the same instance or a wrong `on_name_clash` 400, a
/// status that cannot be worked in (503, 410, 409), a seat then a service
/// account 409, a full target 409, a username the target has 409, a target out
/// of storage 413.
pub fn move_account( app: &App , request: &MoveRequest ) -> Result<MoveReply> {
	let plan = plan( app , request )?;
	let imported = import( app , request , &plan )?;
	finish( request , &plan , imported )
}

fn plan( app: &App , request: &MoveRequest ) -> Result<Plan> {
	let registry = &app.instances;
	if registry.get( &request.iid ).is_none() || registry.get( &request.to_iid ).is_none() {
		return Err( not_found( "no such instance" ).into() );
	}
	// An instance that is not active cannot be read: its own refusal comes
	// after the 404s and 400s that can be told without it.
	let source = open_active( registry , &request.iid );
	let target = open_active( registry , &request.to_iid );
	let user = match &source {
		Ok( source ) => Some( account_of( source , request.user_id )? ),
		Err( _ ) => None,
	};
	let into = match ( &target , request.into_user_id ) {
		( Ok( target ) , Some( id ) ) => {
			let account = target.store.read( |tx| tx.get::<User>( USERS , id ) )?;
			let missing = || not_found( "no such user in the target instance" ).field( "into_user_id" );
			Some( account.ok_or_else( missing )? )
		}
		_ => None,
	};
	if request.iid == request.to_iid {
		let message = "to_iid is the instance the account is already in";
		return Err( invalid_field( "to_iid" , message ).into() );
	}
	let on_name_clash = match request.on_name_clash.as_deref() {
		Some( text ) => OnNameClash::parse( text )?,
		None => OnNameClash::default(),
	};
	let ( source , target ) = ( source? , target? );
	let user = user.ok_or_else( || not_found( "no such user" ) )?;
	check_kinds( &source , &target , &user , into.as_ref() )?;
	let to_row = registry.get( &request.to_iid ).ok_or_else( || not_found( "no such instance" ) )?;
	let config = app.config();
	let receiver = match request.into_user_id {
		Some( id ) => Receiver::Existing( id ),
		None => Receiver::New( NewAccount {
			display_name: user.display_name.clone(),
			role: user.role,
			expires_at: user.expires_at,
			username: user.username.clone(),
			max_accounts: to_row.max_accounts( &config ),
		} ),
	};
	let room = room_left( &target , to_row.storage_bytes( &config ) )?;
	Ok( Plan { source , target , user , receiver , room , on_name_clash } )
}

fn account_of( scope: &Scope , user_id: u64 ) -> Result<User> {
	let user = scope.store.read( |tx| tx.get::<User>( USERS , user_id ) )?;
	Ok( user.ok_or_else( || not_found( "no such user" ) )? )
}

/// A seat on either side is 409 `owner_seat`, then a service account 409.
fn check_kinds( source: &Scope , target: &Scope , user: &User , into: Option<&User> ) -> Result<()> {
	let sides = [ Some( ( source , user ) ) , into.map( |into| ( target , into ) ) ];
	for ( scope , user ) in sides.into_iter().flatten() {
		let owner = scope.store.read( crate::models::owner::owner_id )?;
		if user.kind == Kind::Owner || owner == Some( user.id ) {
			let message = "an owner seat never moves, and nothing moves into one";
			return Err( conflict( message ).code( code::OWNER_SEAT ).into() );
		}
	}
	if [ Some( user ) , into ].into_iter().flatten().any( User::is_service ) {
		return Err( conflict( "a service account never moves, and nothing moves into one" ).into() );
	}
	Ok( () )
}

/// What the target's storage limit leaves for the account's files (INST-32,
/// INST-46): the import refuses a bundle with more (413 `instance_quota`).
/// `None` when the instance has no limit.
fn room_left( target: &Scope , limit: u64 ) -> Result<Option<u64>> {
	if limit == 0 {
		return Ok( None );
	}
	#[allow( unused_mut , unused_assignments )]
	let mut held = 0u64;
	held = target.store.read( crate::models::files::total_used_bytes )?;
	Ok( Some( limit.saturating_sub( held ) ) )
}

struct Imported {
	reply: transfer::ImportReply,
	user_id: u64,
	created: bool,
}

/// The source's export, written into a pipe on a thread of its own, read by
/// the target's import: the bundle is never held whole (INST-45).
fn import( app: &App , request: &MoveRequest , plan: &Plan ) -> Result<Imported> {
	let by = By::Operator;
	let source_places = Places::new( &plan.source.folder );
	let target_places = Places::new( &plan.target.folder );
	let export =
		transfer::prepare_export( &plan.source.store , &source_places , &by , request.user_id )?;
	let receiver = match &plan.receiver {
		Receiver::Existing( id ) => Receiver::Existing( *id ),
		Receiver::New( new ) => Receiver::New( NewAccount {
			display_name: new.display_name.clone(),
			role: new.role,
			expires_at: new.expires_at,
			username: new.username.clone(),
			max_accounts: new.max_accounts,
		} ),
	};
	let source_store: std::sync::Arc<Store> = plan.source.store.clone();
	let ( dry_run , writer_by ) = ( request.dry_run , By::Operator );
	let reader = crate::backup::pipe::produce( move |sink| {
		if dry_run {
			export.write_bundle( &source_places , sink )
		} else {
			export.write_to( &source_store , &source_places , &writer_by , sink )
		}
	} );
	let done = transfer::import_into(
		&plan.target.store,
		&target_places,
		&by,
		receiver,
		plan.on_name_clash,
		request.dry_run,
		u64::MAX,
		plan.room,
		reader,
	)?;
	let _ = app;
	Ok( Imported { reply: done.reply , user_id: done.user_id , created: done.created } )
}

/// The source account goes in a transaction of its own (INST-44). When that
/// fails the import stands and the reply says the account is in both places.
fn finish( request: &MoveRequest , plan: &Plan , imported: Imported ) -> Result<MoveReply> {
	let mut reply = MoveReply {
		created: imported.created,
		dry_run: request.dry_run,
		not_transferred: imported.reply.not_transferred,
		parts: imported.reply.parts,
		source_deleted: false,
		user_id: imported.user_id,
	};
	if request.dry_run || request.keep_source {
		return Ok( reply );
	}
	let places = Places::new( &plan.source.folder );
	let deleted = plan.source.store.write( |tx| {
		user_data::left( tx , &places , &plan.user )?;
		crate::models::users::delete( tx , &By::Operator , plan.user.id )?;
		crate::models::webhooks::emit(
			tx,
			&By::Operator,
			crate::models::webhooks::event::USER_DELETED,
			serde_json::json!( { "user_id": plan.user.id , "moved": true } ),
		);
		Ok( () )
	} );
	match deleted {
		Ok( () ) => reply.source_deleted = true,
		Err( err ) => {
			eprintln!( "[move] the account was copied but not removed from its source: {err:#}" )
		}
	}
	Ok( reply )
}
