//! What the owner does to instances (spec 14): make one, change its row, shut
//! it, bring it back, and delete what was shut too long ago.
//!
//! None of it writes the activity log except [`purge_archived`], which is a
//! job; the routes log what they do.

use std::path::Path;
use std::time::Duration;

use serde_json::json;

use super::{ Instance , Limits , Overrides , Registry , Scope , Status };
use crate::app::App;
use crate::db::{ API_KEYS , META , Tx };
use crate::errors::{ Result , code , conflict , invalid_field , not_found , refuse };
use crate::models::api_keys::{ self , ApiKey };
use crate::models::credentials::Marks;
use crate::models::login_tokens::{ self , Issued , LinkOptions };
use crate::models::users::{ self , NewUser };
use crate::models::{ By , Kind , Role , User , owner };
use crate::social;
use crate::time::Time;

/// How long the link of a hand-off between scopes lasts (INST-22).
pub const HAND_OFF_SECONDS: i64 = 60;

/// The name an instance admin has when the owner gave none.
pub const DEFAULT_ADMIN_NAME: &str = "Instance admin";

/// How long archiving waits for requests already inside.
const DRAIN: Duration = Duration::from_secs( 30 );

/// The refusal for an instance whose files are gone (INST-34).
pub fn purged() -> crate::errors::Refusal {
	refuse( 410 , "this instance was deleted for good" ).code( code::INSTANCE_PURGED )
}

fn unknown() -> crate::errors::Refusal {
	not_found( "instance not found" )
}

/// The refusal for an instance that is archived and so cannot be worked in.
pub fn archived() -> crate::errors::Refusal {
	conflict( "this instance is archived" )
}

/// A name of 1 to 80 characters, trimmed.
pub fn clean_name( text: &str ) -> Result<String> {
	let name = text.trim();
	if name.is_empty() || name.chars().count() > 80 {
		return Err( invalid_field( "name" , "name must be 1 to 80 characters" ).into() );
	}
	Ok( name.to_string() )
}

/// The registry row, or the refusal for a missing or purged instance.
pub fn row_of( registry: &Registry , iid: &str ) -> Result<Instance> {
	let row = registry.get( iid ).ok_or_else( unknown )?;
	if row.status == Status::Purged {
		return Err( purged().into() );
	}
	Ok( row )
}

/// The scope of an instance for a control route: 404, 410, 409 when it is
/// archived and 503 while it is restored.
pub fn open_active( registry: &Registry , iid: &str ) -> Result<Scope> {
	let row = row_of( registry , iid )?;
	match row.status {
		Status::Archived => Err( archived().into() ),
		Status::Offline => Err( super::offline().into() ),
		_ => registry.enter( iid )?.ok_or_else( || unknown().into() ),
	}
}

/// The calling control key, whose account gets a twin inside a new instance
/// (INST-33).
pub struct PortalCaller {
	/// The calling account's display name: the twin's too.
	pub name: String,
	/// When the calling key ends, if it does.
	pub expires_at: Option<Time>,
}

/// What making an instance gives back (INST-35).
pub struct Created {
	pub instance: Instance,
	pub admin_user_id: u64,
	/// The first instance admin's one-use link.
	pub login: Issued,
	/// The twin's key, only for a control key; and the name of its account.
	pub portal_key: Option<( api_keys::Created , String )>,
}

/// Whether two-factor stands in the way of making another instance (INST-23).
/// `Ok` when the owner has it on, there is no first instance yet, or the rule
/// is off.
pub fn check_owner_two_factor( app: &App ) -> Result<()> {
	let config = app.config();
	if !config.instances.owner_two_factor_required || app.instances.list().is_empty() {
		return Ok( () );
	}
	let control = app.instances.control();
	let on = control.store.read( |tx| {
		let Some( id ) = owner::owner_id( tx )? else { return Ok( false ) };
		Ok( users::get( tx , id )?.is_some_and( |owner| !owner.totp_secret.is_empty() ) )
	} )?;
	if !on {
		let hint = if config.auth.two_factor {
			""
		} else {
			"; two-factor sign-in is off on this server, so switch auth.two_factor on first"
		};
		return Err( crate::errors::forbidden(
			code::TWO_FACTOR_NEEDED,
			format!(
				"turn two-factor sign-in on for your account before making a second instance{hint}"
			),
		)
		.into() );
	}
	Ok( () )
}

/// Makes the instance "Default" when there is none, with only its seat, so a
/// fresh server can be used at once (AUTH-20).
pub fn ensure_one( instances: &Registry ) -> Result<()> {
	if instances.list().is_empty() {
		instances.create( "Default" , |_ , store| store.write( owner::ensure_seat ) )?;
	}
	Ok( () )
}

/// Makes an instance: its database, its seat, and its first instance admin
/// with a one-use link, in that order (INST-35). `portal` is set when a
/// control key asks.
pub fn create(
	app: &App,
	name: &str,
	admin_name: Option<&str>,
	portal: Option<&PortalCaller>,
) -> Result<Created> {
	let name = clean_name( name )?;
	let admin_name = match admin_name {
		None | Some( "" ) => DEFAULT_ADMIN_NAME.to_string(),
		Some( text ) => users::clean_name( text )
			.map_err( |_| invalid_field( "admin_name" , "admin_name must be 1-80 characters" ) )?,
	};
	check_owner_two_factor( app )?;
	let config = app.config();
	// bcrypt is slow: never inside the write (DATA-33).
	let prepared = login_tokens::prepare();
	let options = LinkOptions::once( config.auth.login_token_ttl_seconds );
	let default_ttl = config.auth.api_key_ttl_seconds;
	let ( instance , ( admin , login , portal_key ) ) = app.instances.create( &name , |_ , store| {
		store.write( |tx| {
			owner::ensure_seat( tx )?;
			let admin = users::create(
				tx,
				&By::Operator,
				NewUser { display_name: admin_name , role: Role::InstanceAdmin , expires_at: None },
			)?;
			let login = login_tokens::issue( tx , &admin , prepared , &options , &Marks::default() )?;
			let portal_key =
				portal.map( |caller| portal_key_in( tx , caller , default_ttl ) ).transpose()?;
			Ok( ( admin , login , portal_key ) )
		} )
	} )?;
	Ok( Created { instance , admin_user_id: admin.id , login , portal_key } )
}

/// The calling key's twin: a service account of the same name with one admin
/// key that may make keys and ends with the calling key, or in a year when
/// that one never does. It is marked as made by control (INST-33).
fn portal_key_in(
	tx: &Tx,
	caller: &PortalCaller,
	default_ttl_seconds: i64,
) -> Result<( api_keys::Created , String )> {
	let service = users::create_service( tx , &By::Operator , &caller.name , true )?;
	let mut made = api_keys::create_for_service(
		tx,
		&By::Operator,
		service.id,
		&caller.name,
		true,
		default_ttl_seconds,
	)?;
	let end = caller.expires_at.unwrap_or_else( || Time::now().plus_days( 365 ) );
	let key = tx
		.update::<ApiKey>( API_KEYS , made.key.id.as_str() , |key| {
			key.expires_at = Some( end );
			Ok( () )
		} )?
		.ok_or_else( || not_found( "no such key" ) )?;
	made.key = key;
	Ok( ( made , service.display_name ) )
}

pub fn rename( app: &App , iid: &str , name: &str ) -> Result<Instance> {
	let name = clean_name( name )?;
	row_of( &app.instances , iid )?;
	app.instances.update( iid , |row| {
		row.name = name;
		Ok( () )
	} )
}

pub fn set_limits( app: &App , iid: &str , limits: Limits ) -> Result<Instance> {
	row_of( &app.instances , iid )?;
	app.instances.update( iid , |row| {
		row.limits = limits;
		Ok( () )
	} )
}

pub fn set_overrides( app: &App , iid: &str , overrides: Overrides ) -> Result<Instance> {
	row_of( &app.instances , iid )?;
	app.instances.update( iid , |row| {
		row.auth_overrides = overrides;
		Ok( () )
	} )
}

/// Gives an instance an address of its own, where phone apps and other servers
/// find it, or takes it away (empty).
pub fn set_address( registry: &Registry , iid: &str , text: &str ) -> Result<Instance> {
	let own = open_active( registry , iid )?;
	let address = if text.trim().is_empty() {
		String::new()
	} else {
		let address = crate::federation::servers::clean( text )?;
		if !address.contains( '.' ) {
			return Err( crate::errors::invalid( "bad_domain" ).into() );
		}
		address
	};
	let before = &own.instance.address;
	if *before == address {
		return Ok( own.instance.clone() );
	}
	// Other servers know the people here by it.
	if !before.is_empty() && social::locked_name( &own )?.as_ref() == Some( before ) {
		return Err( conflict( "address_locked" ).into() );
	}
	if social::is_name_of_another( registry , iid , &address )? {
		return Err( conflict( "address_taken" ).into() );
	}
	drop( own );
	registry.set_address( iid , &address )
}

/// Shuts an instance at once: every credential in it fails (INST-15) and its
/// jobs stop (INST-34). Archiving what is archived changes nothing.
pub fn archive( app: &App , iid: &str ) -> Result<()> {
	let row = row_of( &app.instances , iid )?;
	match row.status {
		Status::Archived => return Ok( () ),
		Status::Offline => return Err( super::offline().into() ),
		_ => {}
	}
	app.instances.update( iid , |row| {
		row.status = Status::Archived;
		row.archived_at = Some( Time::now() );
		Ok( () )
	} )?;
	app.logs.close( iid );
	// Requests already inside finish; then the file is let go, so a backup
	// or a purge may open it.
	app.instances.drain( iid , DRAIN );
	Ok( () )
}

/// Brings an archived instance back unchanged (INST-34).
pub fn unarchive( app: &App , iid: &str ) -> Result<()> {
	let row = row_of( &app.instances , iid )?;
	match row.status {
		Status::Archived => {}
		Status::Offline => return Err( super::offline().into() ),
		_ => return Err( conflict( "this instance is not archived" ).into() ),
	}
	app.instances.update( iid , |row| {
		row.status = Status::Active;
		row.archived_at = None;
		Ok( () )
	} )?;
	Ok( () )
}

/// The job `instances` (JOB-7): deletes the files of instances archived for
/// longer than `instances.purge_after_days` and marks their rows `purged`
/// (INST-34). The row is written first, so a cut-off leaves files that the
/// next run removes.
pub fn purge_archived( app: &App ) -> Result<String> {
	let days = app.config().instances.purge_after_days;
	let mut purged_now = 0;
	let mut failures = Vec::new();
	for row in app.instances.list() {
		let due = row.status == Status::Archived
			&& row.archived_at.is_some_and( |at| Time::now() >= at.plus_days( days ) );
		let left_over = row.status == Status::Purged && app.instances.folder( &row.iid ).exists();
		if !due && !left_over {
			continue;
		}
		match purge_one( app , &row , due ) {
			Ok( true ) if due => purged_now += 1,
			Ok( _ ) => {}
			Err( err ) => failures.push( format!( "{}: {err:#}" , row.iid ) ),
		}
	}
	if !failures.is_empty() {
		anyhow::bail!( "purged {purged_now}; {}" , failures.join( "; " ) );
	}
	Ok( format!( "purged {purged_now}" ) )
}

/// Answers whether the files went: an instance brought back since the list was
/// read is left alone.
fn purge_one( app: &App , row: &Instance , record: bool ) -> Result<bool> {
	if record {
		let archived_at = row.archived_at;
		let now = app.instances.update( &row.iid , |row| {
			if row.status == Status::Archived && row.archived_at == archived_at {
				row.status = Status::Purged;
			}
			Ok( () )
		} )?;
		if now.status != Status::Purged {
			return Ok( false );
		}
	}
	app.logs.close( &row.iid );
	app.instances.drain( &row.iid , Duration::from_secs( 5 ) );
	match std::fs::remove_dir_all( app.instances.folder( &row.iid ) ) {
		Ok( () ) => {}
		Err( err ) if err.kind() == std::io::ErrorKind::NotFound => {}
		Err( err ) => return Err( err.into() ),
	}
	if record {
		let mut entry = crate::logs::Entry::system( "instance purged" );
		entry.level = crate::logs::Level::Warn;
		app.log( &app.instances.control() , entry.with_detail( json!( { "instance": row.iid } ) ) );
	}
	Ok( true )
}

/// A one-use, 60-second login link for the instance's seat (INST-22).
pub fn link_for_seat( scope: &Scope ) -> Result<Issued> {
	let prepared = login_tokens::prepare();
	scope.store.write( |tx| {
		let seat =
			owner::owner_id( tx )?.ok_or_else( || not_found( "this instance has no owner seat" ) )?;
		let user = users::require( tx , seat )?;
		login_tokens::issue(
			tx,
			&user,
			prepared,
			&LinkOptions::once( HAND_OFF_SECONDS ),
			&Marks::default(),
		)
	} )
}

/// The same for the control owner, from inside an instance.
pub fn link_for_control_owner( app: &App ) -> Result<Issued> {
	let control = app.instances.control();
	let prepared = login_tokens::prepare();
	control.store.write( |tx| {
		let id = owner::owner_id( tx )?.ok_or_else( || not_found( "not found" ) )?;
		let user = users::require( tx , id )?;
		login_tokens::issue(
			tx,
			&user,
			prepared,
			&LinkOptions::once( HAND_OFF_SECONDS ),
			&Marks::default(),
		)
	} )
}

/// The same inside a transaction.
pub fn accounts_in( tx: &Tx ) -> Result<Vec<User>> {
	Ok( users::list( tx )?.into_iter().filter( |user| user.kind != Kind::Owner ).collect() )
}

pub fn account_count( tx: &Tx ) -> Result<u64> {
	Ok( users::list( tx )?.iter().filter( |user| user.kind != Kind::Owner ).count() as u64 )
}

/// Makes an account the instance admin, or an admin again, acting as the seat
/// (INST-27). Answers whether the role changed.
pub fn set_admin( scope: &Scope , user_id: u64 , on: bool ) -> Result<bool> {
	scope.store.write( |tx| {
		let seat =
			owner::owner_id( tx )?.ok_or_else( || not_found( "this instance has no owner seat" ) )?;
		let target = users::require( tx , user_id )?;
		if target.kind == Kind::Owner || target.id == seat {
			return Err( conflict( "that is the owner's own account" ).code( code::OWNER_SEAT ).into() );
		}
		let by = By::Account { id: seat , key: String::new() };
		let role = if on { Role::InstanceAdmin } else { Role::Admin };
		if target.role == role {
			// Nothing to do, but a service account is still refused.
			if target.is_service() {
				return Err( users::not_for_service().into() );
			}
			return Ok( false );
		}
		let change = users::set_role( tx , &by , user_id , role )?;
		Ok( change.before.role != change.after.role )
	} )
}

/// The bytes of every file under `folder`: what cannot be read counts nothing.
pub fn folder_bytes( folder: &Path ) -> u64 {
	let Ok( entries ) = std::fs::read_dir( folder ) else { return 0 };
	entries
		.flatten()
		.map( |entry| match entry.file_type() {
			Ok( kind ) if kind.is_dir() => folder_bytes( &entry.path() ),
			Ok( kind ) if kind.is_file() => entry.metadata().map_or( 0 , |meta| meta.len() ),
			_ => 0,
		} )
		.sum()
}

/// What the registry says about credentials from before instances (INST-16).
pub struct Legacy {
	pub on: bool,
	pub instance: Option<String>,
	pub used_30d: Option<u64>,
}

pub fn legacy( app: &App ) -> Result<Legacy> {
	let control = app.instances.control();
	control.store.read( |tx| {
		let on = tx.get::<bool>( META , "legacy_credentials" )?.unwrap_or( false );
		if !on {
			return Ok( Legacy { on , instance: None , used_30d: None } );
		}
		let instance = tx.get::<String>( META , "legacy_instance" )?;
		let uses = tx
			.get::<std::collections::BTreeMap<String , String>>( META , "legacy_uses" )?
			.unwrap_or_default();
		let since = Time::now().plus_days( -30 ).date();
		let used = uses.values().filter( |day| day.as_str() >= since.as_str() ).count() as u64;
		Ok( Legacy { on , instance , used_30d: Some( used ) } )
	} )
}

/// Turns credentials from before instances off for good, and clears their
/// count (INST-16).
pub fn end_legacy_credentials( app: &App ) -> Result<()> {
	let control = app.instances.control();
	control.store.write( |tx| {
		tx.put( META , "legacy_credentials" , &false )?;
		tx.delete( META , "legacy_uses" )?;
		Ok( () )
	} )
}
