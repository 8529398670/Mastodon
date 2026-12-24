//! One instance, out and back in (INST-37, INST-38).

use std::fs;
use std::io::{ BufWriter , Read , Write };
use std::path::{ Path , PathBuf };
use std::time::Duration;

use super::archive::{ self , MANIFEST , Scratch , bad_archive };
use super::{ FORMAT , Manifest , free_stamp };
use crate::db::{ INSTANCE_MIGRATIONS , check_file , create_private_dir , rekey_file };
use crate::encryption::Key;
use crate::errors::{ Result , code , conflict , refuse };
use crate::instances::operations::{ purged , row_of };
use crate::instances::{ Instance , Registry , Status , is_iid , offline };

/// How long a restore waits for requests already inside the instance (INST-38).
const DRAIN: Duration = Duration::from_secs( 30 );

/// An export whose database is already copied: what is left is the writing.
pub struct InstanceExport {
	manifest: Manifest,
	row: Instance,
	scratch: Scratch,
	storage: PathBuf,
	root_key: Option<Key>,
}

/// Copies the instance's database consistently (INST-37) and settles what the
/// archive will hold. `key` is `secret.key`. 404 when there is no such
/// instance, 410 when its files are gone, 503 while it is restored.
pub fn export_instance(
	registry: &Registry,
	key: &Key,
	iid: &str,
	include_key: bool,
) -> Result<InstanceExport> {
	let row = row_of( registry , iid )?;
	let store = registry.store_of( iid )?;
	let scratch = Scratch::new( registry.app_dir() , ".snapshot" )?;
	store.snapshot( &scratch.path().join( "app.db" ) )?;
	let mut manifest = Manifest::new( key , registry.encrypts() , include_key );
	manifest.instance = Some( iid.to_string() );
	Ok( InstanceExport {
		manifest,
		row,
		scratch,
		storage: registry.folder( iid ).join( "storage" ),
		root_key: include_key.then( || registry.root_key( iid ) ),
	} )
}

impl InstanceExport {
	/// The name the download is given.
	pub fn file_name( &self ) -> String {
		let iid = self.manifest.instance.as_deref().unwrap_or_default();
		format!( "instance-{iid}-{}.tar.gz" , self.manifest.created_at.stamp() )
	}

	/// Writes the archive: manifest, registry row, database, `storage/`, and
	/// the instance's key when it was asked for. Never `secret.key`.
	pub fn write_to( self , out: impl Write ) -> Result<()> {
		let mut tar = archive::writer( BufWriter::new( out ) );
		archive::append_bytes( &mut tar , MANIFEST , &serde_json::to_vec_pretty( &self.manifest )? )?;
		archive::append_bytes( &mut tar , "instance.json" , &serde_json::to_vec_pretty( &self.row )? )?;
		archive::append_file( &mut tar , "app.db" , &self.scratch.path().join( "app.db" ) )?;
		archive::append_tree( &mut tar , "storage" , &self.storage )?;
		if let Some( root ) = &self.root_key {
			archive::append_bytes(
				&mut tar,
				"instance.key",
				format!( "{}\n" , root.to_hex() ).as_bytes(),
			)?;
		}
		let mut out = archive::finish( tar )?;
		out.flush()?;
		Ok( () )
	}
}

#[derive( Debug , Clone , Default )]
pub struct RestoreInstanceOptions {
	/// The instance the export must be of (`--instance`).
	pub instance: Option<String>,
	/// The `secret.key` the export was made with, when it is not this one.
	pub key_file: Option<Key>,
	/// How long to wait for requests already inside; default 30 seconds.
	pub patience: Option<Duration>,
}

#[derive( Debug , Clone )]
pub struct InstanceRestored {
	pub iid: String,
	/// What was there, kept and read by nothing (INST-38).
	pub set_aside: PathBuf,
	/// Whether the database was sealed again under this container's key.
	pub rekeyed: bool,
	/// It was archived and has been brought back.
	pub was_archived: bool,
}

/// Puts an export back into the instance it came from (INST-38). Everything
/// that can fail runs first, in a staging folder; then the instance goes
/// `offline`, the restore waits up to 30 seconds for requests inside it, and
/// `app.db` and `storage/` are swapped by renames. The registry row and the log
/// stay as they are. The status returns to `active`, on failure too.
///
/// `current` is `secret.key`. Works while the server runs, which is why it
/// takes the registry; with the server stopped, open one first.
pub fn restore_instance(
	registry: &Registry,
	current: &Key,
	source: impl Read,
	options: &RestoreInstanceOptions,
) -> Result<InstanceRestored> {
	let encrypt = registry.encrypts();
	let staging = Scratch::new( registry.app_dir() , ".restore" )?;
	let unpacked = archive::unpack( source , staging.path() , allowed_name , |manifest| {
		check_manifest( manifest , encrypt , options.instance.as_deref() )
	} )?;
	let iid = unpacked.manifest.instance.clone().unwrap_or_default();
	if !unpacked.files.contains( "app.db" ) {
		return Err( bad_archive( "the export holds no app.db" ).into() );
	}
	let row = row_of( registry , &iid )?;
	if row.status == Status::Offline {
		return Err( offline().into() );
	}
	let database = staging.path().join( "app.db" );
	let fields = crate::rotate::sealed_fields();
	let new_root = current.instance_root( &iid );
	let ( old_root , _ ) = find_root(
		&unpacked.manifest,
		&unpacked.files,
		staging.path(),
		current,
		options,
		&iid,
		encrypt,
	)?;
	let rekeyed = old_root != new_root;
	if rekeyed {
		rekey_file( &database , &old_root , &new_root , encrypt , &fields )?;
	}
	check_file( &database , &new_root , encrypt , INSTANCE_MIGRATIONS.len() )?;

	let was_archived = row.status == Status::Archived;
	let before = row;
	registry.update( &iid , |row| match row.status {
		Status::Active | Status::Archived => {
			row.status = Status::Offline;
			Ok( () )
		}
		Status::Offline => Err( offline().into() ),
		Status::Purged => Err( purged().into() ),
	} )?;
	let swapped = registry.exclusively( &iid , || {
		if !registry.drain( &iid , options.patience.unwrap_or( DRAIN ) ) {
			return Err( conflict(
				"requests are still running in this instance: nothing was changed, try again",
			)
			.into() );
		}
		swap( registry , &iid , staging.path() )
	} );
	let finished = registry.update( &iid , |row| {
		match ( &swapped , was_archived ) {
			( Ok( _ ) , _ ) => {
				row.status = Status::Active;
				row.archived_at = None;
			}
			( Err( _ ) , true ) => {
				row.status = Status::Archived;
				row.archived_at = before.archived_at;
			}
			( Err( _ ) , false ) => row.status = Status::Active,
		}
		Ok( () )
	} );
	let set_aside = swapped?;
	finished?;
	Ok( InstanceRestored { iid , set_aside , rekeyed , was_archived } )
}

/// Names an export holds.
fn allowed_name( parts: &[ &str ] , is_dir: bool ) -> bool {
	match parts {
		[ "instance.json" ] | [ "app.db" ] | [ "instance.key" ] => !is_dir,
		[ "storage" ] => is_dir,
		[ "storage" , .. ] => true,
		_ => false,
	}
}

fn check_manifest( manifest: &Manifest , encrypt: bool , wanted: Option<&str> ) -> Result<()> {
	match manifest.format {
		0 => return Err( bad_archive( "the manifest has no format" ).into() ),
		FORMAT => {}
		newer if newer > FORMAT => {
			return Err( refuse(
				409,
				format!( "this export is format {newer}, newer than this build reads ({FORMAT})" ),
			)
			.code( code::FORMAT_UNSUPPORTED )
			.into() );
		}
		old => anyhow::bail!( "this export is format {old}, which this build does not read" ),
	}
	if manifest.app != crate::app_info::SLUG {
		return Err( refuse( 409 , "this export is from another app" ).code( code::APP_MISMATCH ).into() );
	}
	let Some( iid ) = manifest.instance.as_deref().filter( |iid| is_iid( iid ) ) else {
		return Err( bad_archive( "this is not the export of one instance: it names none" ).into() );
	};
	if let Some( wanted ) = wanted
		&& wanted != iid
	{
		return Err( conflict( format!( "this export is of instance {iid}, not {wanted}" ) ).into() );
	}
	manifest.check_schema( "export" )?;
	if manifest.encrypt_at_rest != encrypt {
		anyhow::bail!(
			"this export was made with server.encrypt_at_rest {}, and it is {} now",
			manifest.encrypt_at_rest,
			encrypt
		);
	}
	Ok( () )
}

/// The root key the export's database is sealed under: this container's
/// `secret.key` or the one given, found by the manifest's fingerprint, or the
/// packed `instance.key`, proved by reading the database (INST-38).
fn find_root(
	manifest: &Manifest,
	files: &std::collections::BTreeSet<String>,
	staging: &Path,
	current: &Key,
	options: &RestoreInstanceOptions,
	iid: &str,
	encrypt: bool,
) -> Result<( Key , bool )> {
	let tried = options.key_file.iter().chain( std::iter::once( current ) );
	if let Some( found ) = tried.into_iter().find( |key| key.fingerprint() == manifest.key_fingerprint )
	{
		return Ok( ( found.instance_root( iid ) , false ) );
	}
	if files.contains( "instance.key" )
		&& let Ok( text ) = fs::read_to_string( staging.join( "instance.key" ) )
		&& let Ok( packed ) = Key::parse( &text )
		&& check_file( &staging.join( "app.db" ) , &packed , encrypt , INSTANCE_MIGRATIONS.len() ).is_ok()
	{
		return Ok( ( packed , true ) );
	}
	Err( conflict( format!(
		"this export was made with the secret.key whose fingerprint is {}: give it with --key-file",
		manifest.key_fingerprint
	) )
	.into() )
}

/// Renames `app.db` and `storage/` aside and the export's in. Undone when a
/// rename fails. Answers the folder the old ones were kept in.
///
/// `app.db` leaves first and arrives last, so a folder without one is a swap
/// that a crash cut short; [`Registry::load`] puts the old files back then.
fn swap( registry: &Registry , iid: &str , staging: &Path ) -> Result<PathBuf> {
	let folder = registry.folder( iid );
	create_private_dir( &folder )?;
	let beside =
		|stamp: &str| folder.with_file_name( format!( "{iid}.before-restore-{stamp}" ) );
	let kept = beside( &free_stamp( |stamp| beside( stamp ).exists() ) );
	create_private_dir( &kept )?;
	let staged_storage = staging.join( "storage" );
	create_private_dir( &staged_storage )?;
	let mut done: Vec<( PathBuf , PathBuf )> = Vec::new();
	let mut step = |from: PathBuf , to: PathBuf| -> Result<()> {
		fs::rename( &from , &to ).map_err( |err| {
			anyhow::anyhow!( "could not move {} to {}: {err}" , from.display() , to.display() )
		} )?;
		done.push( ( from , to ) );
		Ok( () )
	};
	let moved = ( || -> Result<()> {
		for name in [ "app.db" , "storage" ] {
			if folder.join( name ).exists() {
				step( folder.join( name ) , kept.join( name ) )?;
			}
		}
		step( staged_storage.clone() , folder.join( "storage" ) )?;
		step( staging.join( "app.db" ) , folder.join( "app.db" ) )?;
		Ok( () )
	} )();
	if let Err( err ) = moved {
		for ( from , to ) in done.into_iter().rev() {
			let _ = fs::rename( to , from );
		}
		let _ = fs::remove_dir( &kept );
		return Err( err );
	}
	Ok( kept )
}
