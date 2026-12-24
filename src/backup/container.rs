//! A backup of the whole container, and putting one back (BAK-2 to BAK-10,
//! INST-36).

use std::fs::{ self , File };
use std::io::{ BufWriter , Read , Write };
use std::path::{ Path , PathBuf };

use super::archive::{ self , MANIFEST , Scratch , bad_archive };
use super::{ FORMAT , Manifest , free_stamp };
use crate::config::Layout;
use crate::db::{
	CONTROL_MIGRATIONS , INSTANCE_MIGRATIONS , check_file , create_private_dir , is_open_elsewhere,
	rekey_file , set_private,
};
use crate::encryption::Key;
use crate::errors::{ Result , code , conflict , refuse };
use crate::instances::{ Registry , Status , is_iid };
use crate::time::Time;

/// What a backup is made from.
pub struct Source<'a> {
	pub registry: &'a Registry,
	pub layout: &'a Layout,
	/// `secret.key`.
	pub key: &'a Key,
}

#[derive( Debug , Clone , Default )]
pub struct BackupOptions {
	/// A file, or a folder to make the file in. Default: `<app dir>/backups`.
	pub out: Option<PathBuf>,
	/// Put `secret.key` in the archive (BAK-6).
	pub include_key: bool,
	/// Name it `auto-...`, as the job does, rather than `backup-...` (BAK-3).
	pub scheduled: bool,
}

pub struct Made {
	pub path: PathBuf,
	pub bytes: u64,
	pub manifest: Manifest,
}

/// Makes a backup while the server runs: every database is copied by its own
/// consistent snapshot, `storage/` as it stands (BAK-5). The archive is
/// written beside its target and renamed into place, and an existing target
/// is refused (BAK-3).
pub fn create( source: &Source , options: &BackupOptions ) -> Result<Made> {
	let name = format!(
		"{}-{}.tar.gz",
		if options.scheduled { "auto" } else { "backup" },
		Time::now().stamp()
	);
	let target = target_path( source.layout , options.out.as_deref() , &name )?;
	let folder = target.parent().map( Path::to_path_buf ).unwrap_or_default();
	create_private_dir( &folder )?;
	anyhow::ensure!(
		!target.exists(),
		"{} already exists: a backup is never overwritten",
		target.display()
	);
	let scratch = Scratch::new( &folder , ".snapshot" )?;
	let iids: Vec<String> = source
		.registry
		.list()
		.into_iter()
		.filter( |row| row.status != Status::Purged )
		.map( |row| row.iid )
		.collect();
	let control_copy = scratch.path().join( "control.db" );
	source.registry.control().store.snapshot( &control_copy )?;
	for iid in &iids {
		let copy_folder = scratch.path().join( "instances" ).join( iid );
		create_private_dir( &copy_folder )?;
		source.registry.store_of( iid )?.snapshot( &copy_folder.join( "app.db" ) )?;
	}
	let mut manifest = Manifest::new( source.key , source.registry.encrypts() , options.include_key );
	manifest.instances = iids.clone();

	let temp = folder.join( format!( ".backup-{}" , crate::encryption::random_token::<6>() ) );
	let written = write_archive( source , &manifest , &iids , scratch.path() , &temp );
	let published = written.and_then( |()| publish( &temp , &target ) );
	if published.is_err() {
		let _ = fs::remove_file( &temp );
	}
	published?;
	let bytes = fs::metadata( &target )?.len();
	Ok( Made { path: target , bytes , manifest } )
}

fn target_path( layout: &Layout , out: Option<&Path> , name: &str ) -> Result<PathBuf> {
	Ok( match out {
		None => layout.backups_dir().join( name ),
		Some( path ) if path.is_dir() || path.to_string_lossy().ends_with( '/' ) => path.join( name ),
		Some( path ) => path.to_path_buf(),
	} )
}

fn write_archive(
	source: &Source,
	manifest: &Manifest,
	iids: &[ String ],
	scratch: &Path,
	temp: &Path,
) -> Result<()> {
	let file = create_new( temp )?;
	let mut tar = archive::writer( BufWriter::new( file ) );
	archive::append_bytes( &mut tar , MANIFEST , &serde_json::to_vec_pretty( manifest )? )?;
	archive::append_file( &mut tar , "control.db" , &scratch.join( "control.db" ) )?;
	if source.layout.config_file.is_file() {
		archive::append_file( &mut tar , "config.yaml" , &source.layout.config_file )?;
	}
	if manifest.contains_key {
		archive::append_file( &mut tar , "secret.key" , &source.layout.secret_file )?;
	}
	for iid in iids {
		let copy = scratch.join( "instances" ).join( iid ).join( "app.db" );
		archive::append_file( &mut tar , &format!( "instances/{iid}/app.db" ) , &copy )?;
		let storage = source.registry.folder( iid ).join( "storage" );
		archive::append_tree( &mut tar , &format!( "instances/{iid}/storage" ) , &storage )?;
	}
	let mut out = archive::finish( tar )?;
	out.flush()?;
	out.into_inner().map_err( |err| err.into_error() )?.sync_all()?;
	Ok( () )
}

fn create_new( path: &Path ) -> Result<File> {
	let mut options = fs::OpenOptions::new();
	options.write( true ).create_new( true );
	#[cfg( unix )]
	std::os::unix::fs::OpenOptionsExt::mode( &mut options , 0o600 );
	Ok( options.open( path )? )
}

/// Puts the finished file under its name, refusing a name that is taken.
fn publish( temp: &Path , target: &Path ) -> Result<()> {
	match fs::hard_link( temp , target ) {
		Ok( () ) => {
			fs::remove_file( temp )?;
			Ok( () )
		}
		Err( err ) if err.kind() == std::io::ErrorKind::AlreadyExists => {
			anyhow::bail!( "{} already exists: a backup is never overwritten" , target.display() )
		}
		Err( _ ) => {
			// A filesystem without links: check, then rename.
			anyhow::ensure!(
				!target.exists(),
				"{} already exists: a backup is never overwritten",
				target.display()
			);
			fs::rename( temp , target )?;
			Ok( () )
		}
	}
}

// ---------------------------------------------------------------------------
// Restore

#[derive( Debug , Clone , Default )]
pub struct RestoreOptions {
	/// The `secret.key` the backup was made with, when it is not the current
	/// one (BAK-9).
	pub key_file: Option<Key>,
}

/// What a restore did.
#[derive( Debug , Clone )]
#[allow( dead_code )] // read by the command line
pub struct Restored {
	pub manifest: Manifest,
	/// What was there, set aside rather than deleted (BAK-10).
	pub set_aside: Vec<PathBuf>,
	/// The backup's `config.yaml`, kept beside the live one.
	pub config_copy: Option<PathBuf>,
	/// Whether the records were sealed again under the current key.
	pub rekeyed: bool,
	/// Logs that could not be moved into the restored instances.
	pub log_problems: Vec<String>,
}

/// Puts a container backup back (BAK-7 to BAK-10). The server must be stopped.
/// Everything that can fail runs first, in a `.restore-*` folder: only the
/// allowed names are unpacked, the manifest is checked, the key is found by its
/// fingerprint, and every database is read back whole with the current key.
/// Then what was there is set aside by renames and the restored files are
/// renamed in; the live `config.yaml` and `secret.key` are never replaced.
///
/// `current` is `secret.key`, `encrypt` the current `server.encrypt_at_rest`.
pub fn restore(
	layout: &Layout,
	current: &Key,
	encrypt: bool,
	source: impl Read,
	options: &RestoreOptions,
) -> Result<Restored> {
	if is_open_elsewhere( &layout.control_database() ) {
		anyhow::bail!( "the server is running -- stop it first" );
	}
	create_private_dir( &layout.app_dir )?;
	let staging = Scratch::new( &layout.app_dir , ".restore" )?;
	let unpacked = archive::unpack( source , staging.path() , allowed_name , |manifest| {
		check_manifest( manifest , encrypt )
	} )?;
	let manifest = unpacked.manifest;
	check_contents( &manifest , &unpacked.files )?;

	let mut candidates: Vec<Key> = options.key_file.iter().cloned().collect();
	candidates.push( current.clone() );
	if unpacked.files.contains( "secret.key" )
		&& let Ok( text ) = fs::read_to_string( staging.path().join( "secret.key" ) )
		&& let Ok( packed ) = Key::parse( &text )
	{
		candidates.push( packed );
	}
	let found = candidates
		.into_iter()
		.find( |key| key.fingerprint() == manifest.key_fingerprint )
		.ok_or_else( || {
			conflict( format!(
				"this backup was made with the secret.key whose fingerprint is {}: give it with --key-file",
				manifest.key_fingerprint
			) )
		} )?;
	let rekeyed = found != *current;
	let fields = crate::rotate::sealed_fields();
	let control = staging.path().join( "control.db" );
	if rekeyed {
		rekey_file( &control , &found , current , encrypt , &fields )?;
	}
	check_file( &control , current , encrypt , CONTROL_MIGRATIONS.len() )?;
	for iid in &manifest.instances {
		let database = staging.path().join( "instances" ).join( iid ).join( "app.db" );
		if rekeyed {
			let ( old , new ) = ( found.instance_root( iid ) , current.instance_root( iid ) );
			rekey_file( &database , &old , &new , encrypt , &fields )?;
		}
		check_file( &database , &current.instance_root( iid ) , encrypt , INSTANCE_MIGRATIONS.len() )?;
	}
	// Checked again: a server may have started while the archive was read.
	if is_open_elsewhere( &layout.control_database() ) {
		anyhow::bail!( "the server was started meanwhile -- stop it first; nothing was changed" );
	}
	swap_in( layout , staging , &manifest , rekeyed )
}

/// Names a container backup may hold (BAK-8).
fn allowed_name( parts: &[ &str ] , is_dir: bool ) -> bool {
	match parts {
		[ "control.db" ] | [ "config.yaml" ] | [ "secret.key" ] => !is_dir,
		[ "instances" ] => is_dir,
		[ "instances" , iid ] => is_dir && is_iid( iid ),
		[ "instances" , iid , "app.db" ] => !is_dir && is_iid( iid ),
		[ "instances" , iid , "storage" , .. ] => is_iid( iid ),
		_ => false,
	}
}

fn check_manifest( manifest: &Manifest , encrypt: bool ) -> Result<()> {
	match manifest.format {
		0 => return Err( bad_archive( "the manifest has no format" ).into() ),
		FORMAT => {}
		1 => anyhow::bail!(
			"this backup is from before instances (format 1); this build has no instance to move it into"
		),
		newer => {
			return Err( refuse(
				409,
				format!( "this backup is format {newer}, newer than this build reads ({FORMAT})" ),
			)
			.code( code::FORMAT_UNSUPPORTED )
			.into() );
		}
	}
	if manifest.app != crate::app_info::SLUG {
		return Err( refuse( 409 , "this backup is from another app" ).code( code::APP_MISMATCH ).into() );
	}
	if manifest.instance.is_some() {
		anyhow::bail!( "this is the export of one instance: use restore-instance" );
	}
	manifest.check_schema( "backup" )?;
	if manifest.encrypt_at_rest != encrypt {
		anyhow::bail!(
			"this backup was made with server.encrypt_at_rest {}, and it is {} now: set it back, restore, then change it",
			manifest.encrypt_at_rest,
			encrypt
		);
	}
	let mut seen = std::collections::BTreeSet::new();
	for iid in &manifest.instances {
		if !is_iid( iid ) || !seen.insert( iid ) {
			return Err( bad_archive( "the manifest lists an instance id that is not one" ).into() );
		}
	}
	Ok( () )
}

/// The archive holds `control.db` and the database of every instance the
/// manifest lists, and nothing of any other (BAK-8).
fn check_contents( manifest: &Manifest , files: &std::collections::BTreeSet<String> ) -> Result<()> {
	if !files.contains( "control.db" ) {
		return Err( bad_archive( "the archive holds no control.db" ).into() );
	}
	for iid in &manifest.instances {
		if !files.contains( &format!( "instances/{iid}/app.db" ) ) {
			return Err( bad_archive( format!( "the archive holds no database for {iid}" ) ).into() );
		}
	}
	let listed = |name: &str| {
		name.strip_prefix( "instances/" )
			.and_then( |rest| rest.split( '/' ).next() )
			.is_none_or( |iid| manifest.instances.iter().any( |own| own == iid ) )
	};
	if let Some( stray ) = files.iter().find( |name| !listed( name ) ) {
		return Err(
			bad_archive( format!( "{stray} belongs to an instance the manifest lacks" ) ).into()
		);
	}
	Ok( () )
}

/// Renames, undone in reverse when one fails.
struct Moves( Vec<( PathBuf , PathBuf )> );

impl Moves {
	fn rename( &mut self , from: &Path , to: &Path ) -> Result<()> {
		fs::rename( from , to ).map_err( |err| {
			anyhow::anyhow!( "could not move {} to {}: {err}" , from.display() , to.display() )
		} )?;
		self.0.push( ( from.to_path_buf() , to.to_path_buf() ) );
		Ok( () )
	}

	fn undo( self ) {
		for ( from , to ) in self.0.into_iter().rev() {
			let _ = fs::rename( to , from );
		}
	}
}

fn swap_in(
	layout: &Layout,
	staging: Scratch,
	manifest: &Manifest,
	rekeyed: bool,
) -> Result<Restored> {
	let app = &layout.app_dir;
	let stamp = free_stamp( |stamp| {
		[ "control.db.before-restore" , "instances.before-restore" , "config.yaml.from-backup" ]
			.iter()
			.any( |name| app.join( format!( "{name}-{stamp}" ) ).exists() )
	} );
	let aside = |name: &str| app.join( format!( "{name}.before-restore-{stamp}" ) );
	let ( control , control_aside ) = ( layout.control_database() , aside( "control.db" ) );
	let ( instances , instances_aside ) = ( app.join( "instances" ) , aside( "instances" ) );
	let staged_instances = staging.path().join( "instances" );
	create_private_dir( &staged_instances )?;

	let mut moves = Moves( Vec::new() );
	let mut set_aside = Vec::new();
	let result = ( || -> Result<()> {
		if control.exists() {
			moves.rename( &control , &control_aside )?;
			set_aside.push( control_aside.clone() );
		}
		if instances.exists() {
			moves.rename( &instances , &instances_aside )?;
			set_aside.push( instances_aside.clone() );
		}
		moves.rename( &staging.path().join( "control.db" ) , &control )?;
		moves.rename( &staged_instances , &instances )?;
		Ok( () )
	} )();
	if let Err( err ) = result {
		moves.undo();
		return Err( err );
	}
	let mut log_problems = Vec::new();
	for iid in &manifest.instances {
		let old = instances_aside.join( iid ).join( "logs" );
		if old.is_dir() {
			let new = instances.join( iid ).join( "logs" );
			if let Err( err ) = fs::rename( &old , &new ) {
				log_problems.push( format!( "{iid}: {err}" ) );
			}
		}
	}
	let config_copy = {
		let staged = staging.path().join( "config.yaml" );
		let kept = app.join( format!( "config.yaml.from-backup-{stamp}" ) );
		( staged.is_file() && fs::rename( &staged , &kept ).is_ok() ).then( || {
			let _ = set_private( &kept );
			kept
		} )
	};
	Ok( Restored { manifest: manifest.clone() , set_aside , config_copy , rekeyed , log_problems } )
}
