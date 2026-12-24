//! The one place `manage` touches backups and key rotation. The work itself
//! belongs to `crate::backup` and `crate::rotate`; what is assumed of them is
//! the signatures used below, so a change there is a change here only.

use std::path::{ Path , PathBuf };

use crate::config::Layout;
use crate::db;
use crate::encryption::Key;
use crate::errors::Result;
use crate::rotate;

use std::fs::File;

use super::backend::{ BackupAsk , BackupDone , InstanceRestoreDone };
use crate::backup::{ self , BackupOptions , RestoreInstanceOptions , RestoreOptions , Source };
use crate::instances::Registry;
use crate::time::Time;

/// Finishes a key rotation that was cut short (CFG-47, CLI-12).
pub fn finish_rotation( layout: &Layout ) -> Result<()> {
	rotate::finish( layout )
}

/// Whether a server holds the databases open. The file lock is the proof, so
/// this works with the control socket off.
pub fn server_is_running( layout: &Layout ) -> bool {
	db::is_open_elsewhere( &layout.control_database() )
}

/// A backup of the whole container, safe while a server runs (BAK-5).
pub fn backup(
	registry: &Registry,
	layout: &Layout,
	key: &Key,
	ask: &BackupAsk,
) -> Result<BackupDone> {
	let source = Source { registry , layout , key };
	let options = BackupOptions {
		out: ask.out.as_ref().map( PathBuf::from ),
		include_key: ask.include_key,
		scheduled: false,
	};
	let made = backup::create( &source , &options )?;
	Ok( BackupDone {
		path: made.path.display().to_string(),
		bytes: made.bytes,
		contains_key: made.manifest.contains_key,
		key_fingerprint: made.manifest.key_fingerprint,
		encrypt_at_rest: made.manifest.encrypt_at_rest,
	} )
}

/// What a restore did, for the words `restore` prints.
pub struct Restored {
	pub made_at: Time,
	pub rekeyed: bool,
	pub set_aside: Vec<PathBuf>,
	pub config_copy: Option<PathBuf>,
	pub log_problems: Vec<String>,
}

/// Puts a backup back (BAK-7 to BAK-10). Refuses while a server runs.
pub fn restore(
	layout: &Layout,
	current: &Key,
	encrypt: bool,
	from: &Path,
	old_key: Option<Key>,
) -> Result<Restored> {
	let file = File::open( from )
		.map_err( |err| anyhow::anyhow!( "cannot read the backup {}: {err}" , from.display() ) )?;
	let options = RestoreOptions { key_file: old_key };
	let done = backup::restore( layout , current , encrypt , file , &options )?;
	Ok( Restored {
		made_at: done.manifest.created_at,
		rekeyed: done.rekeyed,
		set_aside: done.set_aside,
		config_copy: done.config_copy,
		log_problems: done.log_problems,
	} )
}

/// Puts one instance's export back while the others keep serving (INST-38).
pub fn restore_instance(
	registry: &Registry,
	current: &Key,
	from: &Path,
	instance: Option<&str>,
	old_key: Option<Key>,
) -> Result<InstanceRestoreDone> {
	let file = File::open( from )
		.map_err( |err| anyhow::anyhow!( "cannot read the export {}: {err}" , from.display() ) )?;
	let options = RestoreInstanceOptions {
		instance: instance.map( str::to_string ),
		key_file: old_key,
		patience: None,
	};
	let done = backup::restore_instance( registry , current , file , &options )?;
	Ok( InstanceRestoreDone {
		iid: done.iid,
		set_aside: done.set_aside.display().to_string(),
		rekeyed: done.rekeyed,
		was_archived: done.was_archived,
	} )
}

/// What a rotation did.
pub struct Rotated {
	pub databases: usize,
	pub log_files: usize,
	pub old_fingerprint: String,
	pub new_fingerprint: String,
	/// Where the old key was kept; not before the new one is swapped in.
	pub retired: Option<PathBuf>,
	/// The new key still has to be swapped in by the caller (CRYPTO-30).
	pub data_only: bool,
}

/// Moves the data to a new key (CRYPTO-25). With `new_key_file` the caller
/// supplies the key and swaps it in (the container); without, a key is made
/// and swapped in here.
pub fn rotate(
	layout: &Layout,
	old: &Key,
	encrypt: bool,
	new_key_file: Option<&Path>,
) -> Result<Rotated> {
	let ( new , mode ) = match new_key_file {
		Some( path ) => ( crate::config::secret::read( path )? , rotate::Mode::DataOnly ),
		None => ( Key::random() , rotate::Mode::Full ),
	};
	let done = rotate::rotate( layout , old , &new , encrypt , mode )?;
	Ok( Rotated {
		databases: done.databases,
		log_files: done.log_files,
		old_fingerprint: old.fingerprint(),
		new_fingerprint: new.fingerprint(),
		retired: ( mode == rotate::Mode::Full ).then( || newest_retired( layout ) ).flatten(),
		data_only: mode == rotate::Mode::DataOnly,
	} )
}

/// The latest `secret.key.retired-*` beside the key.
fn newest_retired( layout: &Layout ) -> Option<PathBuf> {
	let folder = layout.secret_file.parent()?;
	let mut found: Vec<PathBuf> = std::fs::read_dir( folder )
		.ok()?
		.flatten()
		.filter( |entry| entry.file_name().to_string_lossy().starts_with( "secret.key.retired-" ) )
		.map( |entry| entry.path() )
		.collect();
	found.sort();
	found.pop()
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::db::{ CONTROL_MIGRATIONS , Options , Store };

	fn layout( dir: &Path ) -> Layout {
		Layout {
			project_dir: dir.to_path_buf(),
			config_file: dir.join( "config.yaml" ),
			secret_file: dir.join( "secret.key" ),
			app_dir: dir.join( "app" ),
			static_dir: dir.join( "static" ),
			language_file: dir.join( "language.yaml" ),
		}
	}

	/// `docker/rotate-key.sh` runs the command again to finish a rotation that
	/// was cut short, and the key may be swapped in by then (CRYPTO-30).
	#[test]
	fn rotating_with_a_supplied_key_can_be_run_again_to_finish() {
		let dir = tempfile::tempdir().unwrap();
		let layout = layout( dir.path() );
		std::fs::create_dir_all( &layout.app_dir ).unwrap();
		let old = Key::random();
		let options = Options { root: old.clone() , encrypt: true , migrations: CONTROL_MIGRATIONS };
		drop( Store::open( &layout.control_database() , &options ).unwrap() );
		let next = dir.path().join( "next.key" );
		let new = Key::random();
		std::fs::write( &next , format!( "{}\n" , new.to_hex() ) ).unwrap();

		let first = rotate( &layout , &old , true , Some( &next ) ).unwrap();
		assert!( first.data_only && first.databases >= 1 );
		assert!( layout.rotation_pending() , "the marker stays until the caller swaps the key" );

		// The same command again, key not yet swapped: it resumes.
		let again = rotate( &layout , &old , true , Some( &next ) ).unwrap();
		assert_eq!( again.databases , 0 );

		// The caller swaps the key in, and the command is run once more.
		std::fs::write( &layout.secret_file , format!( "{}\n" , new.to_hex() ) ).unwrap();
		let swapped = crate::config::secret::read( &layout.secret_file ).unwrap();
		rotate( &layout , &swapped , true , Some( &next ) ).unwrap();
		finish_rotation( &layout ).unwrap();
		assert!( !layout.rotation_pending() );
		let opened = Options { root: new , encrypt: true , migrations: CONTROL_MIGRATIONS };
		drop( Store::open( &layout.control_database() , &opened ).unwrap() );
	}
}
