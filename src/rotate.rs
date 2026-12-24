//! Key rotation (spec 07 CRYPTO-25 to CRYPTO-30, CFG-47): every database, file
//! key, webhook secret, two-factor secret and log line is sealed again under a
//! new `secret.key`, in an order that can be stopped anywhere and finished
//! afterwards.
//!
//! The order (CRYPTO-28): stage copies in `.rotate/` and read them back; write
//! `secret.key.next`; create the marker `.rotate/pending` (the point of no
//! return); move the staged files over the live ones; keep the old key as
//! `secret.key.retired-<stamp>`, rename the new one in, remove the marker and the
//! staging. Anything that finds the marker finishes forward ([`finish`]).
//!
//! An instance's root key is derived from `secret.key` (INST-11), so a new
//! `secret.key` gives every instance a new root: each database is sealed again
//! from the old root to the new one.

use std::fs::{ self , File , OpenOptions };
use std::io::{ BufWriter , Write };
use std::path::{ Path , PathBuf };

use serde::{ Deserialize , Serialize };

use crate::config::Layout;
use crate::db::{
	CONTROL_MIGRATIONS , INSTANCE_MIGRATIONS , SealedField , check_file , create_private_dir,
	is_open_elsewhere , rekey_file , set_private,
};
use crate::encryption::Key;
use crate::errors::Result;
use crate::instances::is_iid;
use crate::time::Time;

/// The fields that hold a recoverable secret and are sealed on their own, so
/// they are moved to the new key even without `encrypt_at_rest` (CRYPTO-26,
/// CRYPTO-27).
pub fn sealed_fields() -> Vec<SealedField> {
	#[allow( unused_mut )]
	let mut fields = Vec::new();
	fields.push( SealedField { bucket: crate::db::USERS , field: "totp_secret" , purpose: "totp" } );
	fields.push( SealedField { bucket: crate::db::USERS , field: "totp_pending" , purpose: "totp" } );
	fields.push( crate::models::webhooks::SEALED_FIELD );
	fields.push( crate::models::files::SEALED_FIELD );
	fields.extend( crate::models::social::media::SEALED_FIELDS );
	fields.push( crate::federation::keys::SEALED_FIELD );
	fields
}

/// What the marker holds: enough to finish without being told anything.
#[derive( Debug , Serialize , Deserialize )]
struct Marker {
	old_fingerprint: String,
	new_fingerprint: String,
	started: Time,
}

/// How a rotation takes the new key.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Mode {
	/// The key is written beside `secret.key` and swapped in at the end.
	Full,
	/// The caller supplied the key and swaps it in itself (the container,
	/// where `secret.key` is read-only, CRYPTO-30): the rotation stops once
	/// the data is moved, with the marker left in place.
	DataOnly,
}

/// What a rotation did.
#[derive( Debug , Clone , Default )]
pub struct Rotated {
	pub databases: usize,
	pub log_files: usize,
}

/// A point between two steps, where a stop leaves a state [`finish`] can
/// carry forward or undo.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Step {
	Staged,
	NextWritten,
	MarkerWritten,
	Moved,
	Retired,
	KeySwapped,
	MarkerRemoved,
	Cleaned,
}

pub fn next_key_file( layout: &Layout ) -> PathBuf {
	layout.secret_file.with_file_name( "secret.key.next" )
}

/// Moves the deployment to `new`, with the server stopped (CRYPTO-25).
/// `encrypt` is `server.encrypt_at_rest`.
pub fn rotate( layout: &Layout , old: &Key , new: &Key , encrypt: bool , mode: Mode ) -> Result<Rotated> {
	run( layout , old , new , encrypt , mode , &mut |_| Ok( () ) )
}

fn run(
	layout: &Layout,
	old: &Key,
	new: &Key,
	encrypt: bool,
	mode: Mode,
	after: &mut dyn FnMut( Step ) -> Result<()>,
) -> Result<Rotated> {
	if mode == Mode::DataOnly && layout.rotation_pending() {
		return resume( layout , new , after );
	}
	anyhow::ensure!( old != new , "the new key is the current key: nothing to rotate" );
	anyhow::ensure!(
		!layout.rotation_pending(),
		"a rotation is pending in {}: finish it first",
		layout.rotate_dir().display()
	);
	ensure_stopped( layout )?;
	let staging = layout.rotate_dir();
	if staging.exists() {
		// No marker: what an earlier attempt staged was never committed.
		fs::remove_dir_all( &staging )?;
	}
	create_private_dir( &staging )?;
	let staged = stage( layout , old , new , encrypt , &staging );
	let rotated = match staged {
		Ok( rotated ) => rotated,
		Err( err ) => {
			let _ = fs::remove_dir_all( &staging );
			return Err( err );
		}
	};
	after( Step::Staged )?;
	// Past here the staging is kept: only `finish` clears it.
	ensure_stopped( layout )?;
	if mode == Mode::Full {
		write_next_key( layout , new )?;
		after( Step::NextWritten )?;
	}
	write_marker(
		layout,
		&Marker {
			old_fingerprint: old.fingerprint(),
			new_fingerprint: new.fingerprint(),
			started: Time::now(),
		},
	)?;
	after( Step::MarkerWritten )?;
	forward( layout , mode == Mode::Full , after )?;
	Ok( rotated )
}

/// Carries on a rotation whose key the caller supplies again (CRYPTO-30): what
/// is still staged is moved, and the caller swaps the key in. The key may
/// already be in place, when only the caller's last step was cut short.
fn resume(
	layout: &Layout,
	new: &Key,
	after: &mut dyn FnMut( Step ) -> Result<()>,
) -> Result<Rotated> {
	ensure_stopped( layout )?;
	let marker = read_marker( layout )?;
	anyhow::ensure!(
		new.fingerprint() == marker.new_fingerprint,
		"a rotation to another key (fingerprint {}) is pending in {}: finish it first",
		marker.new_fingerprint,
		layout.rotate_dir().display()
	);
	forward( layout , false , after )?;
	Ok( Rotated::default() )
}

fn ensure_stopped( layout: &Layout ) -> Result<()> {
	anyhow::ensure!(
		!is_open_elsewhere( &layout.control_database() ),
		"the server is running: it holds the old key in memory -- stop it first"
	);
	Ok( () )
}

/// The instance folders: names shaped like an id, so what a restore set aside
/// is left alone.
fn instance_ids( app_dir: &Path ) -> Vec<String> {
	let mut ids: Vec<String> = fs::read_dir( app_dir.join( "instances" ) )
		.into_iter()
		.flatten()
		.flatten()
		.filter( |entry| entry.path().is_dir() )
		.filter_map( |entry| entry.file_name().into_string().ok() )
		.filter( |name| is_iid( name ) )
		.collect();
	ids.sort();
	ids
}

/// Step 1: copies, sealed again and read back (CRYPTO-28).
fn stage( layout: &Layout , old: &Key , new: &Key , encrypt: bool , staging: &Path ) -> Result<Rotated> {
	let fields = sealed_fields();
	let mut rotated = Rotated::default();
	let control = layout.control_database();
	if control.exists() {
		let copy = staging.join( "control.db" );
		fs::copy( &control , &copy )?;
		set_private( &copy )?;
		rekey_file( &copy , old , new , encrypt , &fields )?;
		check_file( &copy , new , encrypt , CONTROL_MIGRATIONS.len() )?;
		rotated.databases += 1;
	}
	rotated.log_files += reseal_logs( &layout.logs_dir() , &staging.join( "logs" ) , old , new , encrypt )?;
	for iid in instance_ids( &layout.app_dir ) {
		let folder = layout.app_dir.join( "instances" ).join( &iid );
		let database = folder.join( "app.db" );
		let staged = staging.join( "instances" ).join( &iid );
		if database.exists() {
			create_private_dir( &staged )?;
			let copy = staged.join( "app.db" );
			fs::copy( &database , &copy )?;
			set_private( &copy )?;
			let ( old_root , new_root ) = ( old.instance_root( &iid ) , new.instance_root( &iid ) );
			rekey_file( &copy , &old_root , &new_root , encrypt , &fields )?;
			check_file( &copy , &new_root , encrypt , INSTANCE_MIGRATIONS.len() )?;
			rotated.databases += 1;
		}
		let ( old_root , new_root ) = ( old.instance_root( &iid ) , new.instance_root( &iid ) );
		let resealed =
			reseal_logs( &folder.join( "logs" ) , &staged.join( "logs" ) , &old_root , &new_root , encrypt )?;
		rotated.log_files += resealed;
	}
	Ok( rotated )
}

/// Writes every day file of `from` into `to`, each line sealed again with the
/// `logs` subkey of the new root (CRYPTO-26). Nothing happens without
/// `encrypt_at_rest`: the lines are plain. A line that does not open is left
/// out, as the reader leaves it out.
fn reseal_logs( from: &Path , to: &Path , old: &Key , new: &Key , encrypt: bool ) -> Result<usize> {
	if !encrypt {
		return Ok( 0 );
	}
	let ( old_key , new_key ) = ( old.subkey( "logs" ) , new.subkey( "logs" ) );
	let days = crate::logs::list_days( from )?;
	let mut count = 0;
	for file in days.values().flatten() {
		create_private_dir( to )?;
		let name =
			file.path.file_name().ok_or_else( || anyhow::anyhow!( "a log file has no name" ) )?;
		let target = to.join( name );
		let out = BufWriter::new( File::create( &target )? );
		let write = |out: &mut dyn Write| -> Result<()> {
			let mut failed: Option<std::io::Error> = None;
			crate::logs::scan_day( file , &old_key , |json| {
				if failed.is_none() {
					let line = crate::logs::seal_line( Some( &new_key ) , json );
					failed = writeln!( out , "{line}" ).err();
				}
			} )?;
			failed.map_or( Ok( () ) , |err| Err( err.into() ) )
		};
		// Ended and synced by hand: this file replaces the live one, so a full
		// disk must fail the staging, not cut the log short.
		let out = if file.compressed {
			let mut gzip = flate2::write::GzEncoder::new( out , flate2::Compression::default() );
			write( &mut gzip )?;
			gzip.finish()?
		} else {
			let mut out = out;
			write( &mut out )?;
			out
		};
		out.into_inner().map_err( |err| err.into_error() )?.sync_all()?;
		set_private( &target )?;
		count += 1;
	}
	Ok( count )
}

fn write_next_key( layout: &Layout , new: &Key ) -> Result<()> {
	let path = next_key_file( layout );
	// No marker means no rotation was committed: a key left over is stale.
	let _ = fs::remove_file( &path );
	write_new_private( &path , format!( "{}\n" , new.to_hex() ).as_bytes() )
}

fn write_new_private( path: &Path , content: &[ u8 ] ) -> Result<()> {
	let mut options = OpenOptions::new();
	options.write( true ).create_new( true );
	#[cfg( unix )]
	std::os::unix::fs::OpenOptionsExt::mode( &mut options , 0o600 );
	let mut file = options.open( path )?;
	file.write_all( content )?;
	file.sync_all()?;
	Ok( () )
}

fn sync_dir( path: &Path ) -> Result<()> {
	#[cfg( unix )]
	File::open( path )?.sync_all()?;
	#[cfg( not( unix ) )]
	let _ = path;
	Ok( () )
}

/// Step 3: the point of no return.
fn write_marker( layout: &Layout , marker: &Marker ) -> Result<()> {
	let staging = layout.rotate_dir();
	sync_dir( &staging )?;
	write_new_private( &layout.rotation_marker() , &serde_json::to_vec( marker )? )?;
	sync_dir( &staging )
}

fn read_marker( layout: &Layout ) -> Result<Marker> {
	let path = layout.rotation_marker();
	serde_json::from_slice( &fs::read( &path )? )
		.map_err( |_| anyhow::anyhow!( "{} does not read" , path.display() ) )
}

/// Finishes a rotation that was cut short (CRYPTO-29, CFG-47). With no marker
/// nothing was committed: the staging is removed and nothing else changes.
/// With one, the staged files are moved over the live ones and the key is
/// swapped in, whatever is already done being skipped.
pub fn finish( layout: &Layout ) -> Result<()> {
	let staging = layout.rotate_dir();
	if !layout.rotation_pending() {
		if staging.exists() {
			fs::remove_dir_all( &staging )?;
		}
		return Ok( () );
	}
	ensure_stopped( layout )?;
	forward( layout , true , &mut |_| Ok( () ) )
}

/// Steps 4 and 5.
fn forward(
	layout: &Layout,
	swap_key: bool,
	after: &mut dyn FnMut( Step ) -> Result<()>,
) -> Result<()> {
	let staging = layout.rotate_dir();
	let marker = read_marker( layout )?;
	for staged in staged_files( &staging , &layout.rotation_marker() )? {
		let relative = staged
			.strip_prefix( &staging )
			.map_err( |_| anyhow::anyhow!( "a staged file is outside" ) )?;
		let live = layout.app_dir.join( relative );
		if let Some( folder ) = live.parent() {
			create_private_dir( folder )?;
		}
		fs::rename( &staged , &live )?;
		after( Step::Moved )?;
	}
	if !swap_key {
		return Ok( () );
	}
	swap_key_in( layout , &marker , after )?;
	fs::remove_file( layout.rotation_marker() )?;
	after( Step::MarkerRemoved )?;
	sync_dir( &staging )?;
	fs::remove_dir_all( &staging )?;
	after( Step::Cleaned )
}

/// The files left in the staging, other than the marker, by path.
fn staged_files( staging: &Path , marker: &Path ) -> Result<Vec<PathBuf>> {
	fn walk( dir: &Path , found: &mut Vec<PathBuf> ) -> Result<()> {
		for entry in fs::read_dir( dir )? {
			let entry = entry?;
			let kind = entry.file_type()?;
			if kind.is_dir() {
				walk( &entry.path() , found )?;
			} else if kind.is_file() {
				found.push( entry.path() );
			}
		}
		Ok( () )
	}
	let mut found = Vec::new();
	walk( staging , &mut found )?;
	found.retain( |path| path != marker );
	found.sort();
	Ok( found )
}

/// Step 5: the old key is kept, the new one takes its place.
fn swap_key_in(
	layout: &Layout,
	marker: &Marker,
	after: &mut dyn FnMut( Step ) -> Result<()>,
) -> Result<()> {
	let next = next_key_file( layout );
	let current = crate::config::secret::read( &layout.secret_file )?;
	if !next.exists() {
		anyhow::ensure!(
			current.fingerprint() == marker.new_fingerprint,
			"{} is missing, and secret.key is not the new key (fingerprint {}): the rotation cannot finish without it",
			next.display(),
			marker.new_fingerprint
		);
		return Ok( () );
	}
	let new = crate::config::secret::read( &next )?;
	anyhow::ensure!(
		new.fingerprint() == marker.new_fingerprint,
		"{} is not the key this rotation was staged for",
		next.display()
	);
	if current.fingerprint() == marker.old_fingerprint {
		retire( &layout.secret_file , &current )?;
		after( Step::Retired )?;
	}
	fs::rename( &next , &layout.secret_file )?;
	sync_dir( layout.secret_file.parent().unwrap_or( Path::new( "." ) ) )?;
	after( Step::KeySwapped )
}

/// Keeps the old key as `secret.key.retired-<UTC stamp>`, unless it is kept
/// already, and never over another file.
fn retire( secret: &Path , old: &Key ) -> Result<()> {
	let folder = secret.parent().unwrap_or( Path::new( "." ) );
	let text = format!( "{}\n" , old.to_hex() );
	for entry in fs::read_dir( folder )?.flatten() {
		let name = entry.file_name();
		if name.to_string_lossy().starts_with( "secret.key.retired-" )
			&& fs::read_to_string( entry.path() ).is_ok_and( |kept| kept == text )
		{
			return Ok( () );
		}
	}
	let stamp = Time::now().stamp();
	for attempt in 0..100 {
		let name = if attempt == 0 {
			format!( "secret.key.retired-{stamp}" )
		} else {
			format!( "secret.key.retired-{stamp}-{attempt}" )
		};
		match write_new_private( &folder.join( name ) , text.as_bytes() ) {
			Ok( () ) => return sync_dir( folder ),
			Err( err ) if is_taken( &err ) => continue,
			Err( err ) => return Err( err ),
		}
	}
	anyhow::bail!( "could not find a name for the retired key" )
}

fn is_taken( err: &anyhow::Error ) -> bool {
	err.downcast_ref::<std::io::Error>()
		.is_some_and( |io| io.kind() == std::io::ErrorKind::AlreadyExists )
}

#[cfg( test )]
mod tests {
	use std::cell::Cell;

	use super::*;
	use crate::backup::tests::{ World , key , world };
	use crate::db::{ META , Options , Store };

	/// A deployment with two instances, then closed so it can be rotated.
	fn deployment() -> ( World , Vec<String> ) {
		let world = world( "ab" );
		let iids = vec![ world.instance( "alpha" ) , world.instance( "beta" ) ];
		world
			.registry
			.control()
			.store
			.write( |tx| tx.put( META , "control_note" , &"in control" ) )
			.unwrap();
		write_log( &world.layout.logs_dir() , &world.key , "control line" );
		for iid in &iids {
			let folder = world.layout.app_dir.join( "instances" ).join( iid ).join( "logs" );
			write_log( &folder , &world.key.instance_root( iid ) , "line" );
		}
		( world , iids )
	}

	fn write_log( dir: &Path , root: &Key , text: &str ) {
		fs::create_dir_all( dir ).unwrap();
		let key = root.subkey( "logs" );
		let line = crate::logs::seal_line( Some( &key ) , &format!( "{{\"message\":\"{text}\"}}" ) );
		fs::write( dir.join( "2026-01-31.jsonl" ) , format!( "{line}\n" ) ).unwrap();
	}

	fn read_log( dir: &Path , root: &Key ) -> Vec<String> {
		let key = root.subkey( "logs" );
		let mut found = Vec::new();
		for file in crate::logs::list_days( dir ).unwrap().values().flatten() {
			crate::logs::scan_day( file , &key , |json| found.push( json.to_string() ) ).unwrap();
		}
		found
	}

	fn read_control( layout: &Layout , key: &Key ) -> Option<String> {
		let options = Options { root: key.clone() , encrypt: true , migrations: CONTROL_MIGRATIONS };
		let store = Store::open( &layout.control_database() , &options ).ok()?;
		store.read( |tx| tx.get( META , "control_note" ) ).ok()?
	}

	fn read_instance( layout: &Layout , key: &Key , iid: &str ) -> Option<String> {
		let options = Options {
			root: key.instance_root( iid ),
			encrypt: true,
			migrations: INSTANCE_MIGRATIONS,
		};
		let path = layout.app_dir.join( "instances" ).join( iid ).join( "app.db" );
		let store = Store::open( &path , &options ).ok()?;
		store.read( |tx| tx.get( META , "name" ) ).ok()?
	}

	/// Everything reads under `key`, and nothing under `other`.
	fn assert_under( layout: &Layout , iids: &[ String ] , key: &Key , other: &Key ) {
		assert_eq!( read_control( layout , key ).as_deref() , Some( "in control" ) );
		assert_eq!( read_control( layout , other ) , None );
		for ( iid , name ) in iids.iter().zip( [ "alpha" , "beta" ] ) {
			assert_eq!( read_instance( layout , key , iid ).as_deref() , Some( name ) );
			assert_eq!( read_instance( layout , other , iid ) , None );
			let folder = layout.app_dir.join( "instances" ).join( iid ).join( "logs" );
			assert_eq!( read_log( &folder , &key.instance_root( iid ) ) , [ "{\"message\":\"line\"}" ] );
			assert!( read_log( &folder , &other.instance_root( iid ) ).is_empty() );
		}
		assert_eq!( read_log( &layout.logs_dir() , key ) , [ "{\"message\":\"control line\"}" ] );
	}

	fn secret( layout: &Layout ) -> Key {
		crate::config::secret::read( &layout.secret_file ).unwrap()
	}

	fn retired( layout: &Layout ) -> Vec<PathBuf> {
		let mut found: Vec<PathBuf> = fs::read_dir( layout.secret_file.parent().unwrap() )
			.unwrap()
			.flatten()
			.map( |entry| entry.path() )
			.filter( |path| path.to_string_lossy().contains( "secret.key.retired-" ) )
			.collect();
		found.sort();
		found
	}

	fn assert_finished( layout: &Layout , iids: &[ String ] , old: &Key , new: &Key ) {
		assert_eq!( &secret( layout ) , new );
		assert!( !layout.rotate_dir().exists() );
		assert!( !next_key_file( layout ).exists() );
		let kept = retired( layout );
		assert_eq!( kept.len() , 1 , "{kept:?}" );
		assert_eq!( Key::parse( &fs::read_to_string( &kept[ 0 ] ).unwrap() ).unwrap() , *old );
		assert_under( layout , iids , new , old );
	}

	#[test]
	fn a_rotation_moves_every_database_and_log_to_the_new_key() {
		let ( world , iids ) = deployment();
		let ( layout , old ) = ( world.layout.clone() , world.key.clone() );
		drop( world.registry );
		let new = key( "cd" );
		let rotated = rotate( &layout , &old , &new , true , Mode::Full ).unwrap();
		assert_eq!( rotated.databases , 3 );
		assert_finished( &layout , &iids , &old , &new );
		#[cfg( unix )]
		{
			use std::os::unix::fs::PermissionsExt;
			let mode = fs::metadata( &layout.secret_file ).unwrap().permissions().mode() & 0o777;
			assert_eq!( mode & 0o077 , 0 );
			let mode = fs::metadata( &retired( &layout )[ 0 ] ).unwrap().permissions().mode() & 0o777;
			assert_eq!( mode & 0o077 , 0 );
		}
	}

	#[test]
	fn a_rotation_refuses_a_running_server_and_the_same_key() {
		let ( world , _ ) = deployment();
		let new = key( "cd" );
		let refused = rotate( &world.layout , &world.key , &new , true , Mode::Full ).unwrap_err();
		assert!( format!( "{refused:#}" ).contains( "running" ) );
		assert!( !world.layout.rotate_dir().exists() );
		let refused = rotate( &world.layout , &world.key , &world.key , true , Mode::Full ).unwrap_err();
		assert!( format!( "{refused:#}" ).contains( "nothing to rotate" ) );
	}

	#[test]
	fn a_pending_rotation_blocks_another() {
		let ( world , _ ) = deployment();
		let ( layout , old ) = ( world.layout.clone() , world.key.clone() );
		drop( world.registry );
		fs::create_dir_all( layout.rotate_dir() ).unwrap();
		fs::write( layout.rotation_marker() , "x" ).unwrap();
		assert!( rotate( &layout , &old , &key( "cd" ) , true , Mode::Full ).is_err() );
	}

	/// Stops after the `stop`th step; a stop is an error that leaves the
	/// folders as they are, as a crash does.
	fn crashing_rotation( layout: &Layout , old: &Key , new: &Key , stop: usize ) -> ( bool , usize ) {
		let count = Cell::new( 0 );
		let result = run( layout , old , new , true , Mode::Full , &mut |_| {
			count.set( count.get() + 1 );
			if count.get() == stop {
				anyhow::bail!( "crash" );
			}
			Ok( () )
		} );
		( result.is_ok() , count.get() )
	}

	/// Runs `one` for each stop at the same time: they share nothing, and
	/// nearly all their time is spent waiting for the disk. Answers which
	/// stops came after the last step, so nothing was cut short.
	fn at_every_stop( one: impl Fn( usize ) -> bool + Sync ) -> Vec<bool> {
		const STOPS: usize = 16;
		std::thread::scope( |scope| {
			let running: Vec<_> = ( 1..=STOPS )
				.map( |stop| {
					scope.spawn( {
						let one = &one;
						move || one( stop )
					} )
				} )
				.collect();
			running.into_iter().map( |run| run.join().unwrap() ).collect()
		} )
	}

	#[test]
	fn a_rotation_cut_short_between_any_two_steps_is_finished_or_undone() {
		let whole = at_every_stop( |stop| {
			let ( world , iids ) = deployment();
			let ( layout , old ) = ( world.layout.clone() , world.key.clone() );
			drop( world.registry );
			let new = key( "cd" );
			let ( finished , _ ) = crashing_rotation( &layout , &old , &new , stop );
			if finished {
				assert_finished( &layout , &iids , &old , &new );
				return true;
			}
			// The server starts again and finishes what was begun.
			finish( &layout ).unwrap();
			if secret( &layout ) != new {
				// Nothing was committed: the old key still opens everything,
				// nothing is left to finish, and a new attempt works.
				assert!( !layout.rotate_dir().exists() , "stop {stop}" );
				assert_under( &layout , &iids , &old , &new );
				rotate( &layout , &old , &new , true , Mode::Full ).unwrap();
			}
			assert_finished( &layout , &iids , &old , &new );
			// Finishing again changes nothing.
			finish( &layout ).unwrap();
			assert_eq!( secret( &layout ) , new );
			false
		} );
		assert!( !whole[ 7 ] , "at least eight stops cut it short" );
		assert!( whole[ 15 ] , "the last stop is past the end, so every step was covered" );
	}

	#[test]
	fn a_crash_while_staging_leaves_nothing_behind_after_finish() {
		let ( world , iids ) = deployment();
		let ( layout , old ) = ( world.layout.clone() , world.key.clone() );
		drop( world.registry );
		fs::create_dir_all( layout.rotate_dir().join( "instances" ) ).unwrap();
		fs::write( layout.rotate_dir().join( "control.db" ) , "half a copy" ).unwrap();
		finish( &layout ).unwrap();
		assert!( !layout.rotate_dir().exists() );
		assert_under( &layout , &iids , &old , &key( "cd" ) );
	}

	#[test]
	fn a_retired_key_is_never_written_over() {
		let ( world , iids ) = deployment();
		let ( layout , old ) = ( world.layout.clone() , world.key.clone() );
		drop( world.registry );
		let squatter = layout
			.secret_file
			.with_file_name( format!( "secret.key.retired-{}" , Time::now().stamp() ) );
		fs::write( &squatter , "something else\n" ).unwrap();
		let new = key( "cd" );
		rotate( &layout , &old , &new , true , Mode::Full ).unwrap();
		assert_eq!( fs::read_to_string( &squatter ).unwrap() , "something else\n" );
		assert_eq!( retired( &layout ).len() , 2 );
		assert_under( &layout , &iids , &new , &old );
	}

	#[test]
	fn data_only_leaves_the_key_swap_to_the_caller() {
		let ( world , iids ) = deployment();
		let ( layout , old ) = ( world.layout.clone() , world.key.clone() );
		drop( world.registry );
		let new = key( "cd" );
		rotate( &layout , &old , &new , true , Mode::DataOnly ).unwrap();
		assert_eq!( secret( &layout ) , old );
		assert!( layout.rotation_pending() );
		assert_under( &layout , &iids , &new , &old );
	}

	#[test]
	fn data_only_cut_short_anywhere_is_finished_by_running_it_again() {
		let whole = at_every_stop( |stop| {
			let ( world , iids ) = deployment();
			let ( layout , old ) = ( world.layout.clone() , world.key.clone() );
			drop( world.registry );
			let new = key( "cd" );
			let mut count = 0;
			let first = run( &layout , &old , &new , true , Mode::DataOnly , &mut |_| {
				count += 1;
				if count == stop {
					anyhow::bail!( "crash" );
				}
				Ok( () )
			} );
			let pending = layout.rotation_pending();
			if pending {
				let other = rotate( &layout , &old , &key( "ef" ) , true , Mode::DataOnly ).unwrap_err();
				assert!( format!( "{other:#}" ).contains( "another key" ) , "stop {stop}: {other:#}" );
			}
			rotate( &layout , &old , &new , true , Mode::DataOnly ).unwrap();
			assert_under( &layout , &iids , &new , &old );
			// The caller put the key in place and stopped before clearing up.
			fs::write( &layout.secret_file , format!( "{}\n" , new.to_hex() ) ).unwrap();
			rotate( &layout , &new , &new , true , Mode::DataOnly ).unwrap();
			assert_under( &layout , &iids , &new , &old );
			first.is_ok()
		} );
		assert!( !whole[ 3 ] , "at least four stops cut it short" );
		assert!( whole[ 15 ] , "the last stop is past the end, so every step was covered" );
	}
}
