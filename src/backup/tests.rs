//! Backups, exports and restores, end to end on real folders.

use std::fs;
use std::io::Cursor;
use std::path::{ Path , PathBuf };
use std::sync::Arc;

use tempfile::TempDir;

use super::container::{ Made , Restored };
use super::instance::InstanceRestored;
use super::*;
use crate::config::Layout;
use crate::db::{ CONTROL_MIGRATIONS , META , Options , Store };
use crate::errors::as_refusal;
use crate::instances::{ Registry , Status };

pub( crate ) fn key( byte: &str ) -> Key {
	Key::parse( &byte.repeat( 32 ) ).unwrap()
}

/// A deployment in a temporary folder: `secret.key`, a control database, and
/// whatever instances a test makes.
pub( crate ) struct World {
	pub dir: TempDir,
	pub layout: Layout,
	pub key: Key,
	pub registry: Registry,
}

pub( crate ) fn layout_in( dir: &Path ) -> Layout {
	Layout {
		project_dir: dir.to_path_buf(),
		config_file: dir.join( "config.yaml" ),
		secret_file: dir.join( "secret.key" ),
		app_dir: dir.join( "app" ),
		static_dir: dir.join( "static" ),
		language_file: dir.join( "language.yaml" ),
	}
}

pub( crate ) fn open_registry( layout: &Layout , key: &Key ) -> Registry {
	fs::create_dir_all( &layout.app_dir ).unwrap();
	let options = Options { root: key.clone() , encrypt: true , migrations: CONTROL_MIGRATIONS };
	let control = Store::open( &layout.control_database() , &options ).unwrap();
	Registry::load( Arc::new( control ) , &layout.app_dir , key.clone() , true , 8 ).unwrap()
}

pub( crate ) fn world( key_byte: &str ) -> World {
	let dir = tempfile::tempdir().unwrap();
	let layout = layout_in( dir.path() );
	let key = key( key_byte );
	fs::write( &layout.secret_file , format!( "{}\n" , key.to_hex() ) ).unwrap();
	let registry = open_registry( &layout , &key );
	World { dir , layout , key , registry }
}

impl World {
	/// An instance holding `name` in its database and one file in `storage/`.
	pub fn instance( &self , name: &str ) -> String {
		let fill = |_: &str , store: &Store| store.write( |tx| tx.put( META , "name" , &name ) );
		let iid = self.registry.create( name , fill ).unwrap().0.iid;
		let storage = self.registry.folder( &iid ).join( "storage/files" );
		fs::create_dir_all( &storage ).unwrap();
		fs::write( storage.join( "one" ) , format!( "bytes of {name}" ) ).unwrap();
		iid
	}

	pub fn name_in( &self , iid: &str ) -> Option<String> {
		let scope = self.registry.enter( iid ).unwrap().unwrap();
		scope.store.read( |tx| tx.get( META , "name" ) ).unwrap()
	}

	pub fn source( &self ) -> Source<'_> {
		Source { registry: &self.registry , layout: &self.layout , key: &self.key }
	}

	pub fn backup( &self , include_key: bool ) -> Made {
		let options = BackupOptions { include_key , ..BackupOptions::default() };
		create( &self.source() , &options ).unwrap()
	}
}

/// Every file under `dir` with its bytes, to tell whether anything changed.
fn tree( dir: &Path ) -> Vec<( PathBuf , Vec<u8> )> {
	let mut found = Vec::new();
	fn walk( dir: &Path , found: &mut Vec<( PathBuf , Vec<u8> )> ) {
		let Ok( entries ) = fs::read_dir( dir ) else { return };
		for entry in entries.flatten() {
			let path = entry.path();
			if path.is_dir() {
				walk( &path , found );
			} else {
				found.push( ( path.clone() , fs::read( &path ).unwrap() ) );
			}
		}
	}
	walk( dir , &mut found );
	found.sort();
	found
}

fn restore_bytes(
	layout: &Layout,
	key: &Key,
	bytes: &[ u8 ],
	options: &RestoreOptions,
) -> crate::errors::Result<Restored> {
	restore( layout , key , true , Cursor::new( bytes.to_vec() ) , options )
}

#[test]
fn a_backup_restores_into_an_empty_folder_and_reads_back() {
	let from = world( "ab" );
	let ( a , b ) = ( from.instance( "alpha" ) , from.instance( "beta" ) );
	let made = from.backup( false );
	assert!( made.path.file_name().unwrap().to_string_lossy().starts_with( "backup-" ) );
	assert_eq!( made.manifest.instances.len() , 2 );
	let bytes = fs::read( &made.path ).unwrap();

	let dir = tempfile::tempdir().unwrap();
	let layout = layout_in( dir.path() );
	let restored = restore_bytes( &layout , &from.key , &bytes , &RestoreOptions::default() ).unwrap();
	assert!( !restored.rekeyed && restored.set_aside.is_empty() );

	let registry = open_registry( &layout , &from.key );
	assert_eq!( registry.list().len() , 2 );
	for ( iid , name ) in [ ( &a , "alpha" ) , ( &b , "beta" ) ] {
		let scope = registry.enter( iid ).unwrap().unwrap();
		let stored: Option<String> = scope.store.read( |tx| tx.get( META , "name" ) ).unwrap();
		assert_eq!( stored.as_deref() , Some( name ) );
		let file = registry.folder( iid ).join( "storage/files/one" );
		assert_eq!( fs::read_to_string( file ).unwrap() , format!( "bytes of {name}" ) );
	}
}

#[test]
fn the_key_goes_in_only_when_asked() {
	let from = world( "ab" );
	from.instance( "alpha" );
	for ( include , expected ) in [ ( false , false ) , ( true , true ) ] {
		std::thread::sleep( std::time::Duration::from_millis( 1100 ) );
		let made = from.backup( include );
		let dir = tempfile::tempdir().unwrap();
		archive::unpack(
			fs::File::open( &made.path ).unwrap(),
			&dir.path().join( "x" ),
			|_ , _| true,
			|_| Ok( () ),
		)
		.unwrap();
		assert_eq!( dir.path().join( "x/secret.key" ).exists() , expected );
		assert_eq!( made.manifest.contains_key , expected );
	}
}

#[test]
fn a_backup_is_never_written_over_a_file() {
	let from = world( "ab" );
	from.instance( "alpha" );
	let target = from.dir.path().join( "mine.tar.gz" );
	fs::write( &target , b"keep me" ).unwrap();
	let options = BackupOptions { out: Some( target.clone() ) , ..BackupOptions::default() };
	assert!( create( &from.source() , &options ).is_err() );
	assert_eq!( fs::read( &target ).unwrap() , b"keep me" );
	let leftovers: Vec<_> = fs::read_dir( from.dir.path() )
		.unwrap()
		.flatten()
		.filter( |entry| entry.file_name().to_string_lossy().starts_with( ".backup-" ) )
		.collect();
	assert!( leftovers.is_empty() );
}

#[test]
fn a_damaged_backup_is_refused_and_nothing_changes() {
	let from = world( "ab" );
	from.instance( "alpha" );
	let bytes = fs::read( &from.backup( false ).path ).unwrap();

	// The target already holds a deployment.
	let target = world( "ab" );
	let iid = target.instance( "keep" );
	let key = target.key.clone();
	let layout = target.layout.clone();
	drop( target.registry );
	// Opened and closed once, so the file is as a stopped server leaves it.
	drop( open_registry( &layout , &key ) );
	let before = tree( &layout.app_dir );

	let mut cut = bytes.clone();
	cut.truncate( bytes.len() / 2 );
	let mut flipped = bytes.clone();
	let middle = flipped.len() / 2;
	flipped[ middle ] ^= 0xff;
	for damaged in [ cut , flipped , b"not a backup".to_vec() , Vec::new() ] {
		assert!( restore_bytes( &layout , &key , &damaged , &RestoreOptions::default() ).is_err() );
		assert_eq!( tree( &layout.app_dir ) , before );
	}
	let registry = open_registry( &layout , &key );
	let scope = registry.enter( &iid ).unwrap().unwrap();
	let stored: Option<String> = scope.store.read( |tx| tx.get( META , "name" ) ).unwrap();
	assert_eq!( stored.as_deref() , Some( "keep" ) );
}

#[test]
fn a_database_changed_inside_the_archive_is_refused() {
	let from = world( "ab" );
	let iid = from.instance( "alpha" );
	let other = from.instance( "beta" );
	let made = from.backup( false );
	let dir = tempfile::tempdir().unwrap();
	let inner = dir.path().join( "in" );
	let unpacked =
		archive::unpack( fs::File::open( &made.path ).unwrap() , &inner , |_ , _| true , |_| Ok( () ) )
			.unwrap();
	let database = inner.join( format!( "instances/{iid}/app.db" ) );
	let other_database = inner.join( format!( "instances/{other}/app.db" ) );
	// Another instance's database (sealed under another key), and garbage.
	let swaps = [ fs::read( &other_database ).unwrap() , vec![ 7u8; 100_000 ] ];
	for swapped in swaps {
		fs::write( &database , swapped ).unwrap();
		let mut tar = archive::writer( Vec::new() );
		let manifest = serde_json::to_vec( &unpacked.manifest ).unwrap();
		archive::append_bytes( &mut tar , archive::MANIFEST , &manifest ).unwrap();
		archive::append_file( &mut tar , "control.db" , &inner.join( "control.db" ) ).unwrap();
		for id in &unpacked.manifest.instances {
			let path = inner.join( format!( "instances/{id}/app.db" ) );
			archive::append_file( &mut tar , &format!( "instances/{id}/app.db" ) , &path ).unwrap();
		}
		let bytes = archive::finish( tar ).unwrap();

		let empty = tempfile::tempdir().unwrap();
		let layout = layout_in( empty.path() );
		assert!( restore_bytes( &layout , &from.key , &bytes , &RestoreOptions::default() ).is_err() );
		assert!( !layout.control_database().exists() );
		assert!( !layout.app_dir.join( "instances" ).exists() );
	}
}

#[test]
fn a_restore_sets_aside_what_was_there_and_never_touches_the_config() {
	let from = world( "ab" );
	let iid = from.instance( "alpha" );
	let bytes = fs::read( &from.backup( false ).path ).unwrap();
	fs::write( &from.layout.config_file , "server: {}\n" ).unwrap();

	let target = world( "ab" );
	target.instance( "old" );
	fs::write( &target.layout.config_file , "live: true\n" ).unwrap();
	let ( layout , key ) = ( target.layout.clone() , target.key.clone() );
	drop( target.registry );
	let restored = restore_bytes( &layout , &key , &bytes , &RestoreOptions::default() ).unwrap();
	assert_eq!( restored.set_aside.len() , 2 );
	for path in &restored.set_aside {
		assert!( path.exists() , "{}" , path.display() );
	}
	assert_eq!( fs::read_to_string( &layout.config_file ).unwrap() , "live: true\n" );
	let registry = open_registry( &layout , &key );
	assert_eq!( registry.list().len() , 1 );
	assert!( registry.get( &iid ).is_some() );
}

#[test]
fn a_backup_made_with_another_key_needs_that_key() {
	let from = world( "ab" );
	let iid = from.instance( "alpha" );
	let bytes = fs::read( &from.backup( false ).path ).unwrap();

	let dir = tempfile::tempdir().unwrap();
	let layout = layout_in( dir.path() );
	let other = key( "cd" );
	let refused = restore_bytes( &layout , &other , &bytes , &RestoreOptions::default() ).unwrap_err();
	assert!( format!( "{refused:#}" ).contains( "fingerprint" ) );
	assert!( !layout.control_database().exists() );

	let options = RestoreOptions { key_file: Some( from.key.clone() ) };
	let restored = restore_bytes( &layout , &other , &bytes , &options ).unwrap();
	assert!( restored.rekeyed );
	let registry = open_registry( &layout , &other );
	let scope = registry.enter( &iid ).unwrap().unwrap();
	let stored: Option<String> = scope.store.read( |tx| tx.get( META , "name" ) ).unwrap();
	assert_eq!( stored.as_deref() , Some( "alpha" ) );
}

#[test]
fn a_running_server_is_not_restored_over() {
	let from = world( "ab" );
	from.instance( "alpha" );
	let bytes = fs::read( &from.backup( false ).path ).unwrap();
	let target = world( "ab" );
	let before = tree( &target.layout.app_dir );
	// Its control database is open: the server is running.
	let refused =
		restore_bytes( &target.layout , &target.key , &bytes , &RestoreOptions::default() ).unwrap_err();
	assert!( format!( "{refused:#}" ).contains( "running" ) );
	assert_eq!( tree( &target.layout.app_dir ).len() , before.len() );
}

#[test]
fn a_backup_taken_while_the_server_writes_is_consistent() {
	let from = world( "ab" );
	let iid = from.instance( "alpha" );
	let scope = from.registry.enter( &iid ).unwrap().unwrap();
	let stop = Arc::new( std::sync::atomic::AtomicBool::new( false ) );
	let writer = {
		let ( store , stop ) = ( scope.store.clone() , stop.clone() );
		std::thread::spawn( move || {
			let mut count = 0u64;
			while !stop.load( std::sync::atomic::Ordering::Relaxed ) {
				count += 1;
				store.write( |tx| tx.put( META , "counter" , &count ) ).unwrap();
			}
		} )
	};
	let made = from.backup( false );
	stop.store( true , std::sync::atomic::Ordering::Relaxed );
	writer.join().unwrap();
	let dir = tempfile::tempdir().unwrap();
	let layout = layout_in( dir.path() );
	restore_bytes( &layout , &from.key , &fs::read( &made.path ).unwrap() , &RestoreOptions::default() )
		.unwrap();
	let registry = open_registry( &layout , &from.key );
	let restored = registry.enter( &iid ).unwrap().unwrap();
	let counter: Option<u64> = restored.store.read( |tx| tx.get( META , "counter" ) ).unwrap();
	assert!( counter.is_some() );
}

// ---------------------------------------------------------------------------
// One instance

fn export_bytes( world: &World , iid: &str , include_key: bool ) -> Vec<u8> {
	let export = export_instance( &world.registry , &world.key , iid , include_key ).unwrap();
	let mut out = Vec::new();
	export.write_to( &mut out ).unwrap();
	out
}

fn restore_instance_bytes(
	world: &World,
	bytes: &[ u8 ],
	options: &RestoreInstanceOptions,
) -> crate::errors::Result<InstanceRestored> {
	restore_instance( &world.registry , &world.key , Cursor::new( bytes.to_vec() ) , options )
}

#[test]
fn an_exported_instance_restores_over_itself() {
	let world = world( "ab" );
	let iid = world.instance( "alpha" );
	let other = world.instance( "beta" );
	let bytes = export_bytes( &world , &iid , false );

	// Change the instance, then put the export back over it.
	let scope = world.registry.enter( &iid ).unwrap().unwrap();
	scope.store.write( |tx| tx.put( META , "name" , &"changed" ) ).unwrap();
	fs::write( world.registry.folder( &iid ).join( "storage/files/one" ) , "changed" ).unwrap();
	fs::write( world.registry.folder( &iid ).join( "storage/files/extra" ) , "new" ).unwrap();
	drop( scope );
	assert_eq!( world.name_in( &iid ).as_deref() , Some( "changed" ) );

	let restored =
		restore_instance_bytes( &world , &bytes , &RestoreInstanceOptions::default() ).unwrap();
	assert_eq!( restored.iid , iid );
	assert!( restored.set_aside.join( "storage/files/extra" ).exists() );
	assert_eq!( world.registry.get( &iid ).unwrap().status , Status::Active );
	// The registry may have the old store open: look through a fresh scope.
	assert_eq!( world.name_in( &iid ).as_deref() , Some( "alpha" ) );
	let file = world.registry.folder( &iid ).join( "storage/files/one" );
	assert_eq!( fs::read_to_string( file ).unwrap() , "bytes of alpha" );
	assert!( !world.registry.folder( &iid ).join( "storage/files/extra" ).exists() );
	assert_eq!( world.name_in( &other ).as_deref() , Some( "beta" ) );
}

#[test]
fn an_instance_export_of_another_instance_is_refused() {
	let world = world( "ab" );
	let ( a , b ) = ( world.instance( "alpha" ) , world.instance( "beta" ) );
	let bytes = export_bytes( &world , &a , false );
	let options = RestoreInstanceOptions { instance: Some( b.clone() ) , ..Default::default() };
	assert!( restore_instance_bytes( &world , &bytes , &options ).is_err() );
	assert_eq!( world.name_in( &b ).as_deref() , Some( "beta" ) );
}

#[test]
fn a_damaged_instance_export_changes_nothing() {
	let world = world( "ab" );
	let iid = world.instance( "alpha" );
	let bytes = export_bytes( &world , &iid , false );
	let before = tree( &world.registry.folder( &iid ).join( "storage" ) );
	let mut cut = bytes.clone();
	cut.truncate( bytes.len() - 40 );
	let mut flipped = bytes.clone();
	let middle = flipped.len() / 2;
	flipped[ middle ] ^= 0xff;
	for damaged in [ cut , flipped , b"nope".to_vec() ] {
		assert!(
			restore_instance_bytes( &world , &damaged , &RestoreInstanceOptions::default() ).is_err()
		);
		assert_eq!( world.registry.get( &iid ).unwrap().status , Status::Active );
		assert_eq!( world.name_in( &iid ).as_deref() , Some( "alpha" ) );
		assert_eq!( tree( &world.registry.folder( &iid ).join( "storage" ) ) , before );
	}
}

#[test]
fn a_restore_waits_for_requests_inside_and_gives_up_without_changing_anything() {
	let world = world( "ab" );
	let iid = world.instance( "alpha" );
	let bytes = export_bytes( &world , &iid , false );
	let scope = world.registry.enter( &iid ).unwrap().unwrap();
	scope.store.write( |tx| tx.put( META , "name" , &"changed" ) ).unwrap();
	let options = RestoreInstanceOptions {
		patience: Some( std::time::Duration::from_millis( 50 ) ),
		..Default::default()
	};
	let refused = restore_instance_bytes( &world , &bytes , &options ).unwrap_err();
	assert_eq!( as_refusal( &refused ).unwrap().status , 409 );
	assert_eq!( world.registry.get( &iid ).unwrap().status , Status::Active );
	drop( scope );
	assert_eq!( world.name_in( &iid ).as_deref() , Some( "changed" ) );
	restore_instance_bytes( &world , &bytes , &RestoreInstanceOptions::default() ).unwrap();
	assert_eq!( world.name_in( &iid ).as_deref() , Some( "alpha" ) );
}

#[test]
fn an_instance_that_is_offline_answers_503() {
	let world = world( "ab" );
	let iid = world.instance( "alpha" );
	let bytes = export_bytes( &world , &iid , false );
	world
		.registry
		.update( &iid , |row| {
			row.status = Status::Offline;
			Ok( () )
		} )
		.unwrap();
	let refused =
		restore_instance_bytes( &world , &bytes , &RestoreInstanceOptions::default() ).unwrap_err();
	assert_eq!(
		as_refusal( &refused ).unwrap().sent_code(),
		Some( crate::errors::code::INSTANCE_OFFLINE )
	);
}

#[test]
fn a_purged_instance_has_no_export_and_an_archived_one_does() {
	let world = world( "ab" );
	let iid = world.instance( "alpha" );
	world
		.registry
		.update( &iid , |row| {
			row.status = Status::Archived;
			Ok( () )
		} )
		.unwrap();
	assert!( !export_bytes( &world , &iid , true ).is_empty() );
	world
		.registry
		.update( &iid , |row| {
			row.status = Status::Purged;
			Ok( () )
		} )
		.unwrap();
	let refused = export_instance( &world.registry , &world.key , &iid , false ).err().unwrap();
	assert_eq!( as_refusal( &refused ).unwrap().status , 410 );
}

#[test]
fn an_export_carries_the_instance_key_only_when_asked() {
	let world = world( "ab" );
	let iid = world.instance( "alpha" );
	for ( include , expected ) in [ ( false , false ) , ( true , true ) ] {
		let bytes = export_bytes( &world , &iid , include );
		let dir = tempfile::tempdir().unwrap();
		let unpacked =
			archive::unpack( Cursor::new( bytes ) , &dir.path().join( "x" ) , |_ , _| true , |_| Ok( () ) )
				.unwrap();
		assert_eq!( unpacked.files.contains( "instance.key" ) , expected );
		assert!( !unpacked.files.contains( "secret.key" ) );
		if expected {
			let text = fs::read_to_string( dir.path().join( "x/instance.key" ) ).unwrap();
			assert_eq!( Key::parse( &text ).unwrap() , world.registry.root_key( &iid ) );
		}
	}
}

#[test]
fn an_export_restores_into_a_container_with_another_key() {
	let from = world( "ab" );
	let iid = from.instance( "alpha" );
	let packed = export_bytes( &from , &iid , true );
	let plain = export_bytes( &from , &iid , false );
	let backup = fs::read( &from.backup( false ).path ).unwrap();

	// The same instance, in a container whose secret.key is not the first one.
	let dir = tempfile::tempdir().unwrap();
	let layout = layout_in( dir.path() );
	let other = key( "cd" );
	let options = RestoreOptions { key_file: Some( from.key.clone() ) };
	restore_bytes( &layout , &other , &backup , &options ).unwrap();
	let to = World { registry: open_registry( &layout , &other ) , key: other , layout , dir };
	to.registry
		.enter( &iid )
		.unwrap()
		.unwrap()
		.store
		.write( |tx| tx.put( META , "name" , &"changed" ) )
		.unwrap();

	// Neither the key nor the file it was made with: refused.
	let refused =
		restore_instance_bytes( &to , &plain , &RestoreInstanceOptions::default() ).unwrap_err();
	assert!( format!( "{refused:#}" ).contains( "fingerprint" ) );
	assert_eq!( to.name_in( &iid ).as_deref() , Some( "changed" ) );
	// With the key file, or with the instance's own key in the export.
	let with_file =
		RestoreInstanceOptions { key_file: Some( from.key.clone() ) , ..Default::default() };
	for ( bytes , options ) in [ ( &plain , &with_file ) , ( &packed , &RestoreInstanceOptions::default() ) ] {
		to.registry
			.enter( &iid )
			.unwrap()
			.unwrap()
			.store
			.write( |tx| tx.put( META , "name" , &"changed" ) )
			.unwrap();
		let restored = restore_instance_bytes( &to , bytes , options ).unwrap();
		assert!( restored.rekeyed );
		assert_eq!( to.name_in( &iid ).as_deref() , Some( "alpha" ) );
	}
}

#[test]
fn a_manifest_that_does_not_say_its_schema_is_refused() {
	let written = serde_json::to_value( Manifest::for_test() ).unwrap();
	let read = |change: &dyn Fn( &mut serde_json::Map<String , serde_json::Value> )| {
		let mut changed = written.as_object().unwrap().clone();
		change( &mut changed );
		serde_json::from_value::<Manifest>( changed.into() ).unwrap().check_schema( "backup" )
	};
	assert!( read( &|_| {} ).is_ok() );
	let missing = read( &|manifest| drop( manifest.remove( "schema_version" ) ) ).unwrap_err();
	assert!( missing.to_string().contains( "no schema_version" ) , "{missing}" );
	let newer = read( &|manifest| {
		manifest.insert( "schema_version".into() , ( newest_schema() + 1 ).into() );
	} );
	assert!( newer.unwrap_err().to_string().contains( "newer version" ) );
}

#[test]
fn a_stamp_that_is_taken_gets_a_number_from_two() {
	let first = free_stamp( |_| false );
	let third = free_stamp( |stamp| !stamp.ends_with( "-3" ) || stamp.matches( '-' ).count() == 1 );
	assert_eq!( first.matches( '-' ).count() , 1 , "{first}" );
	assert!( third.ends_with( "-3" ) , "{third}" );
	let second = free_stamp( |stamp| stamp.matches( '-' ).count() == 1 );
	assert!( second.ends_with( "-2" ) , "{second}" );
}
