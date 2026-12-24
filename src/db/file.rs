//! Work on whole database files: copying one, checking one, and moving one to
//! another key.

use std::panic::{ AssertUnwindSafe , catch_unwind };
use std::path::Path;

use redb::{ Database , ReadTransaction , ReadableDatabase , ReadableTable };
use serde_json::Value;

use super::{
	BUCKETS , Bucket , SCHEMA , SEALING , SEQUENCES , decode , encode , missing_table , open_database,
	rows_from , set_private,
};
use crate::encryption::Key;
use crate::errors::{ Context , Result };

/// A record field sealed on its own, whatever `encrypt_at_rest` says
/// (DATA-29).
#[derive( Debug , Clone , Copy )]
pub struct SealedField {
	pub bucket: Bucket,
	pub field: &'static str,
	pub purpose: &'static str,
}

/// Copies one moment of an open database into a new file.
pub( super ) fn copy( from: &Database , to: &Path ) -> Result<()> {
	anyhow::ensure!( !to.exists() , "{} already exists" , to.display() );
	let source = from.begin_read()?;
	let target = open_database( to )?;
	set_private( to )?;
	let write = target.begin_write()?;
	for table in BUCKETS.iter().map( |bucket| bucket.table() ).chain( [ SCHEMA ] ) {
		let mut copied = write.open_table( table )?;
		let original = match source.open_table( table ) {
			Ok( original ) => original,
			Err( err ) if missing_table( &err ) => continue,
			Err( err ) => return Err( err.into() ),
		};
		for row in original.iter()? {
			let ( key , value ) = row?;
			copied.insert( key.value() , value.value() )?;
		}
	}
	let mut copied = write.open_table( SEQUENCES )?;
	match source.open_table( SEQUENCES ) {
		Ok( original ) => {
			for row in original.iter()? {
				let ( name , last ) = row?;
				copied.insert( name.value() , last.value() )?;
			}
		}
		Err( err ) if missing_table( &err ) => {}
		Err( err ) => return Err( err.into() ),
	}
	drop( copied );
	write.commit()?;
	target.close()?;
	Ok( () )
}

pub( super ) fn schema_version( db: &Database ) -> Result<usize> {
	let tx = db.begin_read()?;
	let text = schema_text( &tx , "version" )?;
	text.parse().context( "the database's schema version does not read" )
}

fn schema_text( tx: &ReadTransaction , key: &str ) -> Result<String> {
	let table = tx.open_table( SCHEMA ).context( "this is not one of this server's databases" )?;
	let value = table.get( key.as_bytes() )?.map( |value| value.value().to_vec() );
	let value = value.with_context( || format!( "the database does not say its {key}" ) )?;
	Ok( String::from_utf8( value )? )
}

/// Whether something holds the database file open: a server is running. The
/// file is not opened as a database, so nothing in it changes. A file that is
/// not there is held by nobody.
pub fn is_open_elsewhere( path: &Path ) -> bool {
	let Ok( file ) = std::fs::File::open( path ) else { return false };
	// The database takes an exclusive lock on its file while it is open.
	matches!( file.try_lock() , Err( std::fs::TryLockError::WouldBlock ) )
}

/// Runs work on a file that may come from outside. redb panics on some damaged
/// pages; here that is an error like any other.
fn on_foreign_file<R>( path: &Path , work: impl FnOnce() -> Result<R> ) -> Result<R> {
	catch_unwind( AssertUnwindSafe( work ) )
		.unwrap_or_else( |_| Err( anyhow::anyhow!( "{} is damaged" , path.display() ) ) )
}

/// Reads every record of a closed database file with `root`, and answers its
/// schema version. Fails when the file is damaged, its key is another, or its
/// schema is newer than `known_steps`.
pub fn check_file( path: &Path , root: &Key , encrypt: bool , known_steps: usize ) -> Result<usize> {
	on_foreign_file( path , || check( path , root , encrypt , known_steps ) )
}

fn check( path: &Path , root: &Key , encrypt: bool , known_steps: usize ) -> Result<usize> {
	anyhow::ensure!( path.exists() , "{} does not exist" , path.display() );
	let mut db = open_database( path )?;
	anyhow::ensure!( db.check_integrity()? , "{} is damaged" , path.display() );
	let version = schema_version( &db )?;
	anyhow::ensure!(
		version <= known_steps,
		"{} was written by a newer version (schema {version}, this build knows {known_steps})",
		path.display()
	);
	let tx = db.begin_read()?;
	let sealing = schema_text( &tx , "sealing" )?;
	anyhow::ensure!(
		sealing == SEALING,
		"{} is sealed in a way this build does not know",
		path.display()
	);
	let seal = encrypt.then( || root.subkey( "db" ) );
	for bucket in BUCKETS {
		let table = match tx.open_table( bucket.table() ) {
			Ok( table ) => table,
			Err( err ) if missing_table( &err ) => continue,
			Err( err ) => return Err( err.into() ),
		};
		for ( key , value ) in rows_from( &table , b"" )? {
			decode::<Value>( *bucket , &key , &value , seal.as_ref() )?;
		}
	}
	Ok( version )
}

/// Seals every record of a closed database file again under another root key,
/// in one transaction: the records when they are sealed, and the fields that
/// always are (CRYPTO-26). Everything else in a record stays as it was.
pub fn rekey_file(
	path: &Path,
	old: &Key,
	new: &Key,
	encrypt: bool,
	fields: &[ SealedField ],
) -> Result<()> {
	on_foreign_file( path , || rekey( path , old , new , encrypt , fields ) )
}

fn rekey(
	path: &Path,
	old: &Key,
	new: &Key,
	encrypt: bool,
	fields: &[ SealedField ],
) -> Result<()> {
	let db = open_database( path )?;
	let ( open , seal ) = ( encrypt.then( || old.subkey( "db" ) ) , encrypt.then( || new.subkey( "db" ) ) );
	let write = db.begin_write()?;
	for bucket in BUCKETS {
		let mut table = write.open_table( bucket.table() )?;
		for ( key , value ) in rows_from( &table , b"" )? {
			let mut record: Value = decode( *bucket , &key , &value , open.as_ref() )?;
			for sealed in fields.iter().filter( |sealed| sealed.bucket == *bucket ) {
				reseal( &mut record , sealed , old , new )?;
			}
			let value = encode( *bucket , &key , &record , seal.as_ref() )?;
			table.insert( key.as_slice() , value.as_slice() )?;
		}
	}
	write.commit()?;
	db.close()?;
	Ok( () )
}

fn reseal( record: &mut Value , sealed: &SealedField , old: &Key , new: &Key ) -> Result<()> {
	let Some( Value::String( text ) ) = record.get_mut( sealed.field ) else { return Ok( () ) };
	if text.is_empty() {
		return Ok( () );
	}
	let plain = old
		.subkey( sealed.purpose )
		.open_text( text )
		.with_context( || format!( "{}.{} does not open" , sealed.bucket.0 , sealed.field ) )?;
	*text = new.subkey( sealed.purpose ).seal_text( &plain );
	Ok( () )
}
