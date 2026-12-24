//! Bringing a database up to this build's shape (DATA-24, DATA-25).

use std::path::PathBuf;

use super::{ SCHEMA , Store , Tx , set_private };
use crate::errors::{ Context , Result };
use crate::time::Time;

/// One step. It works on generic records (`serde_json::Value`), never on a
/// model's type: the model moves on and the step must keep working.
pub struct Migration {
	pub name: &'static str,
	pub up: fn( &Tx ) -> Result<()>,
}

/// Runs the steps the database has not had, each committed together with the
/// version it brings, after keeping a copy of the file as it was.
pub( super ) fn run( store: &Store , migrations: &[ Migration ] ) -> Result<()> {
	let version = store.schema_version()?;
	if version > migrations.len() {
		anyhow::bail!(
			"{} was written by a newer version (schema {version}, this build knows {}). \
             Run that version, or restore the copy made before the upgrade.",
			store.path.display(),
			migrations.len()
		);
	}
	let missing = &migrations[ version.. ];
	if missing.is_empty() {
		return Ok( () );
	}
	let copy = beside( store , &format!( "before-migration-v{version}-{}" , Time::now().stamp() ) );
	store.snapshot( &copy )?;
	set_private( &copy )?;
	for ( index , step ) in missing.iter().enumerate() {
		store
			.write( |tx| {
				( step.up )( tx )?;
				let mut schema = tx.writer()?.open_table( SCHEMA )?;
				let reached = ( version + index + 1 ).to_string();
				schema.insert( b"version".as_slice() , reached.as_bytes() )?;
				Ok( () )
			} )
			.with_context( || {
				format!( "migration \"{}\" failed on {}" , step.name , store.path.display() )
			} )?;
	}
	Ok( () )
}

fn beside( store: &Store , suffix: &str ) -> PathBuf {
	let mut name = store.path.file_name().unwrap_or_default().to_os_string();
	name.push( format!( ".{suffix}" ) );
	store.path.with_file_name( name )
}
