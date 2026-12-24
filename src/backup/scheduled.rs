//! The job `backup` (BAK-11, BAK-12): hourly, but it writes only when due.

use std::fs;
use std::path::{ Path , PathBuf };
use std::time::{ Duration , SystemTime };

use super::{ BackupOptions , Source , create };
use crate::app::App;
use crate::errors::Result;
use crate::time::Time;

/// A backup is due this much before the interval is over, so an hourly check
/// that runs a little early does not skip a day.
const SLACK_SECONDS: i64 = 5 * 60;

/// How old a leftover of a cut-off backup is before it is removed.
const LEFTOVER_AGE: Duration = Duration::from_secs( 24 * 3600 );

/// Runs the job: `off`, `not due`, or `wrote <name>`.
pub fn scheduled( app: &App ) -> Result<String> {
	let config = app.config();
	if !config.backups.enabled {
		return Ok( "off".into() );
	}
	let dir = app.layout.backups_dir();
	let interval = config.backups.interval_hours.max( 1 ) * 3600;
	let keep = usize::try_from( config.backups.keep.max( 1 ) ).unwrap_or( 1 );
	// An instance's export copies its database beside the instances.
	let removed_leftovers = remove_leftovers( &dir ) + remove_leftovers( &app.layout.app_dir );
	let newest = automatic_backups( &dir ).pop();
	let due = match &newest {
		None => true,
		Some( path ) => stamp_of( path )
			.is_none_or( |at| Time::now().seconds_since( at ) >= interval - SLACK_SECONDS ),
	};
	if !due {
		return Ok( "not due".into() );
	}
	let source = Source { registry: &app.instances , layout: &app.layout , key: app.root_key() };
	let made = create( &source , &BackupOptions { scheduled: true , ..BackupOptions::default() } )?;
	let mut removed = removed_leftovers;
	let all = automatic_backups( &dir );
	for old in all.iter().take( all.len().saturating_sub( keep ) ) {
		if fs::remove_file( old ).is_ok() {
			removed += 1;
		}
	}
	let name = made.path.file_name().map( |name| name.to_string_lossy().into_owned() );
	let name = name.unwrap_or_default();
	use serde_json::json;
	let entry = crate::logs::Entry::system( "scheduled backup written" ).with_detail(
		json!( { "path": made.path.display().to_string() , "bytes": made.bytes , "removed": removed } ),
	);
	app.log( &app.instances.control() , entry );
	Ok( format!( "wrote {name}" ) )
}

/// The scheduled backups in `dir`, oldest first.
fn automatic_backups( dir: &Path ) -> Vec<PathBuf> {
	let mut found: Vec<PathBuf> = fs::read_dir( dir )
		.into_iter()
		.flatten()
		.flatten()
		.map( |entry| entry.path() )
		.filter( |path| stamp_of( path ).is_some() )
		.collect();
	// The stamp in the name sorts as time does.
	found.sort();
	found
}

/// The time an `auto-YYYYMMDD-HHMMSS.tar.gz` was made.
fn stamp_of( path: &Path ) -> Option<Time> {
	let name = path.file_name()?.to_str()?;
	let stamp = name.strip_prefix( "auto-" )?.strip_suffix( ".tar.gz" )?;
	if stamp.len() != 15 || stamp.as_bytes()[ 8 ] != b'-' {
		return None;
	}
	let digits = |range: std::ops::Range<usize>| stamp.get( range );
	let text = format!(
		"{}-{}-{}T{}:{}:{}Z",
		digits( 0..4 )?,
		digits( 4..6 )?,
		digits( 6..8 )?,
		digits( 9..11 )?,
		digits( 11..13 )?,
		digits( 13..15 )?
	);
	Time::parse( &text )
}

/// Removes `.backup-*` and `.snapshot-*` that a cut-off run left more than a
/// day ago. Answers how many went.
fn remove_leftovers( dir: &Path ) -> usize {
	let mut removed = 0;
	for entry in fs::read_dir( dir ).into_iter().flatten().flatten() {
		let name = entry.file_name();
		let name = name.to_string_lossy();
		if !( name.starts_with( ".backup-" ) || name.starts_with( ".snapshot-" ) ) {
			continue;
		}
		let old = entry
			.metadata()
			.and_then( |meta| meta.modified() )
			.ok()
			.and_then( |at| SystemTime::now().duration_since( at ).ok() )
			.is_some_and( |age| age >= LEFTOVER_AGE );
		if !old {
			continue;
		}
		let path = entry.path();
		let gone = if path.is_dir() { fs::remove_dir_all( &path ) } else { fs::remove_file( &path ) };
		if gone.is_ok() {
			removed += 1;
		}
	}
	removed
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn a_scheduled_name_gives_its_time() {
		let at = stamp_of( Path::new( "/x/auto-20260131-235959.tar.gz" ) ).unwrap();
		assert_eq!( at.stamp() , "20260131-235959" );
		assert!( stamp_of( Path::new( "backup-20260131-235959.tar.gz" ) ).is_none() );
		assert!( stamp_of( Path::new( "auto-2026013-1235959.tar.gz" ) ).is_none() );
		assert!( stamp_of( Path::new( "auto-20261331-235959.tar.gz" ) ).is_none() );
	}
}
