//! Retention (LOG-20, LOG-21): delete old days, gzip finished ones, and keep
//! the folder under its size limit. Today is never touched.

use std::fs::File;
use std::io::{ self , BufReader };
use std::path::Path;

use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Serialize;

use super::files::{ self , DayFile };
use super::store::Logs;
use crate::time::Time;

/// The `logs.*` keys prune reads.
#[derive( Debug , Clone , Copy )]
pub struct Retention {
	pub retention_days: i64,
	pub max_total_bytes: u64,
	/// 0 never compresses.
	pub compress_after_days: i64,
}

/// What a prune did, in days (LOG-21).
#[derive( Debug , Clone , Default , PartialEq , Eq , Serialize )]
pub struct PruneResult {
	pub compressed: u64,
	pub deleted: u64,
	pub bytes_before: u64,
	pub bytes_after: u64,
}

impl Logs {
	/// Applies the retention rules: old days deleted, finished days gzipped,
	/// then the oldest days deleted while the total is over its limit.
	pub fn prune( &self , retention: Retention ) -> io::Result<PruneResult> {
		self.prune_at( retention , Time::now() )
	}

	pub( super ) fn prune_at( &self , retention: Retention , now: Time ) -> io::Result<PruneResult> {
		self.flush();
		let mut open = self.lock_files();
		let today = now.date();
		let today_number = day_number( &today ).unwrap_or( 0 );
		let mut result = PruneResult::default();

		let days = files::list( &self.inner.dir )?;
		result.bytes_before = total( &days );

		for ( date , parts ) in &days {
			let Some( age ) = day_number( date ).map( |number| today_number - number ) else {
				continue;
			};
			if age < 1 {
				continue;
			}
			if age > retention.retention_days {
				open.release_day( date );
				self.remove_day( date )?;
				result.deleted += 1;
			} else if retention.compress_after_days > 0 && age >= retention.compress_after_days {
				open.release_day( date );
				let mut changed = false;
				for part in parts.iter().filter( |part| !part.compressed ) {
					compress( part )?;
					changed = true;
				}
				result.compressed += u64::from( changed );
			}
		}

		let days = files::list( &self.inner.dir )?;
		let mut size = total( &days );
		for ( date , parts ) in &days {
			if size <= retention.max_total_bytes {
				break;
			}
			if *date == today {
				continue;
			}
			open.release_day( date );
			self.remove_day( date )?;
			size -= parts.iter().map( |part| part.bytes ).sum::<u64>();
			result.deleted += 1;
		}
		result.bytes_after = size;
		Ok( result )
	}
}

fn total( days: &std::collections::BTreeMap<String , Vec<DayFile>> ) -> u64 {
	days.values().flatten().map( |file| file.bytes ).sum()
}

/// Days since 1970 for `YYYY-MM-DD`.
fn day_number( date: &str ) -> Option<i64> {
	Some( Time::parse( &format!( "{date}T00:00:00Z" ) )?.unix().div_euclid( 86_400 ) )
}

/// Gzips one part to a temporary name, renames it into place and removes the
/// plain file.
fn compress( part: &DayFile ) -> io::Result<()> {
	let target = part.path.with_file_name( format!(
		"{}.gz",
		part.path.file_name().and_then( |name| name.to_str() ).unwrap_or_default()
	) );
	let temporary = target.with_extension( "gz.tmp" );
	let result = write_gzip( &part.path , &temporary ).and_then( |()| {
		std::fs::rename( &temporary , &target )?;
		std::fs::remove_file( &part.path )
	} );
	if result.is_err() {
		let _ = std::fs::remove_file( &temporary );
	}
	result
}

fn write_gzip( source: &Path , target: &Path ) -> io::Result<()> {
	let mut input = BufReader::new( File::open( source )? );
	let output = File::create( target )?;
	#[cfg( unix )]
	{
		use std::os::unix::fs::PermissionsExt;
		output.set_permissions( std::fs::Permissions::from_mode( 0o600 ) )?;
	}
	let mut encoder = GzEncoder::new( output , Compression::default() );
	io::copy( &mut input , &mut encoder )?;
	encoder.finish()?.sync_all()
}
