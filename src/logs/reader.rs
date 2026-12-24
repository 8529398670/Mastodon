//! Reading the log: the days list, one day a page at a time, search, and the
//! plain download (LOG-14 to LOG-18).

use std::io;

use serde::Serialize;

use super::entry::{ Entry , Level };
use super::files::{ self , DayFile };
use super::ip_names::IpNames;
use super::search::Query;
use super::store::Logs;
use crate::time::Time;

/// What the log refuses, by the words the Logs screen has text for.
#[derive( Debug , thiserror::Error )]
pub enum LogError {
	/// A date that is not `YYYY-MM-DD` (LOG-15).
	#[error( "bad_day" )]
	BadDay,
	/// Today's log cannot be deleted (LOG-17).
	#[error( "logs_today" )]
	Today,
	#[error( "could not read the log: {0}" )]
	Io( #[from] io::Error ),
}

impl LogError {
	/// The 4xx a route answers with; `None` for a failure on our side.
	pub fn refusal( &self ) -> Option<crate::errors::Refusal> {
		match self {
			LogError::BadDay => Some( crate::errors::invalid( "bad_day" ) ),
			LogError::Today => Some( crate::errors::conflict( "logs_today" ) ),
			LogError::Io( _ ) => None,
		}
	}
}

/// One day in the list (LOG-14).
#[derive( Debug , Clone , Serialize )]
pub struct DayRow {
	pub date: String,
	pub bytes: u64,
	pub parts: usize,
	pub compressed: bool,
	pub entries: u64,
	pub errors: u64,
	/// Only for a search.
	#[serde( skip_serializing_if = "Option::is_none" )]
	pub matches: Option<u64>,
}

#[derive( Debug , Clone , Serialize )]
pub struct DayList {
	/// Newest first.
	pub days: Vec<DayRow>,
	pub total_bytes: u64,
	pub dropped: u64,
}

/// An entry as the Logs screen gets it: its line number in the day (0-based
/// across parts) and what the owner calls its address.
#[derive( Debug , Clone , Serialize )]
pub struct Record {
	#[serde( flatten )]
	pub entry: Entry,
	pub pos: u64,
	#[serde( skip_serializing_if = "Option::is_none" )]
	pub ip_name: Option<String>,
}

/// One page of a day, newest first (LOG-15).
#[derive( Debug , Clone , Serialize )]
pub struct DayPage {
	pub date: String,
	pub entries: Vec<Record>,
	/// Where the next page starts (pass it as `before`), or `None`.
	pub next: Option<u64>,
}

impl Logs {
	/// Every day, with a search leaving out days that have no match.
	pub fn days( &self , query: &Query , names: &IpNames ) -> Result<DayList , LogError> {
		self.flush();
		let _files = self.lock_files();
		let mut days = Vec::new();
		let mut total_bytes = 0;
		for ( date , parts ) in files::list( &self.inner.dir )? {
			let mut row = DayRow {
				date,
				bytes: 0,
				parts: parts.len(),
				compressed: false,
				entries: 0,
				errors: 0,
				matches: None,
			};
			let mut matches = 0;
			for file in &parts {
				row.bytes += file.bytes;
				row.compressed |= file.compressed;
				let ( entries , errors ) = self.counts_of( file )?;
				row.entries += entries;
				row.errors += errors;
				if !query.is_empty() {
					self.scan_entries( file , |_ , entry , json| {
						if query.matches( &entry , json , names ) {
							matches += 1;
						}
					} )?;
				}
			}
			total_bytes += row.bytes;
			if !query.is_empty() {
				if matches == 0 {
					continue;
				}
				row.matches = Some( matches );
			}
			days.push( row );
		}
		days.reverse();
		Ok( DayList { days , total_bytes , dropped: self.dropped() } )
	}

	/// Up to `limit` entries that match, newest first, from before line
	/// `before` (the newest when `None`).
	pub fn read_day(
		&self,
		date: &str,
		query: &Query,
		names: &IpNames,
		before: Option<u64>,
		limit: usize,
	) -> Result<DayPage , LogError> {
		if !files::valid_day( date ) {
			return Err( LogError::BadDay );
		}
		self.flush();
		let _files = self.lock_files();
		let limit = limit.clamp( 1 , 1000 );
		let mut window: std::collections::VecDeque<Record> = Default::default();
		let mut more = false;
		let mut position = 0;
		for file in files::day_files( &self.inner.dir , date )? {
			self.scan_entries( &file , |_ , entry , json| {
				let here = position;
				position += 1;
				if before.is_some_and( |before| here >= before )
					|| !query.matches( &entry , json , names )
				{
					return;
				}
				if window.len() == limit {
					window.pop_front();
					more = true;
				}
				let ip_name = names.name_of( &entry.ip ).map( str::to_string );
				window.push_back( Record { entry , pos: here , ip_name } );
			} )?;
		}
		let entries: Vec<Record> = window.into_iter().rev().collect();
		let next = if more { entries.last().map( |record| record.pos ) } else { None };
		Ok( DayPage { date: date.to_string() , entries , next } )
	}

	/// The day as plain lines, decrypted and decompressed, oldest first, each
	/// with `ip_name` added (LOG-16). Each part is read under the log's lock
	/// and written outside it, so a slow reader never holds up the writer.
	pub fn download(
		&self,
		date: &str,
		names: &IpNames,
		out: &mut dyn io::Write,
	) -> Result<() , LogError> {
		if !files::valid_day( date ) {
			return Err( LogError::BadDay );
		}
		self.flush();
		let parts = {
			let _files = self.lock_files();
			files::day_files( &self.inner.dir , date )?
		};
		for file in parts {
			let mut text = Vec::new();
			{
				let _files = self.lock_files();
				self.scan_entries( &file , |_ , entry , _| {
					let record = Record {
						pos: 0,
						ip_name: names.name_of( &entry.ip ).map( str::to_string ),
						entry,
					};
					if let Some( line ) = download_line( &record ) {
						text.extend_from_slice( line.as_bytes() );
						text.push( b'\n' );
					}
				} )?;
			}
			out.write_all( &text )?;
		}
		Ok( () )
	}

	/// Removes every part of a day. Today cannot be removed (LOG-17).
	pub fn delete_day( &self , date: &str ) -> Result<() , LogError> {
		if !files::valid_day( date ) {
			return Err( LogError::BadDay );
		}
		if date == Time::now().date() {
			return Err( LogError::Today );
		}
		let mut open = self.lock_files();
		open.release_day( date );
		self.remove_day( date )?;
		Ok( () )
	}

	pub( super ) fn remove_day( &self , date: &str ) -> io::Result<()> {
		for file in files::day_files( &self.inner.dir , date )? {
			match std::fs::remove_file( &file.path ) {
				Ok( () ) => {}
				Err( err ) if err.kind() == io::ErrorKind::NotFound => {}
				Err( err ) => return Err( err ),
			}
			self.inner.counts.lock().unwrap_or_else( |p| p.into_inner() ).remove( &file.path );
		}
		Ok( () )
	}

	/// Calls `each(line number, entry, lowercased line)` for every entry of
	/// the file. A line that is not an entry is skipped and not counted.
	fn scan_entries(
		&self,
		file: &DayFile,
		mut each: impl FnMut( u64 , Entry , &str ),
	) -> io::Result<()> {
		let mut number = 0;
		files::scan( file , &self.inner.key , |json| {
			if let Ok( entry ) = serde_json::from_str::<Entry>( json ) {
				each( number , entry , &json.to_lowercase() );
				number += 1;
			}
		} )
	}

	fn counts_of( &self , file: &DayFile ) -> io::Result<( u64 , u64 )> {
		let key = ( file.bytes , file.modified );
		if let Some( &( bytes , modified , entries , errors ) ) =
			self.inner.counts.lock().unwrap_or_else( |p| p.into_inner() ).get( &file.path )
			&& ( bytes , modified ) == key
		{
			return Ok( ( entries , errors ) );
		}
		let ( mut entries , mut errors ) = ( 0 , 0 );
		self.scan_entries( file , |_ , entry , _| {
			entries += 1;
			if entry.level == Level::Error {
				errors += 1;
			}
		} )?;
		self.inner
			.counts
			.lock()
			.unwrap_or_else( |p| p.into_inner() )
			.insert( file.path.clone() , ( file.bytes , file.modified , entries , errors ) );
		Ok( ( entries , errors ) )
	}
}

/// A line of the download: the entry with `ip_name` beside it.
fn download_line( record: &Record ) -> Option<String> {
	let mut value = serde_json::to_value( &record.entry ).ok()?;
	if let ( Some( map ) , Some( name ) ) = ( value.as_object_mut() , &record.ip_name ) {
		map.insert( "ip_name".into() , name.clone().into() );
	}
	serde_json::to_string( &value ).ok()
}
