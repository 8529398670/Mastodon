//! The log directory: file names (LOG-2), sealed lines (LOG-3) and reading a
//! file line by line.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{ self , BufRead , BufReader , Read };
use std::path::{ Path , PathBuf };

use flate2::read::MultiGzDecoder;

use crate::encryption::{ self , Key };

/// A line longer than this is skipped (LOG-3).
pub const LINE_LIMIT: usize = 1 << 20;

/// One file of a day.
#[derive( Debug , Clone )]
pub struct DayFile {
	/// 0 for `YYYY-MM-DD.jsonl`, then 1, 2 for `YYYY-MM-DD.N.jsonl`.
	pub part: u32,
	pub compressed: bool,
	pub path: PathBuf,
	pub bytes: u64,
	pub modified: Option<std::time::SystemTime>,
}

/// Whether `text` is a real calendar day written `YYYY-MM-DD`.
pub fn valid_day( text: &str ) -> bool {
	text.len() == 10
		&& text.bytes().all( |byte| byte.is_ascii_digit() || byte == b'-' )
		&& text.parse::<jiff::civil::Date>().is_ok()
}

/// The name of a part, plain: `2026-01-31.jsonl`, `2026-01-31.2.jsonl`.
pub fn file_name( date: &str , part: u32 , compressed: bool ) -> String {
	let middle = if part == 0 { String::new() } else { format!( ".{part}" ) };
	let end = if compressed { ".gz" } else { "" };
	format!( "{date}{middle}.jsonl{end}" )
}

/// The day, part and compression a file name says, or `None` for any other
/// file in the folder.
pub fn parse_name( name: &str ) -> Option<( String , u32 , bool )> {
	let ( stem , compressed ) = match name.strip_suffix( ".jsonl.gz" ) {
		Some( stem ) => ( stem , true ),
		None => ( name.strip_suffix( ".jsonl" )? , false ),
	};
	let ( date , part ) = match stem.split_once( '.' ) {
		Some( ( date , part ) ) => ( date , part.parse::<u32>().ok().filter( |part| *part > 0 )? ),
		None => ( stem , 0 ),
	};
	valid_day( date ).then( || ( date.to_string() , part , compressed ) )
}

/// Every day's files, each day's in part order. A part that exists both
/// plain and compressed (a stop in the middle of compressing) counts once,
/// as the compressed copy, which is only renamed into place when whole.
pub fn list( dir: &Path ) -> io::Result<BTreeMap<String , Vec<DayFile>>> {
	let mut days: BTreeMap<String , Vec<DayFile>> = BTreeMap::new();
	let entries = match std::fs::read_dir( dir ) {
		Ok( entries ) => entries,
		Err( err ) if err.kind() == io::ErrorKind::NotFound => return Ok( days ),
		Err( err ) => return Err( err ),
	};
	for entry in entries {
		let entry = entry?;
		let name = entry.file_name();
		let Some( ( date , part , compressed ) ) = name.to_str().and_then( parse_name ) else {
			continue;
		};
		let meta = entry.metadata()?;
		if !meta.is_file() {
			continue;
		}
		days.entry( date ).or_default().push( DayFile {
			part,
			compressed,
			path: entry.path(),
			bytes: meta.len(),
			modified: meta.modified().ok(),
		} );
	}
	for files in days.values_mut() {
		files.sort_by_key( |file| ( file.part , !file.compressed ) );
		files.dedup_by( |later , earlier| later.part == earlier.part );
	}
	Ok( days )
}

/// The files of one day, in part order; empty when there are none.
pub fn day_files( dir: &Path , date: &str ) -> io::Result<Vec<DayFile>> {
	Ok( list( dir )?.remove( date ).unwrap_or_default() )
}

/// A line as written: the entry's JSON, or when `encrypt` the sealed bytes in
/// standard base64 (LOG-3).
pub fn seal_line( key: Option<&Key> , json: &str ) -> String {
	match key {
		Some( key ) => encryption::base64( &key.seal( json.as_bytes() , b"" ) ),
		None => json.to_string(),
	}
}

/// The JSON a line holds, whichever way it was written. `None` when it does
/// not open.
pub fn open_line( key: &Key , line: &str ) -> Option<String> {
	let line = line.trim();
	if line.starts_with( '{' ) {
		return Some( line.to_string() );
	}
	let sealed = encryption::from_base64( line )?;
	String::from_utf8( key.open( &sealed , b"" ).ok()? ).ok()
}

/// Calls `each` with the JSON of every line of `file` that opens, oldest
/// first. A line that is too long or does not open is skipped.
pub fn scan( file: &DayFile , key: &Key , mut each: impl FnMut( &str ) ) -> io::Result<()> {
	let handle = File::open( &file.path )?;
	if file.compressed {
		scan_reader( BufReader::new( MultiGzDecoder::new( handle ) ) , key , &mut each )
	} else {
		scan_reader( BufReader::new( handle ) , key , &mut each )
	}
}

fn scan_reader( mut reader: impl BufRead , key: &Key , each: &mut impl FnMut( &str ) ) -> io::Result<()> {
	let mut buffer = Vec::new();
	loop {
		buffer.clear();
		let read = ( &mut reader ).take( LINE_LIMIT as u64 + 1 ).read_until( b'\n' , &mut buffer )?;
		if read == 0 {
			return Ok( () );
		}
		if buffer.last() != Some( &b'\n' ) && buffer.len() > LINE_LIMIT {
			// Too long: drop the rest of it.
			let mut rest = Vec::new();
			loop {
				rest.clear();
				let more = ( &mut reader ).take( 1 << 16 ).read_until( b'\n' , &mut rest )?;
				if more == 0 || rest.last() == Some( &b'\n' ) {
					break;
				}
			}
			continue;
		}
		let Ok( text ) = std::str::from_utf8( &buffer ) else { continue };
		if text.trim().is_empty() {
			continue;
		}
		if let Some( json ) = open_line( key , text ) {
			each( &json );
		}
	}
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn names_round_trip() {
		for ( date , part , compressed ) in [ ( "2026-01-31" , 0 , false ) , ( "2026-01-31" , 2 , true ) ] {
			let name = file_name( date , part , compressed );
			assert_eq!( parse_name( &name ) , Some( ( date.to_string() , part , compressed ) ) );
		}
	}

	#[test]
	fn other_files_are_not_log_files() {
		for name in [ "notes.txt" , "2026-13-01.jsonl" , "2026-01-01.0.jsonl" , "2026-01-01.jsonl.tmp" ]
		{
			assert_eq!( parse_name( name ) , None , "{name}" );
		}
	}

	#[test]
	fn a_day_must_be_a_real_date() {
		assert!( valid_day( "2024-02-29" ) );
		assert!( !valid_day( "2025-02-29" ) );
		assert!( !valid_day( "2025-1-1" ) );
		assert!( !valid_day( "../etc/pas" ) );
	}

	#[test]
	fn opens_plain_and_sealed_lines() {
		let key = Key::random();
		let sealed = seal_line( Some( &key ) , r#"{"a":1}"# );
		assert!( !sealed.starts_with( '{' ) );
		assert_eq!( open_line( &key , &sealed ).as_deref() , Some( r#"{"a":1}"# ) );
		assert_eq!( open_line( &key , r#"{"a":2}"# ).as_deref() , Some( r#"{"a":2}"# ) );
		assert_eq!( open_line( &Key::random() , &sealed ) , None );
	}
}
