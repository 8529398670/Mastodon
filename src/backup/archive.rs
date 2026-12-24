//! Reading and writing the tar.gz of backups and exports: what goes in, and
//! what is let out of one that came from outside (BAK-2, BAK-8).

use std::collections::BTreeSet;
use std::fs::{ File , OpenOptions };
use std::io::{ self , Read , Write };
use std::path::{ Path , PathBuf };

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

use super::Manifest;
use crate::db::create_private_dir;
use crate::errors::{ Refusal , Result , code , refuse };
use crate::time::Time;

pub const MANIFEST: &str = "manifest.json";

/// The manifest is small; a bigger one is not a manifest.
const MANIFEST_MAX_BYTES: u64 = 4 << 20;
/// Names of folders deeper than this are not ours.
const MAX_DEPTH: usize = 64;
const MAX_NAME_BYTES: usize = 1024;

pub fn bad_archive( message: impl Into<String> ) -> Refusal {
	refuse( 400 , message ).code( code::BAD_BUNDLE )
}

// ---------------------------------------------------------------------------
// Writing

pub type Writer<W> = tar::Builder<GzEncoder<W>>;

/// A tar inside gzip level 1 (BAK-2).
pub fn writer<W: Write>( out: W ) -> Writer<W> {
	tar::Builder::new( GzEncoder::new( out , Compression::new( 1 ) ) )
}

/// Ends the tar and the gzip, and answers what was written to.
pub fn finish<W: Write>( archive: Writer<W> ) -> Result<W> {
	Ok( archive.into_inner()?.finish()? )
}

fn header( path: &str , size: u64 , at: Time ) -> Result<tar::Header> {
	let mut header = tar::Header::new_gnu();
	header.set_path( path )?;
	header.set_size( size );
	header.set_mode( 0o600 );
	header.set_mtime( at.unix().max( 0 ) as u64 );
	header.set_entry_type( tar::EntryType::Regular );
	header.set_cksum();
	Ok( header )
}

pub fn append_bytes<W: Write>( archive: &mut Writer<W> , name: &str , bytes: &[ u8 ] ) -> Result<()> {
	archive.append( &header( name , bytes.len() as u64 , Time::now() )? , bytes )?;
	Ok( () )
}

/// Holds a reader to the size its header promised: a file that shrinks while
/// it is read fails the archive (BAK-5) instead of corrupting it.
struct Exactly<R> {
	inner: R,
	left: u64,
}

impl<R: Read> Read for Exactly<R> {
	fn read( &mut self , into: &mut [ u8 ] ) -> io::Result<usize> {
		if self.left == 0 {
			return Ok( 0 );
		}
		let want = into.len().min( self.left.min( usize::MAX as u64 ) as usize );
		let count = self.inner.read( &mut into[ ..want ] )?;
		if count == 0 {
			return Err( io::Error::new(
				io::ErrorKind::UnexpectedEof,
				"a file got shorter while it was being copied",
			) );
		}
		self.left -= count as u64;
		Ok( count )
	}
}

/// Adds one regular file under `name`.
pub fn append_file<W: Write>( archive: &mut Writer<W> , name: &str , path: &Path ) -> Result<()> {
	let file = File::open( path )?;
	let size = file.metadata()?.len();
	let at = Time::now();
	archive.append( &header( name , size , at )? , Exactly { inner: file , left: size } )?;
	Ok( () )
}

/// Adds every regular file under `dir` as `<prefix>/<relative path>`, in name
/// order. Links and anything else that is not a plain file or folder are left
/// out (BAK-2).
pub fn append_tree<W: Write>( archive: &mut Writer<W> , prefix: &str , dir: &Path ) -> Result<()> {
	let entries = match std::fs::read_dir( dir ) {
		Ok( entries ) => entries,
		Err( err ) if err.kind() == io::ErrorKind::NotFound => return Ok( () ),
		Err( err ) => return Err( err.into() ),
	};
	let mut names: Vec<_> = entries.collect::<io::Result<_>>()?;
	names.sort_by_key( |entry| entry.file_name() );
	for entry in names {
		let Some( name ) = entry.file_name().to_str().map( str::to_string ) else { continue };
		let kind = entry.file_type()?;
		let inside = format!( "{prefix}/{name}" );
		if kind.is_dir() {
			append_tree( archive , &inside , &entry.path() )?;
		} else if kind.is_file() {
			append_file( archive , &inside , &entry.path() )?;
		}
	}
	Ok( () )
}

// ---------------------------------------------------------------------------
// Reading

/// What an archive held.
pub struct Unpacked {
	pub manifest: Manifest,
	/// Every file, as the path inside the archive.
	pub files: BTreeSet<String>,
}

/// The parts of an entry's name, or `None` when it is not a plain relative
/// name: no absolute path, no `.` or `..`, no empty part, no backslash.
fn segments( raw: &[ u8 ] , is_dir: bool ) -> Option<Vec<String>> {
	let text = std::str::from_utf8( raw ).ok()?;
	let text = if is_dir { text.strip_suffix( '/' ).unwrap_or( text ) } else { text };
	if text.is_empty() || text.len() > MAX_NAME_BYTES || text.contains( [ '\\' , '\0' ] ) {
		return None;
	}
	let parts: Vec<&str> = text.split( '/' ).collect();
	let plain = parts.iter().all( |part| !part.is_empty() && *part != "." && *part != ".." );
	( plain && parts.len() <= MAX_DEPTH ).then( || parts.into_iter().map( str::to_string ).collect() )
}

/// Unpacks an archive into the new folder `into`, entry by entry, as it
/// arrives. Only regular files and folders are made, only under names
/// `accepts` allows, none twice, and never outside `into`. `manifest.json`
/// must come first and is shown to `manifest_ok` before anything else is
/// read.
pub fn unpack<R: Read>(
	source: R,
	into: &Path,
	accepts: impl Fn( &[ &str ] , bool ) -> bool,
	manifest_ok: impl FnOnce( &Manifest ) -> Result<()>,
) -> Result<Unpacked> {
	let mut archive = tar::Archive::new( GzDecoder::new( source ) );
	archive.set_unpack_xattrs( false );
	archive.set_preserve_permissions( false );
	let entries = archive.entries().map_err( |_| bad_archive( "this is not a tar.gz file" ) )?;
	let mut manifest_ok = Some( manifest_ok );
	let mut manifest: Option<Manifest> = None;
	let mut files = BTreeSet::new();
	let mut seen = BTreeSet::new();
	for entry in entries {
		let mut entry = entry.map_err( |_| bad_archive( "this archive is damaged" ) )?;
		let kind = entry.header().entry_type();
		let is_dir = match kind {
			tar::EntryType::Regular => false,
			tar::EntryType::Directory => true,
			_ => {
				return Err( bad_archive(
					"an entry is not a plain file or folder: links and other kinds are refused",
				)
				.into() );
			}
		};
		let raw = entry.path_bytes().into_owned();
		let parts = segments( &raw , is_dir )
			.ok_or_else( || bad_archive( "an entry has a name that climbs out or is not plain" ) )?;
		let name = parts.join( "/" );
		if manifest.is_none() {
			if is_dir || name != MANIFEST {
				return Err( bad_archive( "manifest.json must be the first entry" ).into() );
			}
			if entry.size() > MANIFEST_MAX_BYTES {
				return Err( bad_archive( "the manifest is too large" ).into() );
			}
			let mut text = Vec::new();
			entry.read_to_end( &mut text ).map_err( |_| bad_archive( "the manifest is damaged" ) )?;
			let found: Manifest = serde_json::from_slice( &text )
				.map_err( |_| bad_archive( "manifest.json does not parse" ) )?;
			if let Some( check ) = manifest_ok.take() {
				check( &found )?;
			}
			manifest = Some( found );
			files.insert( name.clone() );
			seen.insert( name );
			continue;
		}
		let refs: Vec<&str> = parts.iter().map( String::as_str ).collect();
		if !accepts( &refs , is_dir ) {
			return Err( bad_archive( format!( "{name} is not a name this archive may hold" ) ).into() );
		}
		if !seen.insert( name.clone() ) {
			return Err( bad_archive( format!( "{name} is in the archive twice" ) ).into() );
		}
		let target = parts.iter().fold( into.to_path_buf() , |path , part| path.join( part ) );
		if is_dir {
			create_private_dir( &target )?;
			continue;
		}
		if let Some( folder ) = target.parent() {
			create_private_dir( folder )?;
		}
		let mut file = create_new_private( &target )?;
		let expected = entry.size();
		let copied = io::copy( &mut entry , &mut file )
			.map_err( |_| bad_archive( format!( "{name} is damaged" ) ) )?;
		if copied != expected {
			return Err( bad_archive( format!( "{name} is shorter than it says" ) ).into() );
		}
		file.sync_all()?;
		files.insert( name );
	}
	// The tar ends before the gzip does: reading on is what checks its sum.
	io::copy( &mut archive.into_inner() , &mut io::sink() )
		.map_err( |_| bad_archive( "this archive is damaged" ) )?;
	let manifest = manifest.ok_or_else( || bad_archive( "the archive is empty" ) )?;
	Ok( Unpacked { manifest , files } )
}

fn create_new_private( path: &Path ) -> Result<File> {
	let mut options = OpenOptions::new();
	options.write( true ).create_new( true );
	#[cfg( unix )]
	std::os::unix::fs::OpenOptionsExt::mode( &mut options , 0o600 );
	Ok( options.open( path )? )
}

/// A folder that is removed, with everything in it, when it goes out of
/// scope: where an archive is unpacked or a database copied until it is
/// needed.
pub struct Scratch {
	path: PathBuf,
}

impl Scratch {
	/// Makes `<parent>/<prefix>-<random>`.
	pub fn new( parent: &Path , prefix: &str ) -> Result<Scratch> {
		let path = parent.join( format!( "{prefix}-{}" , crate::encryption::random_token::<6>() ) );
		create_private_dir( &path )?;
		Ok( Scratch { path } )
	}

	pub fn path( &self ) -> &Path {
		&self.path
	}
}

impl Drop for Scratch {
	fn drop( &mut self ) {
		let _ = std::fs::remove_dir_all( &self.path );
	}
}

#[cfg( test )]
mod tests {
	use super::*;

	fn plain_accepts( parts: &[ &str ] , _: bool ) -> bool {
		parts.len() <= 3
	}

	fn manifest_json() -> Vec<u8> {
		serde_json::to_vec( &Manifest::for_test() ).unwrap()
	}

	/// A tar.gz made entry by entry, with names `tar` would refuse to set.
	fn raw_archive( entries: &[ ( &str , tar::EntryType , &[ u8 ] , &str ) ] ) -> Vec<u8> {
		let mut out = GzEncoder::new( Vec::new() , Compression::fast() );
		for ( name , kind , body , link ) in entries {
			let mut header = tar::Header::new_gnu();
			{
				let bytes = &mut header.as_old_mut().name;
				bytes.fill( 0 );
				bytes[ ..name.len() ].copy_from_slice( name.as_bytes() );
			}
			if !link.is_empty() {
				header.set_link_name( link ).unwrap();
			}
			header.set_size( body.len() as u64 );
			header.set_mode( 0o600 );
			header.set_entry_type( *kind );
			header.set_cksum();
			out.write_all( header.as_bytes() ).unwrap();
			out.write_all( body ).unwrap();
			let pad = ( 512 - body.len() % 512 ) % 512;
			out.write_all( &vec![ 0; pad ] ).unwrap();
		}
		out.write_all( &[ 0; 1024 ] ).unwrap();
		out.finish().unwrap()
	}

	fn try_unpack( archive: &[ u8 ] ) -> ( Result<Unpacked> , tempfile::TempDir ) {
		let folder = tempfile::tempdir().unwrap();
		let result = unpack( archive , &folder.path().join( "in" ) , plain_accepts , |_| Ok( () ) );
		( result , folder )
	}

	#[test]
	fn a_good_archive_unpacks_with_its_manifest_first() {
		let manifest = manifest_json();
		let bytes = raw_archive( &[
			( MANIFEST , tar::EntryType::Regular , &manifest , "" ),
			( "storage/" , tar::EntryType::Directory , b"" , "" ),
			( "storage/a" , tar::EntryType::Regular , b"hello" , "" ),
		] );
		let ( result , folder ) = try_unpack( &bytes );
		let unpacked = result.unwrap();
		assert!( unpacked.files.contains( "storage/a" ) );
		assert_eq!( std::fs::read( folder.path().join( "in/storage/a" ) ).unwrap() , b"hello" );
	}

	#[test]
	fn a_name_that_climbs_out_is_refused_and_writes_nothing() {
		let manifest = manifest_json();
		for bad in [ "../evil" , "/etc/evil" , "storage/../../evil" , "a\\b" , "storage//x" , "./x" ] {
			let bytes = raw_archive( &[
				( MANIFEST , tar::EntryType::Regular , &manifest , "" ),
				( bad , tar::EntryType::Regular , b"x" , "" ),
			] );
			let ( result , folder ) = try_unpack( &bytes );
			assert!( result.is_err() , "{bad}" );
			assert!( !folder.path().join( "evil" ).exists() );
			assert!( !folder.path().parent().unwrap().join( "evil" ).exists() );
		}
	}

	#[test]
	fn links_are_refused() {
		let manifest = manifest_json();
		for kind in [ tar::EntryType::Symlink , tar::EntryType::Link ] {
			let bytes = raw_archive( &[
				( MANIFEST , tar::EntryType::Regular , &manifest , "" ),
				( "storage" , kind , b"" , "/etc" ),
			] );
			let ( result , folder ) = try_unpack( &bytes );
			let message = format!( "{:#}" , result.err().unwrap() );
			assert!( message.contains( "links" ) , "{message}" );
			assert!( !folder.path().join( "in/storage" ).exists() );
		}
	}

	#[test]
	fn the_manifest_must_come_first() {
		let manifest = manifest_json();
		let bytes = raw_archive( &[
			( "storage/a" , tar::EntryType::Regular , b"x" , "" ),
			( MANIFEST , tar::EntryType::Regular , &manifest , "" ),
		] );
		assert!( try_unpack( &bytes ).0.is_err() );
	}

	#[test]
	fn a_name_twice_is_refused() {
		let manifest = manifest_json();
		let bytes = raw_archive( &[
			( MANIFEST , tar::EntryType::Regular , &manifest , "" ),
			( "storage/a" , tar::EntryType::Regular , b"1" , "" ),
			( "storage/a" , tar::EntryType::Regular , b"2" , "" ),
		] );
		let message = format!( "{:#}" , try_unpack( &bytes ).0.err().unwrap() );
		assert!( message.contains( "twice" ) , "{message}" );
	}

	#[test]
	fn a_name_the_caller_does_not_allow_is_refused() {
		let manifest = manifest_json();
		let bytes = raw_archive( &[
			( MANIFEST , tar::EntryType::Regular , &manifest , "" ),
			( "a/b/c/d" , tar::EntryType::Regular , b"1" , "" ),
		] );
		assert!( try_unpack( &bytes ).0.is_err() );
	}

	#[test]
	fn something_that_is_not_gzip_is_refused() {
		assert!( try_unpack( b"not an archive at all" ).0.is_err() );
	}

	#[test]
	fn a_wrong_checksum_is_refused() {
		let manifest = manifest_json();
		let mut bytes = raw_archive( &[ ( MANIFEST , tar::EntryType::Regular , &manifest , "" ) ] );
		// A gzip ends with its CRC and its length, four bytes each.
		let crc = bytes.len() - 8;
		bytes[ crc ] ^= 1;
		let message = format!( "{:#}" , try_unpack( &bytes ).0.err().unwrap() );
		assert!( message.contains( "damaged" ) , "{message}" );
	}

	#[test]
	fn a_file_that_shrinks_fails_the_archive() {
		let folder = tempfile::tempdir().unwrap();
		let path = folder.path().join( "f" );
		std::fs::write( &path , b"12345" ).unwrap();
		let mut archive = writer( Vec::new() );
		let file = File::open( &path ).unwrap();
		let mut piece = header( "f" , 9 , Time::now() ).unwrap();
		piece.set_cksum();
		let result = archive.append( &piece , Exactly { inner: file , left: 9 } );
		assert!( result.is_err() );
	}
}
