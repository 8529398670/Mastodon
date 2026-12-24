//! `secret.key` (CFG-43 to CFG-45): the one secret, beside `config.yaml`.

use std::path::Path;

use anyhow::{ Context , Result , bail };

use super::IN_CONTAINER;
use super::layout::{ Layout , Location , make_private_dir , write_new_private };
use crate::encryption::Key;

/// Reads a key file. A file that is not 64 hex characters is refused, never
/// replaced: a new key would make every existing record unreadable (CFG-44).
pub fn read( path: &Path ) -> Result<Key> {
	let text =
		std::fs::read_to_string( path ).with_context( || format!( "reading {}" , path.display() ) )?;
	Key::parse( &text ).map_err( |_| {
		anyhow::anyhow!(
			"{} does not hold a key: it must be 64 hexadecimal characters. Restore it from a backup; it is never replaced",
			path.display()
		)
	} )
}

/// Makes a key file that does not exist yet: exclusive, mode 0600 in a 0700
/// folder, flushed and read back (CFG-44).
pub fn create( path: &Path ) -> Result<Key> {
	if let Some( folder ) = path.parent().filter( |folder| !folder.as_os_str().is_empty() ) {
		make_private_dir( folder )?;
	}
	let key = Key::random();
	write_new_private( path , format!( "{}\n" , key.to_hex() ).as_bytes() ).map_err( |err| {
		if err.kind() == std::io::ErrorKind::AlreadyExists {
			anyhow::anyhow!( "{} already exists and is never replaced" , path.display() )
		} else {
			anyhow::Error::new( err ).context( format!( "writing {}" , path.display() ) )
		}
	} )?;
	let read_back = read( path )?;
	if read_back != key {
		bail!( "{} did not read back as the key just written" , path.display() );
	}
	Ok( key )
}

/// The key for a start (CFG-45): read it; make one only for a fresh install,
/// which is outside the container and with no database yet.
pub fn for_start( location: &Location , layout: &Layout ) -> Result<Key> {
	if location.secret_file.is_file() {
		return read( &location.secret_file );
	}
	if IN_CONTAINER {
		bail!(
			"{} is missing: docker/run.sh mounts it read-only, and the container never creates it",
			location.secret_file.display()
		);
	}
	if layout.database_exists() {
		bail!(
			"{} is missing but a database already exists in {}: restore secret.key from a backup, because a new key could not read it",
			location.secret_file.display(),
			layout.app_dir.display()
		);
	}
	create( &location.secret_file )
}

/// What to warn about at a start (CFG-45): a key anyone else can read, a
/// config file anyone can write.
pub fn permission_warnings( location: &Location ) -> Vec<String> {
	#[allow( unused_mut )]
	let mut warnings = Vec::new();
	#[cfg( unix )]
	{
		use std::os::unix::fs::PermissionsExt;
		let mode = |path: &Path| std::fs::metadata( path ).ok().map( |meta| meta.permissions().mode() );
		if let Some( bits ) = mode( &location.secret_file )
			&& bits & 0o027 != 0
		{
			warnings.push( format!(
				"{} is readable by other users or writable by its group or others (mode {:o}); run chmod 600 on it",
				location.secret_file.display(),
				bits & 0o777
			) );
		}
		if let Some( bits ) = mode( &location.config_file )
			&& bits & 0o002 != 0
		{
			warnings.push( format!(
				"{} is writable by every user (mode {:o}), and the server applies edits to it; run chmod 600 on it",
				location.config_file.display(),
				bits & 0o777
			) );
		}
	}
	#[cfg( not( unix ) )]
	let _ = location;
	warnings
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::config::{ Config , Layout };

	fn location( folder: &Path ) -> Location {
		Location::of( folder.join( "config" ).join( "config.yaml" ) )
	}

	#[test]
	fn creates_a_key_once_and_never_replaces_it() {
		let folder = tempfile::tempdir().unwrap();
		let path = folder.path().join( "config" ).join( "secret.key" );
		let key = create( &path ).unwrap();
		assert_eq!( read( &path ).unwrap() , key );
		let text = std::fs::read_to_string( &path ).unwrap();
		assert_eq!( text.len() , 65 );
		assert!( text.ends_with( '\n' ) );
		assert!( create( &path ).unwrap_err().to_string().contains( "never replaced" ) );
		assert_eq!( read( &path ).unwrap() , key );
	}

	#[cfg( unix )]
	#[test]
	fn key_file_is_private() {
		use std::os::unix::fs::PermissionsExt;
		let folder = tempfile::tempdir().unwrap();
		let path = folder.path().join( "keys" ).join( "secret.key" );
		create( &path ).unwrap();
		assert_eq!( std::fs::metadata( &path ).unwrap().permissions().mode() & 0o777 , 0o600 );
		assert_eq!(
			std::fs::metadata( path.parent().unwrap() ).unwrap().permissions().mode() & 0o777,
			0o700
		);
	}

	#[test]
	fn a_malformed_key_is_refused_not_replaced() {
		let folder = tempfile::tempdir().unwrap();
		let path = folder.path().join( "secret.key" );
		for content in [ "" , "abc\n" , &"z".repeat( 64 ) ] {
			std::fs::write( &path , content ).unwrap();
			assert!( read( &path ).is_err() );
			assert_eq!( std::fs::read_to_string( &path ).unwrap() , content );
		}
	}

	#[test]
	fn fresh_install_makes_a_key_but_an_existing_database_does_not() {
		let folder = tempfile::tempdir().unwrap();
		let location = location( folder.path() );
		let mut config = Config::defaults();
		config.server.app_dir = folder.path().join( "data" ).display().to_string();
		let layout = Layout::resolve( &location , &config );
		std::fs::create_dir_all( &layout.app_dir ).unwrap();
		std::fs::write( layout.control_database() , b"x" ).unwrap();
		let err = for_start( &location , &layout ).unwrap_err().to_string();
		assert!( err.contains( "restore secret.key from a backup" ) , "{err}" );
		assert!( !location.secret_file.exists() );

		std::fs::remove_file( layout.control_database() ).unwrap();
		let key = for_start( &location , &layout ).unwrap();
		assert_eq!( for_start( &location , &layout ).unwrap() , key );
	}

	#[cfg( unix )]
	#[test]
	fn warns_about_loose_permissions() {
		use std::os::unix::fs::PermissionsExt;
		let folder = tempfile::tempdir().unwrap();
		let location = location( folder.path() );
		std::fs::create_dir_all( location.folder() ).unwrap();
		std::fs::write( &location.secret_file , "x" ).unwrap();
		std::fs::write( &location.config_file , "" ).unwrap();
		let set = |path: &Path , mode| {
			std::fs::set_permissions( path , std::fs::Permissions::from_mode( mode ) ).unwrap()
		};
		set( &location.secret_file , 0o600 );
		set( &location.config_file , 0o600 );
		assert!( permission_warnings( &location ).is_empty() );
		set( &location.secret_file , 0o640 );
		assert!( permission_warnings( &location ).is_empty() , "group read is allowed" );
		set( &location.secret_file , 0o604 );
		set( &location.config_file , 0o666 );
		assert_eq!( permission_warnings( &location ).len() , 2 );
	}
}
