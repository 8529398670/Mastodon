//! Where things are (CFG-5, CFG-6, CFG-48 to CFG-52): the config file, its
//! secret, the app dir and what lives in it, and the address printed in links.

use std::path::{ Component , Path , PathBuf };

use anyhow::{ Context , Result };

use super::{ Config , IN_CONTAINER , defaults_text , slug };

/// The container's pinned layout (CFG-50).
pub const CONTAINER_CONFIG: &str = "/app/config/config.yaml";
pub const CONTAINER_DATA: &str = "/app/data";
/// The control socket lives on a tmpfs inside the container.
pub const CONTAINER_SOCKET: &str = "/tmp/control/control.sock";

/// The config file in use and what sits beside it.
#[derive( Debug , Clone )]
pub struct Location {
	pub config_file: PathBuf,
	pub exists: bool,
	pub secret_file: PathBuf,
	/// The folder relative paths in the file resolve against (CFG-6).
	pub project_dir: PathBuf,
}

impl Location {
	/// A location for a file named by the operator.
	pub fn of( file: PathBuf ) -> Location {
		let config_file = absolute( &file );
		let secret_file = config_file.with_file_name( "secret.key" );
		Location {
			exists: config_file.is_file(),
			project_dir: project_dir_of( &config_file ),
			secret_file,
			config_file,
		}
	}

	/// The folder holding `config.yaml`.
	pub fn folder( &self ) -> PathBuf {
		self.config_file.parent().map( Path::to_path_buf ).unwrap_or_default()
	}
}

fn absolute( path: &Path ) -> PathBuf {
	if path.is_absolute() {
		return clean( path );
	}
	match std::env::current_dir() {
		Ok( cwd ) => clean( &cwd.join( path ) ),
		Err( _ ) => clean( path ),
	}
}

/// The path without `.` and `..` parts, decided by the text alone.
pub fn clean( path: &Path ) -> PathBuf {
	let mut parts: Vec<Component> = Vec::new();
	for part in path.components() {
		match part {
			Component::CurDir => {}
			Component::ParentDir => match parts.last() {
				Some( Component::Normal( _ ) ) => {
					parts.pop();
				}
				Some( Component::RootDir | Component::Prefix( _ ) ) => {}
				_ => parts.push( part ),
			},
			other => parts.push( other ),
		}
	}
	if parts.is_empty() { PathBuf::from( "." ) } else { parts.iter().collect() }
}

/// The parent of the folder holding the file when that folder is named
/// `config`, otherwise the folder itself (CFG-6).
pub fn project_dir_of( config_file: &Path ) -> PathBuf {
	let folder = config_file.parent().unwrap_or( Path::new( "." ) );
	if folder.file_name().is_some_and( |name| name == "config" ) {
		folder.parent().unwrap_or( folder ).to_path_buf()
	} else {
		folder.to_path_buf()
	}
}

/// `~/.config/<slug>`, or `./<slug>-data` when there is no home directory.
pub fn home_config_dir() -> PathBuf {
	match std::env::home_dir() {
		Some( home ) if !home.as_os_str().is_empty() => home.join( ".config" ).join( slug() ),
		_ => absolute( Path::new( &format!( "{}-data" , slug() ) ) ),
	}
}

/// Finds the config file the way the server does (CFG-5). A file that does
/// not exist yet is reported at the place the server would make it.
pub fn locate() -> Location {
	if IN_CONTAINER {
		return Location::of( PathBuf::from( CONTAINER_CONFIG ) );
	}
	let checkout = Location::of( PathBuf::from( "config" ).join( "config.yaml" ) );
	if checkout.exists {
		return checkout;
	}
	Location::of( home_config_dir().join( "config.yaml" ) )
}

/// Makes a folder and its parents, private to the user where the system
/// has such a thing.
pub fn make_private_dir( path: &Path ) -> Result<()> {
	use std::fs::DirBuilder;
	let mut builder = DirBuilder::new();
	builder.recursive( true );
	#[cfg( unix )]
	{
		use std::os::unix::fs::DirBuilderExt;
		builder.mode( 0o700 );
	}
	builder.create( path ).with_context( || format!( "creating {}" , path.display() ) )
}

/// Writes a file that must not exist yet, private to the user, flushed.
pub fn write_new_private( path: &Path , content: &[ u8 ] ) -> std::io::Result<()> {
	use std::io::Write;
	let mut options = std::fs::OpenOptions::new();
	options.write( true ).create_new( true );
	#[cfg( unix )]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode( 0o600 );
	}
	let mut file = options.open( path )?;
	file.write_all( content )?;
	file.sync_all()
}

/// Writes `defaults.yaml` verbatim as the config file (CFG-39), refusing to
/// replace one.
pub fn create_config( location: &Location ) -> Result<()> {
	make_private_dir( &location.folder() )?;
	write_new_private( &location.config_file , defaults_text().as_bytes() ).map_err( |err| {
		if err.kind() == std::io::ErrorKind::AlreadyExists {
			anyhow::anyhow!( "{} already exists" , location.config_file.display() )
		} else {
			anyhow::Error::new( err ).context( format!( "writing {}" , location.config_file.display() ) )
		}
	} )
}

/// Everything the server touches on disk, resolved without creating anything.
#[derive( Debug , Clone )]
pub struct Layout {
	pub project_dir: PathBuf,
	pub config_file: PathBuf,
	pub secret_file: PathBuf,
	pub app_dir: PathBuf,
	pub static_dir: PathBuf,
	pub language_file: PathBuf,
}

impl Layout {
	pub fn resolve( location: &Location , config: &Config ) -> Layout {
		let project_dir = location.project_dir.clone();
		let relative = |text: &str| {
			let path = Path::new( text );
			if path.is_absolute() { clean( path ) } else { clean( &project_dir.join( path ) ) }
		};
		let app_dir = if IN_CONTAINER {
			PathBuf::from( CONTAINER_DATA )
		} else if config.server.app_dir.trim().is_empty() {
			home_config_dir()
		} else {
			relative( &config.server.app_dir )
		};
		// CFG-51: the named file, else the app dir's, else the one beside config.yaml.
		let language_file = if !config.server.language_file.trim().is_empty() {
			relative( &config.server.language_file )
		} else if app_dir.join( "language.yaml" ).is_file() {
			app_dir.join( "language.yaml" )
		} else {
			location.folder().join( "language.yaml" )
		};
		Layout {
			static_dir: relative( &config.server.static_dir ),
			language_file,
			app_dir,
			project_dir,
			config_file: location.config_file.clone(),
			secret_file: location.secret_file.clone(),
		}
	}

	/// The control database: the owner's own accounts and the registry of
	/// instances. Each instance has its own app.db.
	pub fn control_database( &self ) -> PathBuf {
		self.app_dir.join( "control.db" )
	}

	pub fn database_exists( &self ) -> bool {
		self.control_database().exists()
	}

	pub fn storage_dir( &self ) -> PathBuf {
		self.app_dir.join( "storage" )
	}

	/// Finished uploads.
	#[cfg( test )]
	pub fn files_dir( &self ) -> PathBuf {
		self.storage_dir().join( "files" )
	}

	/// Uploads still arriving, beside `storage/` so a backup skips them.
	#[cfg( test )]
	pub fn uploads_dir( &self ) -> PathBuf {
		self.app_dir.join( "uploads" )
	}

	pub fn logs_dir( &self ) -> PathBuf {
		self.app_dir.join( "logs" )
	}

	pub fn backups_dir( &self ) -> PathBuf {
		self.app_dir.join( "backups" )
	}

	/// The previous `config.yaml`, kept when the container rewrites it in place.
	pub fn config_backup( &self ) -> PathBuf {
		self.app_dir.join( "config.yaml.bak" )
	}

	pub fn rotate_dir( &self ) -> PathBuf {
		self.app_dir.join( ".rotate" )
	}

	/// Its presence is the point of no return of a rotation (CRYPTO-28).
	pub fn rotation_marker( &self ) -> PathBuf {
		self.rotate_dir().join( "pending" )
	}

	/// A rotation left its marker behind (CFG-47). Staging without one was
	/// never committed, and stops nothing.
	pub fn rotation_pending( &self ) -> bool {
		self.rotation_marker().exists()
	}

	pub fn control_socket( &self ) -> PathBuf {
		if IN_CONTAINER {
			PathBuf::from( CONTAINER_SOCKET )
		} else {
			self.app_dir.join( "control.sock" )
		}
	}

	pub fn static_on_disk( &self ) -> bool {
		self.static_dir.is_dir()
	}

	pub fn language_on_disk( &self ) -> bool {
		self.language_file.is_file()
	}

	/// Creates the app dir, `storage/` and `logs/`, each 0700 (CFG-48).
	pub fn create_dirs( &self ) -> Result<()> {
		make_private_dir( &self.app_dir )?;
		make_private_dir( &self.storage_dir() )?;
		make_private_dir( &self.logs_dir() )?;
		Ok( () )
	}
}

/// The address printed in links, and where it came from (CFG-52).
#[derive( Debug , Clone , PartialEq , Eq )]
pub struct Address {
	pub url: String,
	pub source: String,
}

const LOCAL_SOURCE: &str = "server.host and server.port; this machine only -- set server.public_url for the address people use";
const PUBLISHED_SOURCE: &str = "docker.bind_address and docker.host_port, the published port -- set server.public_url for the address people use";

fn host_port( host: &str , port: i64 ) -> String {
	let host = match host {
		"" | "0.0.0.0" => "127.0.0.1",
		"::" => "::1",
		other => other,
	};
	if host.contains( ':' ) { format!( "[{host}]:{port}" ) } else { format!( "{host}:{port}" ) }
}

/// What links use inside the server.
pub fn server_address( config: &Config ) -> Address {
	if !config.server.public_url.is_empty() {
		return public_address( config );
	}
	if IN_CONTAINER {
		return docker_address( config );
	}
	Address {
		url: format!( "http://{}" , host_port( &config.server.host , config.server.port ) ),
		source: LOCAL_SOURCE.into(),
	}
}

/// The same for the container as the host sees it.
pub fn docker_address( config: &Config ) -> Address {
	if !config.server.public_url.is_empty() {
		return public_address( config );
	}
	Address {
		url: format!( "http://{}" , host_port( &config.docker.bind_address , config.docker.host_port ) ),
		source: PUBLISHED_SOURCE.into(),
	}
}

fn public_address( config: &Config ) -> Address {
	Address {
		url: config.server.public_url.trim_end_matches( '/' ).to_string(),
		source: "server.public_url".into(),
	}
}
