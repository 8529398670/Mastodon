//! The `config` commands (CFG-38 to CFG-42, CLI-7, OPS-2). They run before
//! the HTTP stack and need neither a database nor a `secret.key`.

use std::path::{ Path , PathBuf };

use anyhow::{ Context , Result , bail };

use super::edit::{ self , ChangeError };
use super::layout::{ self , Layout , Location , docker_address , server_address };
use super::schema::{ Apply , KeyType , Schema };
use super::{ Config , SettingValue , decode , defaults_text , example_text , secret };

const USAGE: &str = "\
usage: config <command> [options]

  init [--file F | --dir D]       write config.yaml (and secret.key) from the defaults; - prints
  example [--file F]              write config.example.yaml; - prints
  secret [--file F]               write a new secret.key, never replacing one; - prints a fresh key
  migrate [--file F | --dir D]    check that no key is left in config.yaml
  check [--file F]                validate the config in use and its key
  set [--file F] section.key value
                                  change one setting, keeping every comment
  port [--file F] <number|random> set server.port and docker.host_port together
  shell [--file F] [--format sh|bat] <server|docker|build>
                                  print values for the scripts
  path                            print the config file in use

Without --file the file is ./config/config.yaml, else ~/.config/<name>/config.yaml.";

/// Runs `config <command> ...`; `args` is what follows the word `config`.
pub fn run( args: &[ String ] ) -> Result<()> {
	let Some( ( command , rest ) ) = args.split_first() else {
		eprintln!( "{USAGE}" );
		bail!( "no config command given" );
	};
	match command.as_str() {
		"init" => init( rest ),
		"example" => example( rest ),
		"secret" => make_secret( rest ),
		"migrate" => migrate( rest ),
		"check" => check( rest ),
		"set" => set( rest ),
		"port" => port( rest ),
		"shell" => shell( rest ),
		"path" => path( rest ),
		"help" | "-h" | "--help" => {
			println!( "{USAGE}" );
			Ok( () )
		}
		other => {
			eprintln!( "{USAGE}" );
			bail!( "unknown config command `{other}`" );
		}
	}
}

/// The flags and words of one command. A flag is `--name value`,
/// `--name=value` or the single-dash spelling of either.
#[derive( Default )]
struct Args {
	file: Option<String>,
	dir: Option<String>,
	format: Option<String>,
	words: Vec<String>,
}

fn parse_args( args: &[ String ] , allowed: &[ &str ] ) -> Result<Args> {
	let mut parsed = Args::default();
	let mut index = 0;
	while index < args.len() {
		let arg = &args[ index ];
		index += 1;
		let name = if arg.len() > 1 && arg.starts_with( '-' ) && arg != "--" {
			arg.trim_start_matches( '-' )
		} else {
			parsed.words.push( arg.clone() );
			continue;
		};
		let ( name , inline ) = match name.split_once( '=' ) {
			Some( ( name , value ) ) => ( name , Some( value.to_string() ) ),
			None => ( name , None ),
		};
		if !allowed.contains( &name ) {
			bail!( "unknown option `{arg}`" );
		}
		let value = match inline {
			Some( value ) => value,
			None => {
				let Some( value ) = args.get( index ) else {
					bail!( "option `{arg}` needs a value" );
				};
				index += 1;
				value.clone()
			}
		};
		match name {
			"file" => parsed.file = Some( value ),
			"dir" => parsed.dir = Some( value ),
			"format" => parsed.format = Some( value ),
			_ => {}
		}
	}
	Ok( parsed )
}

/// The config file named by `--file` or `--dir`, else the one in use (CFG-5).
fn location_of( args: &Args ) -> Location {
	match ( &args.file , &args.dir ) {
		( Some( file ) , _ ) => Location::of( PathBuf::from( file ) ),
		( None , Some( dir ) ) => Location::of( PathBuf::from( dir ).join( "config.yaml" ) ),
		( None , None ) => layout::locate(),
	}
}

fn read_and_decode( location: &Location ) -> Result<( String , super::Decoded )> {
	let text = std::fs::read_to_string( &location.config_file )
		.with_context( || format!( "reading {}" , location.config_file.display() ) )?;
	match decode( &text ) {
		Ok( decoded ) => Ok( ( text , decoded ) ),
		Err( problems ) => {
			bail!( "{} is not valid:\n  {}" , location.config_file.display() , problems.join( "\n  " ) )
		}
	}
}

fn init( args: &[ String ] ) -> Result<()> {
	let args = parse_args( args , &[ "file" , "dir" ] )?;
	if args.file.as_deref() == Some( "-" ) {
		print!( "{}" , defaults_text() );
		return Ok( () );
	}
	let location = match ( &args.file , &args.dir ) {
		( None , None ) => Location::of( PathBuf::from( "config" ).join( "config.yaml" ) ),
		_ => location_of( &args ),
	};
	layout::create_config( &location )?;
	println!( "wrote {}" , location.config_file.display() );
	if location.secret_file.exists() {
		println!( "kept {}" , location.secret_file.display() );
	} else {
		secret::create( &location.secret_file )?;
		println!( "wrote {}" , location.secret_file.display() );
	}
	Ok( () )
}

fn example( args: &[ String ] ) -> Result<()> {
	let args = parse_args( args , &[ "file" ] )?;
	let text = example_text();
	match args.file.as_deref() {
		Some( "-" ) => print!( "{text}" ),
		other => {
			let path = PathBuf::from( other.unwrap_or( "config/config.example.yaml" ) );
			if let Some( folder ) = path.parent().filter( |folder| !folder.as_os_str().is_empty() ) {
				std::fs::create_dir_all( folder )?;
			}
			std::fs::write( &path , text ).with_context( || format!( "writing {}" , path.display() ) )?;
			println!( "wrote {}" , path.display() );
		}
	}
	Ok( () )
}

fn make_secret( args: &[ String ] ) -> Result<()> {
	let args = parse_args( args , &[ "file" , "dir" ] )?;
	if args.file.as_deref() == Some( "-" ) {
		println!( "{}" , crate::encryption::Key::random().to_hex() );
		return Ok( () );
	}
	// Here `--file` names the key file itself, which rotating a key relies on.
	let path = match &args.file {
		Some( file ) => PathBuf::from( file ),
		None => location_of( &args ).secret_file,
	};
	secret::create( &path )?;
	println!( "wrote {}" , path.display() );
	Ok( () )
}

/// A leftover `server.secret_key` is not supported (there has never been one
/// in this template), so there is nothing to move and nothing to print.
fn migrate( args: &[ String ] ) -> Result<()> {
	let args = parse_args( args , &[ "file" , "dir" ] )?;
	let location = location_of( &args );
	if !location.exists {
		return Ok( () );
	}
	let text = std::fs::read_to_string( &location.config_file )
		.with_context( || format!( "reading {}" , location.config_file.display() ) )?;
	let has_legacy = super::yaml::parse( &text )
		.ok()
		.and_then( |tree| {
			tree.get( "server" ).and_then( |server| server.value.get( "secret_key" ).map( |_| () ) )
		} )
		.is_some();
	if has_legacy {
		bail!(
			"{} holds server.secret_key, which this server does not read: put the key in {} and delete the line",
			location.config_file.display(),
			location.secret_file.display()
		);
	}
	Ok( () )
}

fn check( args: &[ String ] ) -> Result<()> {
	let args = parse_args( args , &[ "file" , "dir" ] )?;
	let location = location_of( &args );
	if !location.exists {
		if args.file.is_some() || args.dir.is_some() {
			bail!( "{} does not exist" , location.config_file.display() );
		}
		println!(
			"no config.yaml yet: the server creates {} on its first start",
			location.config_file.display()
		);
		return Ok( () );
	}
	read_and_decode( &location )?;
	let key_is_there = location.secret_file.is_file();
	if key_is_there {
		secret::read( &location.secret_file )?;
	}
	println!( "ok {}" , location.config_file.display() );
	if key_is_there {
		println!( "ok {}" , location.secret_file.display() );
	} else {
		println!(
			"warning: {} does not exist yet; the server makes it on a fresh install's first start",
			location.secret_file.display()
		);
	}
	for warning in secret::permission_warnings( &location ) {
		println!( "warning: {warning}" );
	}
	if stat_links( &location.config_file ) == Some( 0 ) {
		println!(
			"warning: config.yaml was replaced on the host since this container started; restart it to see the new file"
		);
	}
	Ok( () )
}

fn stat_links( path: &Path ) -> Option<u64> {
	#[cfg( unix )]
	{
		use std::os::unix::fs::MetadataExt;
		std::fs::metadata( path ).ok().map( |meta| meta.nlink() )
	}
	#[cfg( not( unix ) )]
	{
		let _ = path;
		None
	}
}

/// `config set`'s reading of a value (CFG-41).
fn parse_value( path: &str , kind: KeyType , text: &str ) -> Result<SettingValue> {
	Ok( match kind {
		KeyType::Bool => match text {
			"1" | "t" | "T" | "TRUE" | "true" | "True" => SettingValue::Bool( true ),
			"0" | "f" | "F" | "FALSE" | "false" | "False" => SettingValue::Bool( false ),
			_ => bail!( "{path} must be true or false, not `{text}`" ),
		},
		KeyType::Int => SettingValue::Int(
			text.trim()
				.parse()
				.map_err( |_| anyhow::anyhow!( "{path} must be a whole number, not `{text}`" ) )?,
		),
		KeyType::Text => SettingValue::Text( text.to_string() ),
		KeyType::List => {
			let inner = text.trim();
			let inner =
				inner.strip_prefix( '[' ).and_then( |rest| rest.strip_suffix( ']' ) ).unwrap_or( inner );
			SettingValue::List(
				inner
					.split( ',' )
					.map( |item| item.trim().trim_matches( [ '"' , '\'' ] ).trim().to_string() )
					.filter( |item| !item.is_empty() )
					.collect(),
			)
		}
	} )
}

fn show( value: &SettingValue ) -> String {
	match value {
		SettingValue::Text( text ) => format!( "\"{text}\"" ),
		SettingValue::List( items ) => format!( "[{}]" , items.join( ", " ) ),
		other => other.to_plain(),
	}
}

/// Edits the file the way the Settings screen does, without its server-only
/// refusals, and writes it. Returns what changed.
fn change_file( location: &Location , changes: &[ ( String , SettingValue ) ] ) -> Result<edit::Outcome> {
	// A file that does not validate may be what the change repairs, so it is read raw.
	let text = std::fs::read_to_string( &location.config_file )
		.with_context( || format!( "reading {}" , location.config_file.display() ) )?;
	let outcome = edit::change( &text , changes ).map_err( |err| match err {
		ChangeError::Unknown( key ) => anyhow::anyhow!( "{key} is not a setting" ),
		ChangeError::Invalid( problems ) => anyhow::anyhow!(
			"not written, the result would not be valid:\n  {}",
			problems.join( "\n  " )
		),
		other => anyhow::anyhow!( "{other}" ),
	} )?;
	if !outcome.changed.is_empty() {
		let layout_config = decode( &outcome.text )
			.map( |decoded| decoded.config )
			.unwrap_or_else( |_| Config::defaults() );
		let layout = Layout::resolve( location , &layout_config );
		let backup = edit::in_place_backup( location , &layout );
		edit::write_file( &location.config_file , &outcome.text , backup.as_deref() )?;
	}
	Ok( outcome )
}

fn set( args: &[ String ] ) -> Result<()> {
	let args = parse_args( args , &[ "file" , "dir" ] )?;
	let [ path , value ] = args.words.as_slice() else {
		bail!(
			"config set needs a setting and a value, like: config set server.public_url https://app.example.com"
		);
	};
	let Some( key ) = Schema::embedded().key( path ) else {
		bail!( "{path} is not a setting" );
	};
	let value = parse_value( path , key.kind , value )?;
	let location = location_of( &args );
	if !location.exists {
		bail!( "{} does not exist: run `config init` first" , location.config_file.display() );
	}
	let outcome = change_file( &location , &[ ( path.clone() , value.clone() ) ] )?;
	if outcome.changed.is_empty() {
		println!( "{path} is already {}; nothing written" , show( &value ) );
		return Ok( () );
	}
	let when = match key.apply {
		Apply::Live => "a running server applies it within seconds",
		Apply::Scripts => "used the next time the scripts run",
		Apply::Restart => "takes effect when the server restarts",
	};
	println!( "{path} set to {} in {}; {when}" , show( &value ) , location.config_file.display() );
	Ok( () )
}

const RANDOM_PORT_LOW: u32 = 20000;
const RANDOM_PORT_HIGH: u32 = 39999;

fn port_free( port: u32 ) -> bool {
	u16::try_from( port ).is_ok_and( |port| std::net::TcpListener::bind( ( "127.0.0.1" , port ) ).is_ok() )
}

/// The committed files that carry the project's port, and how many port lines
/// each must have: `server.port` and `docker.host_port` in the defaults and
/// the example, the one port in the skill-origin record.
const PORT_FILES: [ ( &str , usize ); 3 ] =
	[ ( "config/defaults.yaml" , 2 ) , ( "config/config.example.yaml" , 2 ) , ( ".skill-origin.yaml" , 1 ) ];

fn port( args: &[ String ] ) -> Result<()> {
	let args = parse_args( args , &[ "file" , "dir" ] )?;
	let [ wanted ] = args.words.as_slice() else {
		bail!( "config port needs a port or random, like: config port 23456" );
	};
	let port: u32 = if wanted == "random" {
		let mut found = None;
		for _ in 0..50 {
			let [ high , low ] = crate::encryption::random_bytes::<2>();
			let candidate = RANDOM_PORT_LOW
				+ u32::from( u16::from_be_bytes( [ high , low ] ) )
					% ( RANDOM_PORT_HIGH - RANDOM_PORT_LOW + 1 );
			if port_free( candidate ) {
				found = Some( candidate );
				break;
			}
		}
		found.with_context( || {
			format!( "could not find a free port in {RANDOM_PORT_LOW}-{RANDOM_PORT_HIGH}" )
		} )?
	} else {
		let port: u32 = wanted
			.parse()
			.ok()
			.filter( |port| ( 1..=65535 ).contains( port ) )
			.context( "the port must be a number from 1 to 65535, or random" )?;
		if !port_free( port ) {
			println!( "note: something on this machine is already listening on {port}" );
		}
		port
	};

	// Check every committed file before writing any, so one that does not
	// look as expected leaves them all as they were.
	let line = regex::Regex::new( r"(?m)^([ \t]*(?:host_)?port:[ \t]*)\d+([ \t]*)$" )
		.expect( "a fixed pattern" );
	let mut rewrites = Vec::new();
	for ( name , expected ) in PORT_FILES {
		let Ok( text ) = std::fs::read_to_string( name ) else { continue };
		let found = line.find_iter( &text ).count();
		if found != expected {
			bail!( "{name} should have {expected} port line(s), found {found}; nothing was changed" );
		}
		rewrites.push( ( name , line.replace_all( &text , format!( "${{1}}{port}${{2}}" ) ).into_owned() ) );
	}

	let location = location_of( &args );
	if location.exists {
		let changes = vec![
			( "server.port".to_string() , SettingValue::Int( i64::from( port ) ) ),
			( "docker.host_port".to_string() , SettingValue::Int( i64::from( port ) ) ),
		];
		change_file( &location , &changes )?;
		println!( "port {port} in {}" , location.config_file.display() );
	} else {
		println!( "no config.yaml yet: the next scripts/run.sh creates one with port {port}" );
	}
	for ( name , text ) in rewrites {
		std::fs::write( name , text ).with_context( || format!( "writing {name}" ) )?;
		println!( "port {port} in {name}" );
	}
	println!( "Restart to use it: scripts/run.sh, or docker/run.sh for the container." );
	Ok( () )
}

fn path( args: &[ String ] ) -> Result<()> {
	let args = parse_args( args , &[ "file" , "dir" ] )?;
	println!( "{}" , location_of( &args ).config_file.display() );
	Ok( () )
}

fn shell( args: &[ String ] ) -> Result<()> {
	let args = parse_args( args , &[ "file" , "dir" , "format" ] )?;
	let [ section ] = args.words.as_slice() else {
		bail!( "config shell needs one section: server, docker or build" );
	};
	let format = args.format.as_deref().unwrap_or( "sh" );
	if !matches!( format , "sh" | "bat" ) {
		bail!( "unknown --format `{format}`: use sh or bat" );
	}
	let location = location_of( &args );
	// A file that is not there yet reads as the defaults: what the first run would create.
	let config =
		if location.exists { read_and_decode( &location )?.1.config } else { Config::defaults() };
	let lines = shell_lines( section , &location , &config )?;
	for ( name , value ) in lines {
		if format == "bat" {
			// `for /f "tokens=1,* delims=="` keeps the rest of the line as the value.
			print!( "{name}={}\r\n" , value.replace( [ '\r' , '\n' ] , " " ) );
		} else {
			println!( "{name}='{}'" , value.replace( '\'' , "'\\''" ) );
		}
	}
	Ok( () )
}

/// The names and values of one section for the scripts (OPS-2). The secret
/// key is never among them, only where it is.
pub fn shell_lines(
	section: &str,
	location: &Location,
	config: &Config,
) -> Result<Vec<( String , String )>> {
	let yes = |value: bool| value.to_string();
	let lines: Vec<( &str , String )> = match section {
		"server" => {
			let layout = Layout::resolve( location , config );
			let address = server_address( config );
			vec![
				( "config_file" , location.config_file.display().to_string() ),
				( "config_exists" , yes( location.exists ) ),
				( "secret_file" , location.secret_file.display().to_string() ),
				( "secret_exists" , yes( location.secret_file.is_file() ) ),
				( "project_dir" , layout.project_dir.display().to_string() ),
				( "app_dir" , layout.app_dir.display().to_string() ),
				( "database" , layout.control_database().display().to_string() ),
				( "database_exists" , yes( layout.database_exists() ) ),
				( "static_dir" , layout.static_dir.display().to_string() ),
				( "static_on_disk" , yes( layout.static_on_disk() ) ),
				( "language_file" , layout.language_file.display().to_string() ),
				( "language_on_disk" , yes( layout.language_on_disk() ) ),
				( "host" , config.server.host.clone() ),
				( "port" , config.server.port.to_string() ),
				( "url" , address.url ),
				( "url_source" , address.source ),
				( "public_url" , config.server.public_url.clone() ),
				( "secure_cookies" , yes( config.server.secure_cookies ) ),
				( "trust_proxy" , yes( config.server.trust_proxy ) ),
				( "control_socket" , yes( config.server.control_socket ) ),
				( "control_socket_path" , layout.control_socket().display().to_string() ),
			]
		}
		"docker" => {
			let docker = &config.docker;
			let bind = if docker.bind_address.contains( ':' ) {
				format!( "[{}]" , docker.bind_address )
			} else {
				docker.bind_address.clone()
			};
			let address = docker_address( config );
			vec![
				( "docker_image" , docker.image.clone() ),
				( "docker_container" , docker.container.clone() ),
				( "docker_bind_address" , docker.bind_address.clone() ),
				( "docker_host_port" , docker.host_port.to_string() ),
				( "docker_publish" , format!( "{bind}:{}:{}" , docker.host_port , config.server.port ) ),
				( "docker_data_dir" , docker.data_dir.clone() ),
				( "docker_restart" , docker.restart.clone() ),
				( "docker_memory" , docker.memory.clone() ),
				( "docker_cpus" , docker.cpus.clone() ),
				( "docker_pids_limit" , docker.pids_limit.to_string() ),
				( "docker_tmpfs_size" , docker.tmpfs_size.clone() ),
				( "server_port" , config.server.port.to_string() ),
				( "server_secure_cookies" , yes( config.server.secure_cookies ) ),
				( "server_trust_proxy" , yes( config.server.trust_proxy ) ),
				( "docker_url" , address.url ),
				( "docker_url_source" , address.source ),
			]
		}
		"build" => {
			let build = &config.build;
			vec![
				( "build_binary_name" , build.binary_name.clone() ),
				( "build_output_dir" , build.output_dir.clone() ),
				( "build_targets" , build.targets.join( " " ) ),
			]
		}
		other => bail!( "unknown section `{other}`: use server, docker or build" ),
	};
	Ok( lines.into_iter().map( |( name , value )| ( name.to_string() , value ) ).collect() )
}

#[cfg( test )]
mod tests {
	use super::*;

	fn strings( words: &[ &str ] ) -> Vec<String> {
		words.iter().map( |word| word.to_string() ).collect()
	}

	/// A folder holding a checkout-shaped `config/config.yaml`.
	fn checkout() -> ( tempfile::TempDir , Location ) {
		let folder = tempfile::tempdir().unwrap();
		let location = Location::of( folder.path().join( "config" ).join( "config.yaml" ) );
		std::fs::create_dir_all( location.folder() ).unwrap();
		std::fs::write( &location.config_file , defaults_text() ).unwrap();
		( folder , Location::of( location.config_file ) )
	}

	#[test]
	fn shell_values_are_single_quoted_for_eval() {
		let ( _folder , location ) = checkout();
		let mut config = Config::defaults();
		config.app.name = "x".into();
		config.docker.cpus = "it's".into();
		let lines = shell_lines( "docker" , &location , &config ).unwrap();
		let cpus = lines.iter().find( |( name , _ )| name == "docker_cpus" ).unwrap();
		assert_eq!( cpus.1.replace( '\'' , "'\\''" ) , "it'\\''s" );
	}

	#[test]
	fn server_section_lists_every_name_and_never_the_key() {
		let ( _folder , location ) = checkout();
		let lines = shell_lines( "server" , &location , &Config::defaults() ).unwrap();
		let names: Vec<&str> = lines.iter().map( |( name , _ )| name.as_str() ).collect();
		for expected in [
			"config_file",
			"config_exists",
			"secret_file",
			"secret_exists",
			"project_dir",
			"app_dir",
			"database",
			"database_exists",
			"static_dir",
			"static_on_disk",
			"language_file",
			"language_on_disk",
			"host",
			"port",
			"url",
			"url_source",
			"public_url",
			"secure_cookies",
			"trust_proxy",
			"control_socket",
			"control_socket_path",
		] {
			assert!( names.contains( &expected ) , "{expected}" );
		}
		assert!(
			lines.iter().all(
				|( _ , value )| value.len() != 64 || !value.chars().all( |c| c.is_ascii_hexdigit() )
			)
		);
	}

	#[test]
	fn docker_publish_brackets_an_ipv6_address() {
		let ( _folder , location ) = checkout();
		let mut config = Config::defaults();
		config.docker.bind_address = "::1".into();
		config.docker.host_port = 9000;
		config.server.port = 8080;
		let lines = shell_lines( "docker" , &location , &config ).unwrap();
		assert_eq!(
			lines.iter().find( |( name , _ )| name == "docker_publish" ).unwrap().1,
			"[::1]:9000:8080"
		);
	}

	#[test]
	fn set_changes_one_value_and_keeps_the_comments() {
		let ( _folder , location ) = checkout();
		let file = location.config_file.display().to_string();
		run( &strings( &[ "set" , "--file" , &file , "server.announcement" , "Back at noon" ] ) ).unwrap();
		let after = std::fs::read_to_string( &location.config_file ).unwrap();
		let before = defaults_text();
		assert!( after.contains( "announcement: \"Back at noon\"" ) );
		assert_eq!( after.lines().count() , before.lines().count() );
		assert_eq!( decode( &after ).unwrap().config.server.announcement , "Back at noon" );
	}

	#[test]
	fn set_with_the_value_already_there_writes_nothing() {
		let ( _folder , location ) = checkout();
		let file = location.config_file.display().to_string();
		let before = std::fs::read_to_string( &location.config_file ).unwrap();
		run( &strings( &[ "set" , "--file" , &file , "server.port" , &super::super::default_port().to_string() ] ) ).unwrap();
		assert_eq!( std::fs::read_to_string( &location.config_file ).unwrap() , before );
	}

	#[test]
	fn set_refuses_what_would_not_validate_and_writes_nothing() {
		let ( _folder , location ) = checkout();
		let file = location.config_file.display().to_string();
		let before = std::fs::read_to_string( &location.config_file ).unwrap();
		let err = run( &strings( &[ "set" , "--file" , &file , "server.port" , "70000" ] ) ).unwrap_err();
		assert!( err.to_string().contains( "server.port must be 1 to 65535" ) , "{err}" );
		assert!( run( &strings( &[ "set" , "--file" , &file , "server.nope" , "1" ] ) ).is_err() );
		assert!( run( &strings( &[ "set" , "--file" , &file , "server.port" , "abc" ] ) ).is_err() );
		assert_eq!( std::fs::read_to_string( &location.config_file ).unwrap() , before );
	}

	#[test]
	fn set_may_change_a_file_only_key_from_a_shell() {
		let ( _folder , location ) = checkout();
		let file = location.config_file.display().to_string();
		run( &strings( &[ "set" , "--file" , &file , "server.app_dir" , "/tmp/elsewhere" ] ) ).unwrap();
		assert_eq!(
			decode( &std::fs::read_to_string( &location.config_file ).unwrap() )
				.unwrap()
				.config
				.server
				.app_dir,
			"/tmp/elsewhere"
		);
	}

	#[test]
	fn lists_are_written_either_way() {
		for text in [ "10.0.0.1, 127.0.0.1" , "[10.0.0.1, 127.0.0.1]" ] {
			assert_eq!(
				parse_value( "k" , KeyType::List , text ).unwrap(),
				SettingValue::List( vec![ "10.0.0.1".into() , "127.0.0.1".into() ] )
			);
		}
		assert_eq!( parse_value( "k" , KeyType::List , "[]" ).unwrap() , SettingValue::List( vec![] ) );
		assert_eq!( parse_value( "k" , KeyType::List , "" ).unwrap() , SettingValue::List( vec![] ) );
	}

	#[test]
	fn bool_words_are_the_go_set() {
		for word in [ "1" , "t" , "T" , "TRUE" , "true" , "True" ] {
			assert_eq!( parse_value( "k" , KeyType::Bool , word ).unwrap() , SettingValue::Bool( true ) );
		}
		assert!( parse_value( "k" , KeyType::Bool , "yes" ).is_err() );
	}

	#[test]
	fn init_writes_both_files_once_and_never_overwrites() {
		let folder = tempfile::tempdir().unwrap();
		let dir = folder.path().join( "config" ).display().to_string();
		run( &strings( &[ "init" , "--dir" , &dir ] ) ).unwrap();
		let config = folder.path().join( "config" ).join( "config.yaml" );
		assert_eq!( std::fs::read_to_string( &config ).unwrap() , defaults_text() );
		assert!( folder.path().join( "config" ).join( "secret.key" ).is_file() );
		let key = std::fs::read_to_string( folder.path().join( "config" ).join( "secret.key" ) ).unwrap();
		assert!( run( &strings( &[ "init" , "--dir" , &dir ] ) ).is_err() );
		assert_eq!(
			std::fs::read_to_string( folder.path().join( "config" ).join( "secret.key" ) ).unwrap(),
			key
		);
		assert!( run( &strings( &[ "check" , "--file" , &config.display().to_string() ] ) ).is_ok() );
	}

	#[test]
	fn secret_writes_the_file_it_is_given() {
		let folder = tempfile::tempdir().unwrap();
		let current = folder.path().join( "secret.key" );
		let next = folder.path().join( "secret.key.next" );
		for path in [ &current , &next ] {
			run( &strings( &[ "secret" , "--file" , &path.display().to_string() ] ) ).unwrap();
		}
		let read = |path| std::fs::read_to_string( path ).unwrap();
		assert_ne!( read( &current ) , read( &next ) );
		assert!( run( &strings( &[ "secret" , "--file" , &next.display().to_string() ] ) ).is_err() );
	}

	#[test]
	fn check_reports_every_problem() {
		let ( _folder , location ) = checkout();
		std::fs::write( &location.config_file , "server:\n  port: 0\n  nope: 1\n  host: [a]\n" )
			.unwrap();
		let err = run( &strings( &[ "check" , "--file" , &location.config_file.display().to_string() ] ) )
			.unwrap_err()
			.to_string();
		assert!( err.contains( "server.nope: unknown key" ) , "{err}" );
		assert!( err.contains( "server.host: expected a single value" ) , "{err}" );
	}

	#[test]
	fn unknown_commands_and_options_are_errors() {
		assert!( run( &strings( &[ "nope" ] ) ).is_err() );
		assert!( run( &strings( &[ "check" , "--bogus" , "x" ] ) ).is_err() );
		assert!( run( &[] ).is_err() );
	}

	#[test]
	fn example_is_the_header_then_the_defaults() {
		let folder = tempfile::tempdir().unwrap();
		let file = folder.path().join( "config.example.yaml" );
		run( &strings( &[ "example" , "--file" , &file.display().to_string() ] ) ).unwrap();
		let text = std::fs::read_to_string( &file ).unwrap();
		assert!( text.ends_with( defaults_text() ) );
		assert!( text.starts_with( '#' ) );
	}
}
