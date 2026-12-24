//! What the owner's Settings screen reads and writes (CFG-25 to CFG-36): the
//! snapshot built from the schema of `defaults.yaml`, and the change
//! operation. The route that serves them is somewhere else; both answer from
//! the holder that owns the file.

use macros::schema;
use serde_json::{ Map , Value };

use super::edit::{ self , ChangeError };
use super::live::{ Live , version_of };
use super::schema::{ Apply , Schema };
use super::{ IN_CONTAINER , SettingValue , decode };
use crate::errors::{ Result , forbidden , refuse };
use crate::time::Time;

/// The error codes of `POST /api/owner/settings`.
pub mod code {
	pub const CHANGED: &str = "settings_changed";
	pub const STALE: &str = "settings_stale";
	pub const READ_ONLY: &str = "settings_read_only";
	pub const FILE_ONLY: &str = "settings_file_only";
	pub const LOCKED: &str = "settings_locked";
	pub const INVALID: &str = "invalid_settings";
	pub const UNKNOWN: &str = "unknown_setting";
	pub const HAND_EDIT: &str = "settings_hand_edit";
}

/// Why the file in use did not load, last time.
#[schema]
pub struct SettingsError {
	pub at: Time,
	pub message: String,
	pub origin: String,
}

/// One setting, as the form shows it.
#[schema]
pub struct SettingsKey {
	pub apply: String,
	pub default: Value,
	/// A path: change it in config.yaml, never here.
	pub file_only: bool,
	pub help: String,
	pub in_file: bool,
	pub key: String,
	pub locked: bool,
	pub name: String,
	pub pending_restart: bool,
	pub running: Value,
	#[field( rename = "type" )]
	pub kind: String,
	pub value: Value,
}

#[schema]
pub struct SettingsSection {
	pub help: String,
	pub keys: Vec<SettingsKey>,
	pub name: String,
}

/// `config.yaml`, as a form.
#[schema( name = "SettingsSnapshot" )]
pub struct SettingsSnapshot {
	pub error: Option<SettingsError>,
	pub file: String,
	pub in_container: bool,
	pub secret_file: String,
	pub sections: Vec<SettingsSection>,
	pub stale: bool,
	/// Send it back when saving: a changed file is refused with a 409.
	pub version: String,
	pub writable: bool,
}

/// What `POST /api/owner/settings` takes.
#[schema( name = "SettingsInput" )]
pub struct SettingsInput {
	/// Setting paths and their new values.
	pub changes: Map<String , Value>,
	pub version: String,
}

/// What a save did.
#[schema( name = "SettingsResult" )]
pub struct SettingsResult {
	#[field( nullable )]
	pub applied: Vec<String>,
	/// Each is `{key, old, new, apply}`.
	#[field( nullable )]
	pub changes: Vec<Map<String , Value>>,
	#[field( nullable )]
	pub restart: Vec<String>,
	#[field( nullable )]
	pub scripts: Vec<String>,
	#[field( nullable )]
	pub unchanged: Vec<String>,
	pub version: String,
}

fn read_error( err: std::io::Error ) -> anyhow::Error {
	anyhow::Error::new( err ).context( "reading config.yaml" )
}

/// CFG-26: the file as it stands on disk, laid out by the schema. If the file
/// does not validate, the last good values are shown and `error` says why.
pub fn snapshot( live: &Live ) -> Result<SettingsSnapshot> {
	live.locked( |locked| {
		let text = locked.read_file().map_err( read_error )?;
		let ( values , in_file , error ) = match decode( &text ) {
			Ok( decoded ) => ( decoded.values , decoded.in_file , None ),
			Err( problems ) => {
				let error = match locked.last_error() {
					Some( known ) => SettingsError {
						at: known.at,
						message: known.message.clone(),
						origin: known.origin.clone(),
					},
					None => SettingsError {
						at: Time::now(),
						message: problems.join( "; " ),
						origin: "file".into(),
					},
				};
				( locked.last_good_values().clone() , locked.last_good_in_file().clone() , Some( error ) )
			}
		};
		let running = locked.boot().to_values();
		let location = locked.location().clone();
		let sections = Schema::embedded()
			.sections
			.iter()
			.map( |section| SettingsSection {
				name: section.name.clone(),
				help: section.help.clone(),
				keys: section
					.keys
					.iter()
					.map( |key| {
						let value = values.get( &key.path ).unwrap_or( &key.default );
						let booted = running.get( &key.path ).unwrap_or( &key.default );
						let pinned = IN_CONTAINER
							&& super::schema::PINNED_BY_IMAGE.contains( &key.path.as_str() );
						SettingsKey {
							apply: key.apply.name().into(),
							default: key.default.to_json(),
							file_only: key.file_only(),
							help: key.help.clone(),
							in_file: in_file.contains( &key.path ),
							key: key.path.clone(),
							locked: IN_CONTAINER && key.locked_in_container(),
							name: key.name.clone(),
							pending_restart: key.apply == Apply::Restart
								&& !pinned
								&& value != booted,
							running: booted.to_json(),
							kind: key.kind.name().into(),
							value: value.to_json(),
						}
					} )
					.collect(),
			} )
			.collect();
		let in_place = edit_backup( live ).is_some();
		Ok( SettingsSnapshot {
			error,
			file: location.config_file.display().to_string(),
			in_container: IN_CONTAINER,
			secret_file: location.secret_file.display().to_string(),
			sections,
			stale: locked.is_stale(),
			writable: !locked.is_stale() && edit::writable( &location.config_file , in_place ),
			version: version_of( &text ),
		} )
	} )
}

/// Set when the file has to be rewritten in place (CFG-36).
fn edit_backup( live: &Live ) -> Option<std::path::PathBuf> {
	let location = live.location();
	let layout = super::Layout::resolve( location , live.boot() );
	edit::in_place_backup( location , &layout )
}

/// CFG-30: a JSON value as the type of its key, or what is wrong with it.
fn typed( path: &str , kind: super::schema::KeyType , value: &Value ) -> Result<SettingValue , String> {
	use super::schema::KeyType;
	match kind {
		KeyType::Bool => {
			value.as_bool().map( SettingValue::Bool ).ok_or( format!( "{path} must be true or false" ) )
		}
		KeyType::Int => {
			let number = value.as_i64().filter( |_| value.is_i64() || value.is_u64() );
			// A byte count may pass 2 GiB; everything else is a signed 32-bit number.
			let wide = path.ends_with( "_bytes" );
			match number {
				Some( number ) if wide || i32::try_from( number ).is_ok() => {
					Ok( SettingValue::Int( number ) )
				}
				_ => Err( format!(
					"{path} must be a whole number{}",
					if wide { "" } else { " from -2147483648 to 2147483647" }
				) ),
			}
		}
		KeyType::Text => match value.as_str() {
			Some( text ) if text.chars().count() <= 1000 => Ok( SettingValue::Text( text.to_string() ) ),
			Some( _ ) => Err( format!( "{path} must be at most 1000 characters" ) ),
			None => Err( format!( "{path} must be text" ) ),
		},
		KeyType::List => {
			let Some( items ) = value.as_array() else {
				return Err( format!( "{path} must be a list of text" ) );
			};
			let mut kept = Vec::new();
			for item in items {
				let Some( text ) = item.as_str() else {
					return Err( format!( "{path} must be a list of text" ) );
				};
				let text = text.trim();
				if text.chars().count() > 1000 {
					return Err( format!( "{path} items must be at most 1000 characters" ) );
				}
				if !text.is_empty() {
					kept.push( text.to_string() );
				}
			}
			if kept.len() > 100 {
				return Err( format!( "{path} must hold at most 100 items" ) );
			}
			Ok( SettingValue::List( kept ) )
		}
	}
}

/// CFG-29: applies `{version, changes}` under the holder's lock. Every
/// refusal is a `Refusal` with the code of `settings::code`.
pub fn change( live: &Live , input: &SettingsInput ) -> Result<SettingsResult> {
	live.locked( |locked| {
		if locked.is_stale() {
			return Err( refuse( 409 , "config.yaml was replaced on the host and this server still sees the old file; restart the container" )
				.code( code::STALE )
				.into() );
		}
		let text = locked.read_file().map_err( read_error )?;
		let current = version_of( &text );
		if current != input.version {
			return Err( refuse( 409 , "config.yaml changed since you loaded it; reload and try again" )
				.code( code::CHANGED )
				.with( "version" , current )
				.into() );
		}
		let location = locked.location().clone();
		let layout = super::Layout::resolve( &location , locked.boot() );
		let backup = edit::in_place_backup( &location , &layout );
		if !edit::writable( &location.config_file , backup.is_some() ) {
			return Err( refuse( 409 , "config.yaml cannot be written by the server" ).code( code::READ_ONLY ).into() );
		}

		let schema = Schema::embedded();
		let mut wanted = Vec::new();
		let mut problems = Vec::new();
		for ( path , value ) in &input.changes {
			let Some( key ) = schema.key( path ) else {
				return Err( refuse( 400 , format!( "{path} is not a setting" ) )
					.code( code::UNKNOWN )
					.with( "key" , path.as_str() )
					.into() );
			};
			if key.file_only() {
				return Err( forbidden( code::FILE_ONLY , format!( "{path} names a path: change it in config.yaml by hand" ) ).into() );
			}
			if IN_CONTAINER && key.locked_in_container() {
				return Err( forbidden( code::LOCKED , format!( "{path} is fixed by the container and cannot be changed here" ) ).into() );
			}
			match typed( path , key.kind , value ) {
				Ok( value ) => wanted.push( ( path.clone() , value ) ),
				Err( problem ) => problems.push( problem ),
			}
		}
		if !problems.is_empty() {
			return Err( refuse( 400 , problems.join( "; " ) ).code( code::INVALID ).with( "problems" , problems ).into() );
		}

		let outcome = match edit::change( &text , &wanted ) {
			Ok( outcome ) => outcome,
			Err( ChangeError::HandEdit( message ) ) => {
				return Err( refuse( 400 , message.clone() )
					.code( code::HAND_EDIT )
					.with( "problems" , vec![ message ] )
					.into() );
			}
			Err( ChangeError::Invalid( problems ) ) => {
				return Err( refuse( 400 , problems.join( "; " ) ).code( code::INVALID ).with( "problems" , problems ).into() );
			}
			Err( ChangeError::Unknown( path ) ) => {
				return Err( refuse( 400 , format!( "{path} is not a setting" ) )
					.code( code::UNKNOWN )
					.with( "key" , path )
					.into() );
			}
			Err( ChangeError::Internal( message ) ) => return Err( anyhow::anyhow!( message ) ),
		};
		if outcome.changed.is_empty() {
			return Ok( SettingsResult {
				applied: Vec::new(),
				changes: Vec::new(),
				restart: Vec::new(),
				scripts: Vec::new(),
				unchanged: outcome.unchanged,
				version: current,
			} );
		}

		edit::write_file( &location.config_file , &outcome.text , backup.as_deref() )?;
		locked.saved( &outcome.text );
		if let Err( problems ) = locked.apply( &outcome.text , "settings" ) {
			return Err( anyhow::anyhow!( "a validated edit did not apply: {}" , problems.join( "; " ) ) );
		}

		let mut result = SettingsResult {
			applied: Vec::new(),
			changes: Vec::new(),
			restart: Vec::new(),
			scripts: Vec::new(),
			unchanged: outcome.unchanged,
			version: version_of( &outcome.text ),
		};
		for changed in &outcome.changed {
			let mut entry = Map::new();
			entry.insert( "key".into() , changed.key.path.clone().into() );
			entry.insert( "old".into() , changed.old.to_json() );
			entry.insert( "new".into() , changed.new.to_json() );
			entry.insert( "apply".into() , changed.key.apply.name().into() );
			result.changes.push( entry );
			let list = match changed.key.apply {
				Apply::Live => &mut result.applied,
				Apply::Restart => &mut result.restart,
				Apply::Scripts => &mut result.scripts,
			};
			list.push( changed.key.path.clone() );
		}
		Ok( result )
	} )
}

#[cfg( test )]
mod tests {
	use serde_json::json;

	use super::super::default_port;
	use super::*;
	use crate::apidoc::{ ApiType , Builder };
	use crate::config::layout::Location;
	use crate::config::{ defaults_text , live::Live };
	use crate::errors::as_refusal;

	fn holder() -> ( tempfile::TempDir , Live ) {
		let folder = tempfile::tempdir().unwrap();
		let path = folder.path().join( "config" ).join( "config.yaml" );
		std::fs::create_dir_all( path.parent().unwrap() ).unwrap();
		std::fs::write( &path , defaults_text() ).unwrap();
		let decoded = decode( defaults_text() ).unwrap();
		let live = Live::new( &Location::of( path ) , defaults_text().to_string() , decoded );
		( folder , live )
	}

	fn input( version: &str , changes: Value ) -> SettingsInput {
		let Value::Object( changes ) = changes else { panic!() };
		SettingsInput { changes , version: version.to_string() }
	}

	fn refused( live: &Live , version: &str , changes: Value ) -> crate::errors::Refusal {
		let err = change( live , &input( version , changes ) ).err().expect( "refused" );
		as_refusal( &err ).expect( "a refusal" ).clone()
	}

	#[test]
	fn the_snapshot_is_built_from_the_schema() {
		let ( _folder , live ) = holder();
		let snapshot = snapshot( &live ).unwrap();
		assert_eq!( snapshot.version , version_of( defaults_text() ) );
		assert!( snapshot.error.is_none() && snapshot.writable && !snapshot.stale );
		let keys: Vec<&SettingsKey> =
			snapshot.sections.iter().flat_map( |section| &section.keys ).collect();
		assert_eq!( keys.len() , Schema::embedded().keys().count() );
		let port = keys.iter().find( |key| key.key == "server.port" ).unwrap();
		assert_eq!( ( port.kind.as_str() , port.apply.as_str() ) , ( "int" , "restart" ) );
		assert_eq!(
			( port.value.clone() , port.default.clone() , port.in_file ),
			( json!( default_port() ) , json!( default_port() ) , true )
		);
		assert!( !port.pending_restart && !port.locked && !port.file_only );
		assert!( keys.iter().find( |key| key.key == "server.app_dir" ).unwrap().file_only );
		assert!( snapshot.sections[ 0 ].help.is_empty() || !snapshot.sections[ 0 ].name.is_empty() );
		assert!( !serde_json::to_string( &snapshot ).unwrap().contains( "secret_key" ) );
	}

	#[test]
	fn a_change_is_written_in_place_applied_and_described() {
		let ( _folder , live ) = holder();
		let before = snapshot( &live ).unwrap().version;
		let result = change(
			&live,
			&input( &before , json!( { "server.announcement": "Hello" , "server.port": 9000 , "docker.memory": "1g" , "server.rate_limit_max": 300 } ) ),
		)
		.unwrap();
		assert_eq!( result.applied , [ "server.announcement" ] );
		assert_eq!( result.restart , [ "server.port" ] );
		assert_eq!( result.scripts , [ "docker.memory" ] );
		assert_eq!( result.unchanged , [ "server.rate_limit_max" ] );
		assert_eq!( result.changes.len() , 3 );
		let announcement =
			result.changes.iter().find( |entry| entry[ "key" ] == "server.announcement" ).unwrap();
		assert_eq!(
			( announcement[ "old" ].clone() , announcement[ "new" ].clone() ),
			( json!( "" ) , json!( "Hello" ) )
		);
		assert_ne!( result.version , before );
		assert_eq!( live.current().server.announcement , "Hello" );
		assert_eq!( live.current().server.port , default_port() );
		let after = snapshot( &live ).unwrap();
		assert_eq!( after.version , result.version );
		let port = after
			.sections
			.iter()
			.flat_map( |s| &s.keys )
			.find( |key| key.key == "server.port" )
			.unwrap();
		assert!( port.pending_restart );
		assert_eq!( port.running , json!( default_port() ) );
		assert!( live.check().is_empty() , "the check does not take a save for a hand edit" );
	}

	#[test]
	fn a_hand_edit_made_meanwhile_is_never_overwritten() {
		let ( _folder , live ) = holder();
		let before = snapshot( &live ).unwrap().version;
		let path = live.location().config_file.clone();
		let edited = std::fs::read_to_string( &path )
			.unwrap()
			.replace( "announcement: \"\"" , "announcement: \"hand\"" );
		std::fs::write( &path , &edited ).unwrap();
		let refusal = refused( &live , &before , json!( { "server.port": 9000 } ) );
		assert_eq!( ( refusal.status , refusal.code ) , ( 409 , Some( code::CHANGED ) ) );
		assert_eq!( refusal.extra[ "version" ] , json!( version_of( &edited ) ) );
		assert_eq!( std::fs::read_to_string( &path ).unwrap() , edited );
	}

	#[test]
	fn refusals_carry_their_codes() {
		let ( _folder , live ) = holder();
		let version = snapshot( &live ).unwrap().version;
		let r = refused( &live , &version , json!( { "server.app_dir": "/x" } ) );
		assert_eq!( ( r.status , r.code ) , ( 403 , Some( code::FILE_ONLY ) ) );
		let r = refused( &live , &version , json!( { "server.nope": 1 } ) );
		assert_eq!(
			( r.status , r.code , r.extra[ "key" ].clone() ),
			( 400 , Some( code::UNKNOWN ) , json!( "server.nope" ) )
		);
		let r = refused( &live , &version , json!( { "server.port": 0 } ) );
		assert_eq!( ( r.status , r.code ) , ( 400 , Some( code::INVALID ) ) );
		assert_eq!( r.extra[ "problems" ] , json!( [ "server.port must be 1 to 65535" ] ) );
		for bad in [
			json!( { "server.port": 1.5 } ),
			json!( { "server.port": "8" } ),
			json!( { "server.port": 3000000000i64 } ),
			json!( { "server.secure_cookies": 1 } ),
			json!( { "server.host": 5 } ),
			json!( { "server.trusted_proxies": "x" } ),
		] {
			assert_eq!( refused( &live , &version , bad.clone() ).code , Some( code::INVALID ) , "{bad}" );
		}
		assert!(
			change( &live , &input( &version , json!( { "transfer.max_bytes": 3000000000i64 } ) ) ).is_ok()
		);
	}

	#[test]
	fn a_file_the_editor_cannot_touch_is_a_hand_edit() {
		let ( _folder , live ) = holder();
		let path = live.location().config_file.clone();
		let port = default_port();
		let tagged = std::fs::read_to_string( &path )
			.unwrap()
			.replace( &format!( "port: {port}\n" ) , &format!( "port: !!int {port}\n" ) );
		std::fs::write( &path , &tagged ).unwrap();
		let r = refused( &live , &version_of( &tagged ) , json!( { "server.announcement": "x" } ) );
		assert_eq!( ( r.status , r.code ) , ( 400 , Some( code::HAND_EDIT ) ) );
		assert!( r.message.ends_with( "edit it by hand" ) );
	}

	#[test]
	fn list_items_are_trimmed_and_empty_ones_dropped() {
		let ( _folder , live ) = holder();
		let version = snapshot( &live ).unwrap().version;
		change(
			&live,
			&input( &version , json!( { "server.trusted_proxies": [ " 10.0.0.1 " , "" , "::1" ] } ) ),
		)
		.unwrap();
		assert_eq!(
			live.current().server.trusted_proxies,
			[ "172.17.0.1" , "127.0.0.1" , "::1" ],
			"restart key"
		);
		let text = std::fs::read_to_string( &live.location().config_file ).unwrap();
		assert_eq!( decode( &text ).unwrap().config.server.trusted_proxies , [ "10.0.0.1" , "::1" ] );
	}

	#[test]
	fn the_replies_match_the_api_reference() {
		fn names( value: &Value ) -> Vec<String> {
			let mut names: Vec<String> =
				value[ "properties" ].as_object().unwrap().keys().cloned().collect();
			names.sort();
			names
		}
		let mut builder = Builder::default();
		let raw = SettingsSnapshot::schema( &mut builder );
		let snapshot = builder.resolve( &raw );
		assert_eq!(
			names( &snapshot ),
			[
				"error",
				"file",
				"in_container",
				"secret_file",
				"sections",
				"stale",
				"version",
				"writable"
			]
		);
		let raw = SettingsResult::schema( &mut builder );
		let result = builder.resolve( &raw );
		assert_eq!(
			names( &result ),
			[ "applied" , "changes" , "restart" , "scripts" , "unchanged" , "version" ]
		);
		let raw = SettingsKey::schema( &mut builder );
		let key = builder.resolve( &raw );
		assert_eq!(
			names( &key ),
			[
				"apply",
				"default",
				"file_only",
				"help",
				"in_file",
				"key",
				"locked",
				"name",
				"pending_restart",
				"running",
				"type",
				"value"
			]
		);
	}
}
