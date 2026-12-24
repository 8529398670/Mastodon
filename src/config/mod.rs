//! Configuration (spec 09): `config.yaml` over the embedded `defaults.yaml`,
//! decoded strictly and validated, the running copy that follows live edits,
//! the file the Settings screen and `config set` edit in place, and the
//! `config` commands.

use std::collections::{ BTreeMap , BTreeSet };
use std::sync::OnceLock;

use crate::app_info;

pub mod command;
pub mod edit;
pub mod layout;
pub mod live;
pub mod schema;
pub mod secret;
pub mod settings;
pub mod validate;
pub mod yaml;

pub use layout::{ Layout , Location };
pub use live::Live;
pub use schema::{ KeyType , Schema };

/// True in the image: the layout is pinned (CFG-50) and a missing file or key
/// is an error. The Dockerfile builds with `--features container`.
pub const IN_CONTAINER: bool = cfg!( feature = "container" );

const DEFAULTS: &str = include_str!( "../../config/defaults.yaml" );
const EXAMPLE_HEADER: &str = include_str!( "../../config/example_header.yaml" );

/// A template that has not been scaffolded still names itself with the
/// placeholders; these stand in so it loads and its tests run in place.
const UNSCAFFOLDED_SLUG: &str = "app";
const UNSCAFFOLDED_NAME: &str = "App";

/// The project's machine name, always a usable one.
pub fn slug() -> &'static str {
	if app_info::SLUG.starts_with( "{{" ) { UNSCAFFOLDED_SLUG } else { app_info::SLUG }
}

/// The project's display name, always a usable one.
pub fn name() -> &'static str {
	if app_info::NAME.starts_with( "{{" ) { UNSCAFFOLDED_NAME } else { app_info::NAME }
}

fn fill_placeholders( text: &str ) -> String {
	text.replace( "mastodon" , slug() ).replace( "Mastodon" , name() )
}

/// `config/defaults.yaml`, embedded, with the project's name filled in.
pub fn defaults_text() -> &'static str {
	static TEXT: OnceLock<String> = OnceLock::new();
	TEXT.get_or_init( || fill_placeholders( DEFAULTS ) )
}

/// What `config example` writes: the header and `defaults.yaml`, joined.
pub fn example_text() -> String {
	format!( "{}{}" , fill_placeholders( EXAMPLE_HEADER ) , defaults_text() )
}

/// One setting's value.
#[derive( Debug , Clone , PartialEq )]
pub enum SettingValue {
	Bool( bool ),
	Int( i64 ),
	Text( String ),
	List( Vec<String> ),
}

impl SettingValue {
	pub fn kind( &self ) -> KeyType {
		match self {
			SettingValue::Bool( _ ) => KeyType::Bool,
			SettingValue::Int( _ ) => KeyType::Int,
			SettingValue::Text( _ ) => KeyType::Text,
			SettingValue::List( _ ) => KeyType::List,
		}
	}

	pub fn to_json( &self ) -> serde_json::Value {
		match self {
			SettingValue::Bool( value ) => ( *value ).into(),
			SettingValue::Int( value ) => ( *value ).into(),
			SettingValue::Text( value ) => value.as_str().into(),
			SettingValue::List( values ) => values.clone().into(),
		}
	}

	/// The text a script reads: lists are space separated.
	pub fn to_plain( &self ) -> String {
		match self {
			SettingValue::Bool( value ) => value.to_string(),
			SettingValue::Int( value ) => value.to_string(),
			SettingValue::Text( value ) => value.clone(),
			SettingValue::List( values ) => values.join( " " ),
		}
	}
}

/// Every key's value, by `section.key`.
pub type Values = BTreeMap<String , SettingValue>;

/// A Rust type a key can have.
pub trait Setting: Sized {
	#[cfg_attr( not( test ) , allow( dead_code ) )] // read by Config::KEYS, which tests use
	const KIND: KeyType;
	fn from_value( value: &SettingValue ) -> Option<Self>;
	fn to_value( &self ) -> SettingValue;
}

impl Setting for bool {
	const KIND: KeyType = KeyType::Bool;
	fn from_value( value: &SettingValue ) -> Option<bool> {
		match value {
			SettingValue::Bool( inner ) => Some( *inner ),
			_ => None,
		}
	}
	fn to_value( &self ) -> SettingValue {
		SettingValue::Bool( *self )
	}
}

impl Setting for i64 {
	const KIND: KeyType = KeyType::Int;
	fn from_value( value: &SettingValue ) -> Option<i64> {
		match value {
			SettingValue::Int( inner ) => Some( *inner ),
			_ => None,
		}
	}
	fn to_value( &self ) -> SettingValue {
		SettingValue::Int( *self )
	}
}

impl Setting for String {
	const KIND: KeyType = KeyType::Text;
	fn from_value( value: &SettingValue ) -> Option<String> {
		match value {
			SettingValue::Text( inner ) => Some( inner.clone() ),
			_ => None,
		}
	}
	fn to_value( &self ) -> SettingValue {
		SettingValue::Text( self.clone() )
	}
}

impl Setting for Vec<String> {
	const KIND: KeyType = KeyType::List;
	fn from_value( value: &SettingValue ) -> Option<Vec<String>> {
		match value {
			SettingValue::List( inner ) => Some( inner.clone() ),
			_ => None,
		}
	}
	fn to_value( &self ) -> SettingValue {
		SettingValue::List( self.clone() )
	}
}

/// Declares `Config`: one struct per section, one field per key of
/// `defaults.yaml`. Defaults are not here (CFG-3): `from_values` reads them
/// from the file, and a test compares `KEYS` with that file both ways.
macro_rules! settings {
	( $( $section:ident : $Struct:ident { $( $key:ident : $ty:ty ) , * $( , )? } )* ) => {
		$(
			#[derive( Debug , Clone , PartialEq )]
			pub struct $Struct {
				$( pub $key: $ty , )*
			}
		)*

		/// Every setting, typed.
		#[derive( Debug , Clone , PartialEq )]
		pub struct Config {
			$( pub $section: $Struct , )*
		}

		impl Config {
			/// The path and type of every key this build knows.
			#[cfg( test )]
			pub const KEYS: &'static [ ( &'static str , KeyType ) ] = &[
				$( $( (
					concat!( stringify!( $section ) , "." , stringify!( $key ) ),
					<$ty as Setting>::KIND,
				) , )* )*
			];

			/// Builds the configuration from a full set of values.
			pub fn from_values( values: &Values ) -> Result<Config , String> {
				Ok( Config {
					$( $section: $Struct {
						$( $key: {
							let path = concat!( stringify!( $section ) , "." , stringify!( $key ) );
							let value = values
								.get( path )
								.ok_or_else( || format!( "{path} is missing from defaults.yaml" ) )?;
							<$ty as Setting>::from_value( value )
								.ok_or_else( || format!( "{path} has the wrong type" ) )?
						} , )*
					} , )*
				} )
			}

			/// Every key's value, by `section.key`.
			pub fn to_values( &self ) -> Values {
				let mut values = Values::new();
				$( $(
					values.insert(
						concat!( stringify!( $section ) , "." , stringify!( $key ) ).to_string(),
						Setting::to_value( &self.$section.$key ),
					);
				)* )*
				values
			}
		}
	};
}

settings! {
	app: App {
		name: String,
		repo: String,
		description: String,
		accent: String,
		initials: String,
		look: String,
		show_about: bool,
	}
	server: Server {
		host: String,
		port: i64,
		public_url: String,
		app_dir: String,
		static_dir: String,
		language_file: String,
		encrypt_at_rest: bool,
		secure_cookies: bool,
		cookie_name: String,
		trust_proxy: bool,
		trusted_proxies: Vec<String>,
		proxy_header: String,
		body_limit_bytes: i64,
		rate_limit_max: i64,
		rate_limit_window_seconds: i64,
		rate_limit_client_max: i64,
		rate_limit_federation_max: i64,
		rate_limit_signin_max: i64,
		rate_limit_upload_max: i64,
		control_socket: bool,
		mcp: bool,
		maintenance: String,
		announcement: String,
		live_reload: String,
	}
	auth: Auth {
		session_ttl_seconds: i64,
		session_max_age_seconds: i64,
		login_token_ttl_seconds: i64,
		multi_use_login_token_ttl_seconds: i64,
		api_keys: bool,
		api_key_ttl_seconds: i64,
		portal: bool,
		passwords: bool,
		two_factor: bool,
		invite_links: bool,
	}
	logs: Logs {
		enabled: bool,
		retention_days: i64,
		max_total_mb: i64,
		max_file_mb: i64,
		compress_after_days: i64,
		static_assets: bool,
		ui_clicks: bool,
		echo: bool,
	}
	instances: Instances {
		owner_two_factor_required: bool,
		purge_after_days: i64,
		max_open: i64,
		default_max_accounts: i64,
		default_storage_bytes: i64,
		default_requests_per_minute: i64,
	}
	backups: Backups {
		enabled: bool,
		interval_hours: i64,
		keep: i64,
	}
	metrics: Metrics {
		enabled: bool,
	}
	webhooks: Webhooks {
		enabled: bool,
		timeout_seconds: i64,
		allow_private_targets: bool,
	}
	files: Files {
		enabled: bool,
		max_file_bytes: i64,
		quota_bytes_per_user: i64,
		abandoned_upload_hours: i64,
	}
	social: Social {
		home_instance: String,
		public_pages: bool,
		public_search: bool,
		public_search_max: i64,
		public_search_total_max: i64,
		max_characters: i64,
		max_image_bytes: i64,
		max_video_bytes: i64,
	}
	federation: Federation {
		mode: String,
		domain: String,
		keep_remote_days: i64,
		media_cache_mb: i64,
		allow_private_targets: bool,
	}
	transfer: Transfer {
		max_bytes: i64,
	}
	docker: Docker {
		image: String,
		container: String,
		bind_address: String,
		host_port: i64,
		data_dir: String,
		restart: String,
		memory: String,
		cpus: String,
		pids_limit: i64,
		tmpfs_size: String,
	}
	build: Build {
		binary_name: String,
		output_dir: String,
		targets: Vec<String>,
	}
}

/// The defaults of every key, from `defaults.yaml`.
pub fn default_values() -> Values {
	Schema::embedded().keys().map( |key| ( key.path.clone() , key.default.clone() ) ).collect()
}

impl Config {
	/// The configuration `defaults.yaml` alone gives.
	pub fn defaults() -> Config {
		let config = Config::from_values( &default_values() )
			.expect( "every key of defaults.yaml is a key the code knows (CFG-3)" );
		pinned( config )
	}
}

/// The port in `defaults.yaml`. The scaffolder gives each project its own.
#[cfg( test )]
fn default_port() -> i64 {
	Config::defaults().server.port
}

/// What the image pins overrides the file (CFG-50).
fn pinned( mut config: Config ) -> Config {
	if IN_CONTAINER {
		config.server.host = "0.0.0.0".into();
		config.server.app_dir = layout::CONTAINER_DATA.into();
	}
	config
}

/// A file read, decoded and valid.
#[derive( Debug , Clone )]
pub struct Decoded {
	/// What the file holds over the defaults, before the image's pins.
	pub values: Values,
	pub config: Config,
	/// The keys the file sets itself.
	pub in_file: BTreeSet<String>,
}

/// Decodes `text` strictly over the defaults, then validates it (CFG-7 to
/// CFG-10). Every problem is reported, each beginning with its key.
pub fn decode( text: &str ) -> Result<Decoded , Vec<String>> {
	let schema = Schema::embedded();
	let tree = yaml::parse( text ).map_err( |err| vec![ err.to_string() ] )?;
	let mut values = default_values();
	let mut in_file = BTreeSet::new();
	let mut problems = Vec::new();

	match &tree.kind {
		yaml::Kind::Null => {}
		yaml::Kind::Map { entries , .. } => {
			for section in entries {
				let Some( known ) = schema.section( &section.key ) else {
					problems.push( format!(
						"{}: unknown section (line {})",
						section.key , section.key_start.line
					) );
					continue;
				};
				let keys = match &section.value.kind {
					yaml::Kind::Null => continue,
					yaml::Kind::Map { entries , .. } => entries,
					_ => {
						problems.push( format!(
							"{}: expected a mapping of keys, found {} (line {})",
							section.key,
							section.value.describe(),
							section.key_start.line
						) );
						continue;
					}
				};
				for entry in keys {
					let path = format!( "{}.{}" , section.key , entry.key );
					let Some( key ) = known.keys.iter().find( |key| key.name == entry.key ) else {
						problems
							.push( format!( "{path}: unknown key (line {})" , entry.key_start.line ) );
						continue;
					};
					match schema::decode_value( &path , &entry.value , key.kind ) {
						Ok( Some( value ) ) => {
							values.insert( path.clone() , value );
							in_file.insert( path );
						}
						Ok( None ) => {}
						Err( problem ) => problems.push( problem ),
					}
				}
			}
		}
		_ => problems.push( "the file must hold sections of keys, like server: and port:".into() ),
	}
	if !problems.is_empty() {
		return Err( problems );
	}
	let config = match Config::from_values( &values ) {
		Ok( config ) => config,
		Err( problem ) => return Err( vec![ problem ] ),
	};
	let problems = validate::problems( &config );
	if !problems.is_empty() {
		return Err( problems );
	}
	Ok( Decoded { values , config: pinned( config ) , in_file } )
}

/// What the server starts with.
pub struct Started {
	pub location: Location,
	pub layout: Layout,
	pub live: Live,
	pub key: crate::encryption::Key,
}

/// The startup order of spec 09: locate the file, create it (outside the
/// container) if missing, decode and validate, finish an interrupted key
/// rotation with `finish_rotation`, resolve `secret.key`, create the app dir,
/// and build the holder. The caller then owns the 2-second watcher
/// (`Live::check`).
pub fn start(
	finish_rotation: impl FnOnce( &Layout ) -> crate::errors::Result<()>,
) -> crate::errors::Result<Started> {
	use anyhow::{ Context , bail };

	let location = layout::locate();
	if !location.exists {
		if IN_CONTAINER {
			bail!(
				"{} is missing: docker/run.sh mounts it, and the container never creates it",
				location.config_file.display()
			);
		}
		layout::create_config( &location )?;
	}
	let text = std::fs::read_to_string( &location.config_file )
		.with_context( || format!( "reading {}" , location.config_file.display() ) )?;
	let decoded = decode( &text ).map_err( |problems| {
		anyhow::anyhow!(
			"{} is not valid:\n  {}",
			location.config_file.display(),
			problems.join( "\n  " )
		)
	} )?;
	let layout = Layout::resolve( &location , &decoded.config );
	if layout.rotation_pending() {
		if IN_CONTAINER {
			bail!(
				"a key rotation is pending in {}: run docker/rotate-key.sh on the host to finish it",
				layout.rotate_dir().display()
			);
		}
	}
	// Also clears staging that was never committed; the container's is cleared
	// by its next rotation.
	if !IN_CONTAINER && layout.rotate_dir().exists() {
		finish_rotation( &layout )?;
	}
	let key = secret::for_start( &location , &layout )?;
	layout.create_dirs()?;
	let live = Live::new( &location , text , decoded );
	Ok( Started { location , layout , live , key } )
}
