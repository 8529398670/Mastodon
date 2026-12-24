//! The running configuration (CFG-16 to CFG-24): the boot configuration with
//! only the `[live]` keys taken from the current file, swapped in whole so a
//! request never sees half of an edit, and the check that notices an edit.
//!
//! `check` does one look at the file. The caller owns the clock: call it every
//! two seconds from a thread or a task and log what it returns.

use std::collections::{ BTreeSet , HashSet };
use std::sync::atomic::{ AtomicBool , Ordering };
use std::sync::{ Arc , Mutex , MutexGuard };
use std::time::SystemTime;

use arc_swap::ArcSwap;

use super::layout::Location;
use super::schema::{ Apply , Schema };
use super::{ Config , Decoded , Values , decode };
use crate::encryption::sha256_hex;
use crate::time::Time;

/// How often the caller should call `Live::check` (CFG-19).
pub const CHECK_EVERY_SECONDS: u64 = 2;

/// Why the last attempt to apply the file failed.
#[derive( Debug , Clone , PartialEq )]
pub struct LoadError {
	pub message: String,
	pub at: Time,
	/// `file` for a hand edit.
	pub origin: String,
}

#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Level {
	Info,
	Warn,
}

/// Something `check` wants logged, to the console and the activity log.
#[derive( Debug , Clone , PartialEq , Eq )]
pub struct Report {
	pub level: Level,
	pub message: String,
}

/// What an applied file changed, by apply mode, in schema order.
#[derive( Debug , Clone , Default , PartialEq , Eq )]
pub struct Applied {
	pub live: Vec<String>,
	pub restart: Vec<String>,
	pub scripts: Vec<String>,
}

impl Applied {
	pub fn is_empty( &self ) -> bool {
		self.live.is_empty() && self.restart.is_empty() && self.scripts.is_empty()
	}

	/// CFG-22: `config.yaml reloaded: live a, b; on restart c; for the
	/// scripts d`, groups with no keys left out.
	pub fn message( &self ) -> String {
		let mut groups = Vec::new();
		for ( label , keys ) in [
			( "live" , &self.live ),
			( "on restart" , &self.restart ),
			( "for the scripts" , &self.scripts ),
		] {
			if !keys.is_empty() {
				groups.push( format!( "{label} {}" , keys.join( ", " ) ) );
			}
		}
		format!( "config.yaml reloaded: {}" , groups.join( "; " ) )
	}
}

/// `sha256:` and the hex of the file's bytes (CFG-27).
pub fn version_of( text: &str ) -> String {
	format!( "sha256:{}" , sha256_hex( text.as_bytes() ) )
}

/// The running configuration: the boot one with the `[live]` keys of `file`
/// (CFG-16). Anything not tagged live keeps its boot value.
pub fn running_from( boot: &Config , file: &Config ) -> Config {
	let mut values = boot.to_values();
	let wanted = file.to_values();
	for key in Schema::embedded().keys().filter( |key| key.apply == Apply::Live ) {
		if let Some( value ) = wanted.get( &key.path ) {
			values.insert( key.path.clone() , value.clone() );
		}
	}
	Config::from_values( &values ).expect( "the values of a valid configuration build a configuration" )
}

#[derive( Debug , Clone , Copy , PartialEq , Eq )]
struct Stat {
	modified: Option<SystemTime>,
	len: u64,
	links: u64,
}

fn stat_of( path: &std::path::Path ) -> std::io::Result<Stat> {
	let meta = std::fs::metadata( path )?;
	#[cfg( unix )]
	let links = std::os::unix::fs::MetadataExt::nlink( &meta );
	#[cfg( not( unix ) )]
	let links = 1;
	Ok( Stat { modified: meta.modified().ok() , len: meta.len() , links } )
}

struct State {
	last_stat: Option<Stat>,
	/// Content seen once and not yet applied.
	pending: Option<String>,
	/// The version last applied or saved.
	applied_version: String,
	/// What the file held when it was last applied: the last good values.
	applied_values: Values,
	applied_in_file: BTreeSet<String>,
	error: Option<LoadError>,
	/// Contents already reported as failures.
	reported: HashSet<String>,
}

/// The holder of the running configuration.
pub struct Live {
	boot: Arc<Config>,
	current: ArcSwap<Config>,
	location: Location,
	state: Mutex<State>,
	stale: AtomicBool,
}

impl Live {
	/// The holder for a file that was just read and decoded.
	pub fn new( location: &Location , text: String , decoded: Decoded ) -> Live {
		let boot = Arc::new( decoded.config );
		Live {
			current: ArcSwap::from( boot.clone() ),
			boot,
			state: Mutex::new( State {
				last_stat: stat_of( &location.config_file ).ok(),
				pending: None,
				applied_version: version_of( &text ),
				applied_values: decoded.values,
				applied_in_file: decoded.in_file,
				error: None,
				reported: HashSet::new(),
			} ),
			location: location.clone(),
			stale: AtomicBool::new( false ),
		}
	}

	/// What a request reads, once, and uses for the whole request (CFG-17).
	pub fn current( &self ) -> Arc<Config> {
		self.current.load_full()
	}

	/// What was in force at the start: for the listener, the database and
	/// everything else built once.
	pub fn boot( &self ) -> &Arc<Config> {
		&self.boot
	}

	pub fn location( &self ) -> &Location {
		&self.location
	}

	/// The container's mounted file was replaced on the host and the mount
	/// still shows the old one (CFG-24).
	pub fn is_stale( &self ) -> bool {
		self.stale.load( Ordering::Relaxed )
	}

	#[cfg( test )]
	pub fn last_error( &self ) -> Option<LoadError> {
		self.lock().error.clone()
	}

	fn lock( &self ) -> MutexGuard<'_ , State> {
		self.state.lock().unwrap_or_else( |poisoned| poisoned.into_inner() )
	}

	/// Runs `work` holding the holder's lock, which is what keeps a save from
	/// overwriting a hand edit made meanwhile (CFG-29).
	pub fn locked<R>( &self , work: impl FnOnce( &mut Locked ) -> R ) -> R {
		let mut state = self.lock();
		work( &mut Locked { live: self , state: &mut state } )
	}

	/// One look at the file (CFG-19 to CFG-24). Returns what to log.
	pub fn check( &self ) -> Vec<Report> {
		self.locked( |locked| locked.check() )
	}
}

/// The holder with its lock held.
pub struct Locked<'a> {
	live: &'a Live,
	state: &'a mut State,
}

impl Locked<'_> {
	pub fn location( &self ) -> &Location {
		&self.live.location
	}

	pub fn boot( &self ) -> &Config {
		&self.live.boot
	}

	pub fn is_stale( &self ) -> bool {
		self.live.is_stale()
	}

	pub fn read_file( &self ) -> std::io::Result<String> {
		std::fs::read_to_string( &self.live.location.config_file )
	}

	/// The values of the last file that validated.
	pub fn last_good_values( &self ) -> &Values {
		&self.state.applied_values
	}

	/// The keys the last good file set itself.
	pub fn last_good_in_file( &self ) -> &BTreeSet<String> {
		&self.state.applied_in_file
	}

	pub fn last_error( &self ) -> Option<&LoadError> {
		self.state.error.as_ref()
	}

	/// Decodes and validates `text` and, if it is good, swaps its live keys in
	/// and remembers it. If not, nothing changes but the recorded error
	/// (CFG-21). This is the one place a change is applied.
	pub fn apply( &mut self , text: &str , origin: &str ) -> Result<Applied , Vec<String>> {
		match decode( text ) {
			Ok( decoded ) => {
				let mut applied = Applied::default();
				for key in Schema::embedded().keys() {
					if decoded.values.get( &key.path ) == self.state.applied_values.get( &key.path ) {
						continue;
					}
					match key.apply {
						Apply::Live => applied.live.push( key.path.clone() ),
						Apply::Restart => applied.restart.push( key.path.clone() ),
						Apply::Scripts => applied.scripts.push( key.path.clone() ),
					}
				}
				let running = running_from( &self.live.boot , &decoded.config );
				self.live.current.store( Arc::new( running ) );
				self.state.applied_values = decoded.values;
				self.state.applied_in_file = decoded.in_file;
				self.state.applied_version = version_of( text );
				self.state.pending = None;
				self.state.error = None;
				Ok( applied )
			}
			Err( problems ) => {
				self.state.error = Some( LoadError {
					message: problems.join( "; " ),
					at: Time::now(),
					origin: origin.to_string(),
				} );
				Err( problems )
			}
		}
	}

	/// Notes that the file was just written with `text`, so the check does not
	/// take its own save for a hand edit.
	pub fn saved( &mut self , text: &str ) {
		self.state.applied_version = version_of( text );
		self.state.pending = None;
		self.state.last_stat = stat_of( &self.live.location.config_file ).ok();
	}

	fn fail( &mut self , key: String , message: String ) -> Vec<Report> {
		self.state.error =
			Some( LoadError { message: message.clone() , at: Time::now() , origin: "file".into() } );
		if self.state.reported.insert( key ) {
			vec![ Report { level: Level::Warn , message } ]
		} else {
			Vec::new()
		}
	}

	fn check( &mut self ) -> Vec<Report> {
		let path = self.live.location.config_file.clone();
		let stat = match stat_of( &path ) {
			Ok( stat ) => stat,
			Err( err ) => {
				let message = format!(
					"config.yaml cannot be read, so the last good version stays in force: {err}"
				);
				return self.fail( message.clone() , message );
			}
		};
		if stat.links == 0 {
			if self.live.stale.swap( true , Ordering::Relaxed ) {
				return Vec::new();
			}
			return vec![ Report {
				level: Level::Warn,
				message: "config.yaml was replaced on the host and this container still sees the old file; \
                          saving from the Settings screen is refused until the container restarts"
					.into(),
			} ];
		}
		if self.state.last_stat == Some( stat ) && self.state.pending.is_none() {
			return Vec::new();
		}
		self.state.last_stat = Some( stat );
		let text = match std::fs::read_to_string( &path ) {
			Ok( text ) => text,
			Err( err ) => {
				let message = format!(
					"config.yaml cannot be read, so the last good version stays in force: {err}"
				);
				return self.fail( message.clone() , message );
			}
		};
		let version = version_of( &text );
		if version == self.state.applied_version {
			self.state.pending = None;
			return Vec::new();
		}
		// CFG-20: only content seen on two checks in a row is applied.
		if self.state.pending.as_deref() != Some( version.as_str() ) {
			self.state.pending = Some( version );
			return Vec::new();
		}
		self.state.pending = None;
		match self.apply( &text , "file" ) {
			Ok( applied ) if applied.is_empty() => Vec::new(),
			Ok( applied ) => vec![ Report { level: Level::Info , message: applied.message() } ],
			Err( problems ) => self.fail(
				version,
				format!(
					"config.yaml was not applied and the last good version stays in force: {}",
					problems.join( "; " )
				),
			),
		}
	}
}

#[cfg( test )]
mod tests {
	use super::super::default_port;
	use super::*;
	use crate::config::{ SettingValue , defaults_text };

	fn holder( text: &str ) -> ( tempfile::TempDir , Live ) {
		let folder = tempfile::tempdir().unwrap();
		let path = folder.path().join( "config" ).join( "config.yaml" );
		std::fs::create_dir_all( path.parent().unwrap() ).unwrap();
		std::fs::write( &path , text ).unwrap();
		let location = Location::of( path );
		let decoded = decode( text ).unwrap();
		( folder , Live::new( &location , text.to_string() , decoded ) )
	}

	fn rewrite( live: &Live , text: &str ) {
		std::fs::write( &live.location().config_file , text ).unwrap();
	}

	fn port_line() -> String {
		format!( "port: {}\n" , default_port() )
	}

	fn change_line( text: &str , from: &str , to: &str ) -> String {
		assert!( text.contains( from ) , "{from}" );
		text.replacen( from , to , 1 )
	}

	#[test]
	fn a_live_key_changes_the_running_configuration_and_a_restart_key_does_not() {
		let text = defaults_text();
		let ( _folder , live ) = holder( text );
		let edited = change_line( text , "announcement: \"\"" , "announcement: \"Hello\"" );
		let edited = change_line( &edited , &port_line() , "port: 9090\n" );
		let applied = live.locked( |locked| locked.apply( &edited , "test" ) ).unwrap();
		assert_eq!( applied.live , [ "server.announcement" ] );
		assert_eq!( applied.restart , [ "server.port" ] );
		let now = live.current();
		assert_eq!( now.server.announcement , "Hello" );
		assert_eq!( now.server.port , default_port() , "a restart key waits for the restart" );
		assert_eq!( live.boot().server.announcement , "" );
	}

	#[test]
	fn every_live_key_is_copied_and_no_other_is() {
		let schema = Schema::embedded();
		let boot = Config::defaults();
		for key in schema.keys() {
			let mut values = boot.to_values();
			values.insert(
				key.path.clone(),
				match &key.default {
					SettingValue::Bool( value ) => SettingValue::Bool( !value ),
					SettingValue::Int( value ) => SettingValue::Int( value + 1 ),
					SettingValue::Text( value ) => SettingValue::Text( format!( "{value}x" ) ),
					SettingValue::List( value ) => SettingValue::List(
						value.iter().cloned().chain( [ "added".to_string() ] ).collect(),
					),
				},
			);
			let file = Config::from_values( &values ).unwrap();
			let running = running_from( &boot , &file );
			let copied = running.to_values()[ &key.path ] != boot.to_values()[ &key.path ];
			assert_eq!(
				copied,
				key.apply == Apply::Live,
				"{} is tagged {}",
				key.path,
				key.apply.name()
			);
		}
	}

	#[test]
	fn an_invalid_file_changes_nothing_and_records_the_error() {
		let text = defaults_text();
		let ( _folder , live ) = holder( text );
		let broken = change_line( text , &port_line() , "port: 0\n" );
		assert!( live.locked( |locked| locked.apply( &broken , "file" ) ).is_err() );
		assert_eq!( live.current().server.port , default_port() );
		let error = live.last_error().unwrap();
		assert!( error.message.contains( "server.port must be 1 to 65535" ) );
		assert_eq!( error.origin , "file" );
	}

	#[test]
	fn an_edit_is_applied_only_when_two_checks_see_the_same_content() {
		let text = defaults_text();
		let ( _folder , live ) = holder( text );
		assert!( live.check().is_empty() , "nothing changed" );
		rewrite( &live , &change_line( text , "announcement: \"\"" , "announcement: \"One\"" ) );
		assert!( live.check().is_empty() );
		assert_eq!( live.current().server.announcement , "" , "seen once is not applied" );
		// Caught half way through another write: the first content is dropped.
		rewrite( &live , &change_line( text , "announcement: \"\"" , "announcement: \"Two\"  " ) );
		assert!( live.check().is_empty() );
		assert_eq!( live.current().server.announcement , "" );
		let reports = live.check();
		assert_eq!( live.current().server.announcement , "Two" );
		assert_eq!(
			reports,
			[ Report {
				level: Level::Info,
				message: "config.yaml reloaded: live server.announcement".into()
			} ]
		);
		assert!( live.check().is_empty() , "a reload that changed nothing is silent" );
	}

	#[test]
	fn the_reload_report_groups_keys_by_mode() {
		let text = defaults_text();
		let ( _folder , live ) = holder( text );
		let edited = change_line( text , "announcement: \"\"" , "announcement: \"x\"" );
		let edited = change_line( &edited , &port_line() , "port: 9090\n" );
		let edited = change_line( &edited , "memory: 512m" , "memory: 1g" );
		rewrite( &live , &edited );
		live.check();
		let reports = live.check();
		assert_eq!(
			reports[ 0 ].message,
			"config.yaml reloaded: live server.announcement; on restart server.port; for the scripts docker.memory"
		);
	}

	#[test]
	fn a_bad_edit_is_reported_once_per_content() {
		let text = defaults_text();
		let ( _folder , live ) = holder( text );
		rewrite( &live , &change_line( text , &port_line() , "port: 0\n" ) );
		live.check();
		let first = live.check();
		assert_eq!( first.len() , 1 );
		assert_eq!( first[ 0 ].level , Level::Warn );
		assert!( first[ 0 ].message.contains( "server.port must be 1 to 65535" ) );
		assert!( live.check().is_empty() );
		assert!( live.check().is_empty() );
		assert_eq!( live.current().server.port , default_port() );
		// A different bad content is a new report.
		rewrite( &live , &change_line( text , &port_line() , "port: 70000\n" ) );
		live.check();
		assert_eq!( live.check().len() , 1 );
	}

	#[test]
	fn a_save_is_not_news_to_the_check() {
		let text = defaults_text();
		let ( _folder , live ) = holder( text );
		let edited = change_line( text , "announcement: \"\"" , "announcement: \"Saved\"" );
		live.locked( |locked| {
			std::fs::write( &locked.location().config_file , &edited ).unwrap();
			locked.saved( &edited );
			locked.apply( &edited , "settings" ).unwrap();
		} );
		assert!( live.check().is_empty() );
		assert!( live.check().is_empty() );
		assert_eq!( live.current().server.announcement , "Saved" );
	}

	#[test]
	fn an_unreadable_file_is_reported_and_the_last_good_version_stays() {
		let text = defaults_text();
		let ( _folder , live ) = holder( text );
		std::fs::remove_file( &live.location().config_file ).unwrap();
		let reports = live.check();
		assert_eq!( reports.len() , 1 );
		assert!( reports[ 0 ].message.contains( "cannot be read" ) );
		assert!( live.check().is_empty() );
		assert_eq!( live.current().server.port , default_port() );
	}

	#[test]
	fn the_message_is_empty_of_groups_with_no_keys() {
		let applied = Applied {
			live: vec![ "a.b".into() , "a.c".into() ],
			restart: vec![],
			scripts: vec![ "d.e".into() ],
		};
		assert_eq!( applied.message() , "config.yaml reloaded: live a.b, a.c; for the scripts d.e" );
	}
}
