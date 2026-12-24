//! The list of instances, kept in `control.db` and in memory (INST-31), and
//! their databases, opened when they are first used.

use std::collections::HashMap;
use std::path::{ Path , PathBuf };
use std::sync::atomic::{ AtomicUsize , Ordering };
use std::sync::{ Arc , Mutex , MutexGuard };
use std::time::{ Duration , Instant };

use macros::schema;
use serde::{ Deserialize , Serialize };

use crate::config::Config;
use crate::db::{ INSTANCE_MIGRATIONS , INSTANCES , Options , Store , create_private_dir };
use crate::encryption::{ Key , base64url , random_bytes };
use crate::errors::{ Refusal , Result , code , conflict , not_found , refuse };
use crate::time::Time;

/// The scope of the container itself.
pub const CONTROL: &str = "c";

/// How long a database nobody uses stays open.
const IDLE: Duration = Duration::from_secs( 10 * 60 );

#[schema]
#[derive( Default )]
pub enum Status {
	#[default]
	Active,
	Archived,
	/// Being restored (INST-38).
	Offline,
	/// Its files are gone (INST-34).
	Purged,
}

/// An instance's own limits. 0 is the container's default (INST-32).
#[derive( Debug , Clone , Copy , PartialEq , Eq , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Limits {
	pub max_accounts: u64,
	pub storage_bytes: u64,
	pub requests_per_minute: i64,
}

/// What the owner switched off for one instance.
#[derive( Debug , Clone , Copy , PartialEq , Eq , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Overrides {
	pub passwords_off: bool,
	pub invite_links_off: bool,
	pub api_keys_off: bool,
}

/// One row of the registry.
#[derive( Debug , Clone , PartialEq , Eq , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Instance {
	pub iid: String,
	pub name: String,
	pub status: Status,
	pub created_at: Option<Time>,
	pub archived_at: Option<Time>,
	pub limits: Limits,
	pub auth_overrides: Overrides,
	/// The host name that is this instance's alone, or empty.
	pub address: String,
}

/// The database a request works in: one instance's, or control's (INST-6).
/// While one is held, the instance's files are not moved from under it.
pub struct Scope {
	/// `c`, or the instance's id.
	pub id: String,
	pub store: Arc<Store>,
	/// The folder its files and logs are in.
	pub folder: PathBuf,
	/// The registry row as it was when the scope was taken. Empty for control.
	pub instance: Instance,
	_inside: Option<Inside>,
}

impl Scope {
	pub fn is_control( &self ) -> bool {
		self.id == CONTROL
	}
}

struct Inside( Arc<AtomicUsize> );

impl Drop for Inside {
	fn drop( &mut self ) {
		self.0.fetch_sub( 1 , Ordering::SeqCst );
	}
}

struct Open {
	store: Arc<Store>,
	inside: Arc<AtomicUsize>,
	used: Instant,
}

pub struct Registry {
	control: Arc<Store>,
	app_dir: PathBuf,
	root: Key,
	encrypt: bool,
	max_open: usize,
	state: Mutex<State>,
	/// One lock per instance, held while its database opens, so a slow
	/// migration of one does not hold up the others.
	opening: Mutex<HashMap<String , Arc<Mutex<()>>>>,
}

#[derive( Default )]
struct State {
	rows: HashMap<String , Instance>,
	open: HashMap<String , Open>,
}

impl Instance {
	/// The accounts allowed here: its own limit, else the container's default.
	/// 0 is no limit (INST-32).
	pub fn max_accounts( &self , config: &Config ) -> u64 {
		match self.limits.max_accounts {
			0 => u64::try_from( config.instances.default_max_accounts ).unwrap_or( 0 ),
			own => own,
		}
	}

	/// The file bytes allowed here. 0 is no limit.
	pub fn storage_bytes( &self , config: &Config ) -> u64 {
		match self.limits.storage_bytes {
			0 => u64::try_from( config.instances.default_storage_bytes ).unwrap_or( 0 ),
			own => own,
		}
	}
}

impl Registry {
	pub fn load(
		control: Arc<Store>,
		app_dir: &Path,
		root: Key,
		encrypt: bool,
		max_open: usize,
	) -> Result<Registry> {
		let mut rows = control.read( |tx| tx.list::<Instance>( INSTANCES ) )?;
		for row in rows.iter_mut().filter( |row| row.status == Status::Offline ) {
			// Nothing is restoring it now: the process that was has ended.
			undo_cut_swap( &app_dir.join( "instances" ) , &row.iid )?;
			row.status = if row.archived_at.is_some() { Status::Archived } else { Status::Active };
			control.write( |tx| tx.put( INSTANCES , &row.iid , &*row ) )?;
		}
		let rows = rows.into_iter().map( |row| ( row.iid.clone() , row ) ).collect();
		Ok( Registry {
			control,
			app_dir: app_dir.to_path_buf(),
			root,
			encrypt,
			max_open: max_open.max( 1 ),
			state: Mutex::new( State { rows , open: HashMap::new() } ),
			opening: Mutex::default(),
		} )
	}

	fn state( &self ) -> MutexGuard<'_ , State> {
		self.state.lock().unwrap_or_else( |poisoned| poisoned.into_inner() )
	}

	pub fn control( &self ) -> Scope {
		Scope {
			id: CONTROL.into(),
			store: self.control.clone(),
			folder: self.app_dir.clone(),
			instance: Instance::default(),
			_inside: None,
		}
	}

	pub fn app_dir( &self ) -> &Path {
		&self.app_dir
	}

	/// Whether records are sealed at rest (`server.encrypt_at_rest`).
	pub fn encrypts( &self ) -> bool {
		self.encrypt
	}

	pub fn folder( &self , iid: &str ) -> PathBuf {
		self.app_dir.join( "instances" ).join( iid )
	}

	pub fn root_key( &self , iid: &str ) -> Key {
		self.root.instance_root( iid )
	}

	pub fn get( &self , iid: &str ) -> Option<Instance> {
		self.state().rows.get( iid ).cloned()
	}

	/// Every row, oldest first.
	pub fn list( &self ) -> Vec<Instance> {
		let mut rows: Vec<_> = self.state().rows.values().cloned().collect();
		rows.sort_by( |a , b| ( a.created_at , &a.iid ).cmp( &( b.created_at , &b.iid ) ) );
		rows
	}

	pub fn active( &self ) -> Vec<Instance> {
		self.list().into_iter().filter( |row| row.status == Status::Active ).collect()
	}

	/// The scope a credential names. `None` for one that does not exist or is
	/// not active: the caller answers as for a wrong secret (INST-15). One
	/// that is being restored is a refusal.
	pub fn enter( &self , scope: &str ) -> Result<Option<Scope>> {
		if scope == CONTROL {
			return Ok( Some( self.control() ) );
		}
		match self.get( scope ).map( |row| row.status ) {
			Some( Status::Active ) => {}
			Some( Status::Offline ) => return Err( offline().into() ),
			_ => return Ok( None ),
		}
		if let Some( scope ) = self.enter_open( scope )? {
			return Ok( Some( scope ) );
		}
		let lock = {
			let mut opening = self.opening.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
			opening.entry( scope.to_string() ).or_default().clone()
		};
		let _opening = lock.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
		// Someone else may have opened it while this one waited.
		if let Some( scope ) = self.enter_open( scope )? {
			return Ok( Some( scope ) );
		}
		let store = Store::open( &self.folder( scope ).join( "app.db" ) , &self.options( scope ) )?;
		self.make_room();
		self.state().open.insert(
			scope.to_string(),
			Open { store: Arc::new( store ) , inside: Arc::default() , used: Instant::now() },
		);
		self.enter_open( scope )
	}

	/// Like [`Registry::enter`], for the owner's routes, which say what is
	/// wrong.
	pub fn enter_named( &self , iid: &str ) -> Result<Scope> {
		self.enter( iid )?.ok_or_else( || not_found( "instance not found" ).into() )
	}

	fn enter_open( &self , iid: &str ) -> Result<Option<Scope>> {
		let mut state = self.state();
		// Read again under the lock: it may have gone offline since.
		let Some( instance ) = state.rows.get( iid ).cloned() else { return Ok( None ) };
		match instance.status {
			Status::Active => {}
			Status::Offline => return Err( offline().into() ),
			_ => return Ok( None ),
		}
		let Some( open ) = state.open.get_mut( iid ) else { return Ok( None ) };
		open.used = Instant::now();
		open.inside.fetch_add( 1 , Ordering::SeqCst );
		Ok( Some( Scope {
			id: iid.to_string(),
			store: open.store.clone(),
			folder: self.folder( iid ),
			instance,
			_inside: Some( Inside( open.inside.clone() ) ),
		} ) )
	}

	pub fn options( &self , iid: &str ) -> Options {
		Options { root: self.root_key( iid ) , encrypt: self.encrypt , migrations: INSTANCE_MIGRATIONS }
	}

	/// The database of an instance that is not being served (archived), for a
	/// backup or an export; the open one when it is open. One that is being
	/// restored is refused.
	pub fn store_of( &self , iid: &str ) -> Result<Arc<Store>> {
		let row = self.get( iid ).ok_or_else( || not_found( "instance not found" ) )?;
		match row.status {
			Status::Offline => return Err( offline().into() ),
			Status::Purged => return Err( not_found( "instance not found" ).into() ),
			Status::Active | Status::Archived => {}
		}
		let lock = {
			let mut opening = self.opening.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
			opening.entry( iid.to_string() ).or_default().clone()
		};
		let _opening = lock.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
		if let Some( open ) = self.state().open.get( iid ) {
			return Ok( open.store.clone() );
		}
		Ok( Arc::new( Store::open( &self.folder( iid ).join( "app.db" ) , &self.options( iid ) )? ) )
	}

	/// Runs `work` while nothing opens this instance's database: for the swap
	/// of its files (INST-38).
	pub fn exclusively<R>( &self , iid: &str , work: impl FnOnce() -> R ) -> R {
		let lock = {
			let mut opening = self.opening.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
			opening.entry( iid.to_string() ).or_default().clone()
		};
		let _opening = lock.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
		work()
	}

	/// Before one more opens: closes the databases nobody has used for a
	/// while, then the one used longest ago when too many are still open. One
	/// that is in use stays: the limit bends rather than refuse a request.
	fn make_room( &self ) {
		let mut state = self.state();
		state
			.open
			.retain( |_ , open| open.inside.load( Ordering::SeqCst ) > 0 || open.used.elapsed() < IDLE );
		while state.open.len() >= self.max_open {
			let oldest = state
				.open
				.iter()
				.filter( |( _ , open )| open.inside.load( Ordering::SeqCst ) == 0 )
				.min_by_key( |( _ , open )| open.used )
				.map( |( iid , _ )| iid.clone() );
			match oldest {
				Some( iid ) => state.open.remove( &iid ),
				None => return,
			};
		}
	}

	/// Makes an instance's folder and database, and its row. `fill` writes its
	/// first records; the row appears only once they are there.
	pub fn create<R>(
		&self,
		name: &str,
		fill: impl FnOnce( &str , &Store ) -> Result<R>,
	) -> Result<( Instance , R )> {
		let iid = base64url( &random_bytes::<9>() );
		let folder = self.folder( &iid );
		create_private_dir( &folder )?;
		let made = Store::open( &folder.join( "app.db" ) , &self.options( &iid ) )
			.and_then( |store| Ok( ( fill( &iid , &store )? , store ) ) )
			.and_then( |( result , store )| {
				let row = Instance {
					iid: iid.clone(),
					name: name.to_string(),
					created_at: Some( Time::now() ),
					..Instance::default()
				};
				self.save( &row )?;
				Ok( ( row , result , store ) )
			} );
		match made {
			Ok( ( row , result , store ) ) => {
				self.make_room();
				let open =
					Open { store: Arc::new( store ) , inside: Arc::default() , used: Instant::now() };
				self.state().open.insert( iid , open );
				Ok( ( row , result ) )
			}
			Err( err ) => {
				// Nothing refers to the folder yet.
				let _ = std::fs::remove_dir_all( &folder );
				Err( err )
			}
		}
	}

	fn save( &self , row: &Instance ) -> Result<()> {
		self.control.write( |tx| tx.put( INSTANCES , row.iid.as_str() , row ) )?;
		self.state().rows.insert( row.iid.clone() , row.clone() );
		Ok( () )
	}

	/// Changes a row: in `control.db` first, then in memory.
	pub fn update(
		&self,
		iid: &str,
		change: impl FnOnce( &mut Instance ) -> Result<()>,
	) -> Result<Instance> {
		let row = self.control.write( |tx| {
			let mut row = tx
				.get::<Instance>( INSTANCES , iid )?
				.ok_or_else( || not_found( "instance not found" ) )?;
			change( &mut row )?;
			tx.put( INSTANCES , iid , &row )?;
			Ok( row )
		} )?;
		self.state().rows.insert( iid.to_string() , row.clone() );
		Ok( row )
	}

	/// The instance a host name belongs to, whether or not it is active: an
	/// address never falls to another one while its own is archived.
	pub fn at_address( &self , host: &str ) -> Option<Instance> {
		if host.is_empty() {
			return None;
		}
		let state = self.state();
		state.rows.values().find( |row| row.status != Status::Purged && row.address == host ).cloned()
	}

	/// Gives an instance its address, or takes it away. No two have the same.
	pub fn set_address( &self , iid: &str , address: &str ) -> Result<Instance> {
		let row = self.control.write( |tx| {
			let rows = tx.list::<Instance>( INSTANCES )?;
			let is_taken = !address.is_empty()
				&& rows.iter().any( |row| {
					row.iid != iid && row.status != Status::Purged && row.address == address
				} );
			if is_taken {
				return Err( conflict( "address_taken" ).into() );
			}
			let mut row = tx
				.get::<Instance>( INSTANCES , iid )?
				.ok_or_else( || not_found( "instance not found" ) )?;
			row.address = address.to_string();
			tx.put( INSTANCES , iid , &row )?;
			Ok( row )
		} )?;
		self.state().rows.insert( iid.to_string() , row.clone() );
		Ok( row )
	}

	/// Waits until nobody is inside, then closes the database. The instance
	/// must no longer be active. Answers whether it closed in time.
	pub fn drain( &self , iid: &str , patience: Duration ) -> bool {
		let deadline = Instant::now() + patience;
		loop {
			{
				let mut state = self.state();
				let busy =
					state.open.get( iid ).is_some_and( |open| open.inside.load( Ordering::SeqCst ) > 0 );
				if !busy {
					state.open.remove( iid );
					return true;
				}
			}
			if Instant::now() >= deadline {
				return false;
			}
			std::thread::sleep( Duration::from_millis( 20 ) );
		}
	}

	/// Closes everything, at the end of the process.
	pub fn close( &self ) {
		self.state().open.clear();
	}
}

/// Puts back what a restore had set aside when a crash cut its swap short
/// (INST-38). A folder that has its `app.db` needs nothing: it moves out first
/// and in last.
fn undo_cut_swap( instances: &Path , iid: &str ) -> Result<()> {
	let folder = instances.join( iid );
	if folder.join( "app.db" ).exists() {
		return Ok( () );
	}
	let prefix = format!( "{iid}.before-restore-" );
	let mut kept: Vec<PathBuf> = std::fs::read_dir( instances )?
		.flatten()
		.filter( |entry| entry.file_name().to_string_lossy().starts_with( &prefix ) )
		.map( |entry| entry.path() )
		.filter( |path| path.join( "app.db" ).exists() )
		.collect();
	kept.sort_by_key( |path| stamp_order( &path.to_string_lossy() ) );
	let Some( kept ) = kept.pop() else { return Ok( () ) };
	if kept.join( "storage" ).exists() {
		if folder.join( "storage" ).exists() {
			std::fs::rename( folder.join( "storage" ) , kept.join( "storage.unfinished" ) )?;
		}
		std::fs::rename( kept.join( "storage" ) , folder.join( "storage" ) )?;
	}
	std::fs::rename( kept.join( "app.db" ) , folder.join( "app.db" ) )?;
	Ok( () )
}

/// Restores in order: by time, and within one second by the number after it
/// (none, -2, -3, ... -10).
fn stamp_order( name: &str ) -> ( String , u32 ) {
	let stamp = name.rsplit( ".before-restore-" ).next().unwrap_or_default();
	let mut parts = stamp.splitn( 3 , '-' );
	let ( day , clock ) = ( parts.next().unwrap_or_default() , parts.next().unwrap_or_default() );
	( format!( "{day}-{clock}" ) , parts.next().and_then( |number| number.parse().ok() ).unwrap_or( 0 ) )
}

/// An id as INST-4 shapes it: 12 characters of base64url.
pub fn is_iid( text: &str ) -> bool {
	text.len() == 12
		&& text.bytes().all( |byte| byte.is_ascii_alphanumeric() || matches!( byte , b'-' | b'_' ) )
}

pub fn offline() -> Refusal {
	refuse( 503 , "this instance is being restored" ).code( code::INSTANCE_OFFLINE ).retry_after( 30 )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::db::{ CONTROL_MIGRATIONS , META };
	use crate::errors::as_refusal;

	fn registry( folder: &Path , max_open: usize ) -> Registry {
		let root = Key::parse( &"ab".repeat( 32 ) ).unwrap();
		let options = Options { root: root.clone() , encrypt: true , migrations: CONTROL_MIGRATIONS };
		let control = Store::open( &folder.join( "control.db" ) , &options ).unwrap();
		Registry::load( Arc::new( control ) , folder , root , true , max_open ).unwrap()
	}

	fn create( registry: &Registry , name: &str ) -> String {
		let fill = |_: &str , store: &Store| store.write( |tx| tx.put( META , "name" , &name ) );
		registry.create( name , fill ).unwrap().0.iid
	}

	#[test]
	fn each_instance_has_its_own_database() {
		let folder = tempfile::tempdir().unwrap();
		let registry = registry( folder.path() , 1 );
		let ( a , b ) = ( create( &registry , "a" ) , create( &registry , "b" ) );
		assert!( is_iid( &a ) && a != b );
		for ( iid , name ) in [ ( &a , "a" ) , ( &b , "b" ) , ( &a , "a" ) ] {
			let scope = registry.enter( iid ).unwrap().unwrap();
			let stored: Option<String> = scope.store.read( |tx| tx.get( META , "name" ) ).unwrap();
			assert_eq!( stored.as_deref() , Some( name ) );
		}
		assert_eq!( registry.state().open.len() , 1 );
	}

	#[test]
	fn only_an_active_instance_is_entered() {
		let folder = tempfile::tempdir().unwrap();
		let registry = registry( folder.path() , 8 );
		let iid = create( &registry , "a" );
		let set = |status| {
			registry.update( &iid , |row| {
				row.status = status;
				Ok( () )
			} )
		};
		assert!( registry.enter( "unknown" ).unwrap().is_none() );
		set( Status::Archived ).unwrap();
		assert!( registry.enter( &iid ).unwrap().is_none() );
		set( Status::Offline ).unwrap();
		let refused = registry.enter( &iid ).err().unwrap();
		assert_eq!( as_refusal( &refused ).unwrap().sent_code() , Some( code::INSTANCE_OFFLINE ) );
		set( Status::Active ).unwrap();
		assert!( registry.enter( &iid ).unwrap().is_some() );
	}

	#[test]
	fn an_address_is_one_instances_alone() {
		let folder = tempfile::tempdir().unwrap();
		let registry = registry( folder.path() , 8 );
		let ( a , b ) = ( create( &registry , "a" ) , create( &registry , "b" ) );
		let at = |registry: &Registry , host: &str| registry.at_address( host ).map( |row| row.iid );
		assert_eq!( at( &registry , "" ) , None );
		registry.set_address( &a , "a.example" ).unwrap();
		assert!( registry.set_address( &b , "a.example" ).is_err() );
		assert_eq!( at( &registry , "a.example" ) , Some( a.clone() ) );
		let set = |status| {
			registry.update( &a , |row| {
				row.status = status;
				Ok( () )
			} )
		};
		// Archived it keeps its address; deleted for good it does not.
		set( Status::Archived ).unwrap();
		assert_eq!( at( &registry , "a.example" ) , Some( a.clone() ) );
		assert!( registry.set_address( &b , "a.example" ).is_err() );
		set( Status::Purged ).unwrap();
		assert_eq!( at( &registry , "a.example" ) , None );
		registry.set_address( &b , "a.example" ).unwrap();
		let registry = restarted( registry , folder.path() );
		assert_eq!( at( &registry , "a.example" ) , Some( b ) );
	}

	#[test]
	fn draining_waits_for_whoever_is_inside() {
		let folder = tempfile::tempdir().unwrap();
		let registry = registry( folder.path() , 8 );
		let iid = create( &registry , "a" );
		let scope = registry.enter( &iid ).unwrap();
		assert!( !registry.drain( &iid , Duration::from_millis( 1 ) ) );
		drop( scope );
		assert!( registry.drain( &iid , Duration::from_millis( 1 ) ) );
		assert!( !registry.state().open.contains_key( &iid ) );
	}

	#[test]
	fn a_failed_creation_leaves_nothing() {
		let folder = tempfile::tempdir().unwrap();
		let registry = registry( folder.path() , 8 );
		let failed = registry.create( "a" , |_ , _| Err::<() , _>( not_found( "no" ).into() ) );
		assert!( failed.is_err() && registry.list().is_empty() );
		let left = std::fs::read_dir( folder.path().join( "instances" ) ).unwrap().count();
		assert_eq!( left , 0 );
	}

	/// Loads the registry again, as the next start does.
	fn restarted( registry: Registry , folder: &Path ) -> Registry {
		let ( control , root ) = ( registry.control.clone() , registry.root.clone() );
		let encrypt = registry.encrypts();
		drop( registry );
		Registry::load( control , folder , root , encrypt , 8 ).unwrap()
	}

	#[test]
	fn a_restore_cut_short_by_a_crash_is_undone_at_the_next_start() {
		// The renames of a swap, in order; a crash may come after any of them.
		let moves = [ ( "app.db" , true ) , ( "storage" , true ) , ( "storage" , false ) ];
		for done in 0..=moves.len() {
			let temp = tempfile::tempdir().unwrap();
			let registry = registry( temp.path() , 8 );
			let iid = create( &registry , "a" );
			registry.drain( &iid , Duration::from_millis( 1 ) );
			let folder = registry.folder( &iid );
			let kept = temp.path().join( format!( "instances/{iid}.before-restore-20260101-000000" ) );
			let staged = temp.path().join( "staged" );
			for dir in [ &kept , &staged.join( "storage" ) , &folder.join( "storage" ) ] {
				std::fs::create_dir_all( dir ).unwrap();
			}
			std::fs::write( folder.join( "storage/mark" ) , "old" ).unwrap();
			std::fs::write( staged.join( "storage/mark" ) , "new" ).unwrap();
			for ( name , aside ) in &moves[ ..done ] {
				let ( from , to ) = if *aside { ( &folder , &kept ) } else { ( &staged , &folder ) };
				std::fs::rename( from.join( name ) , to.join( name ) ).unwrap();
			}
			let offline = |row: &mut Instance| {
				row.status = Status::Offline;
				Ok( () )
			};
			registry.update( &iid , offline ).unwrap();

			let registry = restarted( registry , temp.path() );
			assert_eq!( registry.get( &iid ).unwrap().status , Status::Active );
			let mark = std::fs::read_to_string( folder.join( "storage/mark" ) ).unwrap();
			assert_eq!( mark , "old" , "after {done} renames" );
			let scope = registry.enter( &iid ).unwrap().unwrap();
			let name: Option<String> = scope.store.read( |tx| tx.get( META , "name" ) ).unwrap();
			assert_eq!( name.as_deref() , Some( "a" ) , "after {done} renames" );
		}
	}

	#[test]
	fn the_newest_restore_is_the_last_one_numbered() {
		let mut names = [ "20260102-030405-10" , "20260102-030405" , "20260102-030405-9" , "20260101-235959-30" ]
			.map( |stamp| format!( "/x/AAAAAAAAAAAA.before-restore-{stamp}" ) );
		names.sort_by_key( |name| stamp_order( name ) );
		assert!( names[ 0 ].ends_with( "20260101-235959-30" ) );
		assert!( names[ 3 ].ends_with( "030405-10" ) );
	}

	#[test]
	fn an_archived_instance_left_offline_comes_back_archived() {
		let temp = tempfile::tempdir().unwrap();
		let registry = registry( temp.path() , 8 );
		let iid = create( &registry , "a" );
		let change = |row: &mut Instance| {
			row.status = Status::Offline;
			row.archived_at = Some( Time::now() );
			Ok( () )
		};
		registry.update( &iid , change ).unwrap();
		let registry = restarted( registry , temp.path() );
		assert_eq!( registry.get( &iid ).unwrap().status , Status::Archived );
	}
}
