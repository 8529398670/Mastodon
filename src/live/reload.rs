//! Frontend live reload (LIVE-7, LIVE-10): a long poll that answers when the
//! static files change or the process restarts.
//!
//! The tree is walked every 300 ms and compared by modification time and
//! size. A static tree is a few hundred files, which costs less than a
//! file-watching dependency.

use std::collections::HashMap;
use std::path::{ Path , PathBuf };
use std::sync::atomic::{ AtomicBool , Ordering };
use std::sync::{ Arc , Mutex };
use std::time::{ Duration , SystemTime };

use serde::Serialize;
use tokio::sync::watch;

const POLL_EVERY: Duration = Duration::from_millis( 300 );
const HOLD_FOR: Duration = Duration::from_secs( 25 );

/// Whether `server.live_reload` turns the route on (LIVE-10): `auto` only for
/// a development build whose static files are on disk.
pub fn enabled( setting: &str , version: &str , static_on_disk: bool ) -> bool {
	match setting {
		"always" => true,
		"auto" => version == "dev" && static_on_disk,
		_ => false,
	}
}

/// The answer of `GET /api/live`. `changed` is null unless the page is
/// exactly one stamp behind.
#[derive( Debug , Clone , PartialEq , Eq , Serialize )]
pub struct Reply {
	pub boot: String,
	pub stamp: u64,
	pub changed: Option<Vec<String>>,
}

type Files = HashMap<String , ( SystemTime , u64 )>;

#[derive( Default )]
struct State {
	stamp: u64,
	changed: Vec<String>,
}

struct Inner {
	boot: String,
	state: Mutex<State>,
	/// The stamp, for waiters to wake on.
	wake: watch::Sender<u64>,
	closed: AtomicBool,
	hold: Duration,
}

/// Watches the static directory. Clones share one watcher.
#[derive( Clone )]
pub struct Reload {
	inner: Arc<Inner>,
}

impl Reload {
	/// Starts watching `root`, the static directory on disk. With `None`
	/// (files embedded in the binary) only a restart is ever reported.
	pub fn start( root: Option<PathBuf> ) -> Reload {
		Reload::start_with( root , POLL_EVERY , HOLD_FOR )
	}

	fn start_with( root: Option<PathBuf> , poll_every: Duration , hold: Duration ) -> Reload {
		let ( wake , _ ) = watch::channel( 0 );
		let reload = Reload {
			inner: Arc::new( Inner {
				boot: crate::encryption::random_token::<8>(),
				state: Mutex::new( State::default() ),
				wake,
				closed: AtomicBool::new( false ),
				hold,
			} ),
		};
		if let Some( root ) = root {
			let watcher = reload.inner.clone();
			let mut known = scan( &root );
			let spawned = std::thread::Builder::new().name( "live-reload".into() ).spawn( move || {
				while !watcher.closed.load( Ordering::Acquire ) {
					std::thread::park_timeout( poll_every );
					let mut now = scan( &root );
					if now != known {
						// Let a save finish: one write is often a create and
						// then the bytes, and that is one change, not two.
						for _ in 0..10 {
							std::thread::park_timeout( poll_every );
							let again = scan( &root );
							let settled = again == now;
							now = again;
							if settled {
								break;
							}
						}
					}
					let changed = differences( &known , &now );
					if !changed.is_empty() {
						known = now;
						let stamp = {
							let mut state = lock( &watcher.state );
							state.stamp += 1;
							state.changed = changed;
							state.stamp
						};
						watcher.wake.send_replace( stamp );
					}
				}
			} );
			if let Err( err ) = spawned {
				eprintln!( "[error] live reload could not start its watcher: {err}" );
			}
		}
		reload
	}

	/// Stops watching and answers every waiting request, so a shutdown does
	/// not wait out the hold (LIVE-5, LIVE-7).
	pub fn close( &self ) {
		self.inner.closed.store( true , Ordering::Release );
		self.inner.wake.send_modify( |_| {} );
	}

	/// The reply for a page that has `boot` and `since` (both as sent).
	/// A page that is up to date waits for a change, up to 25 seconds.
	pub async fn poll( &self , boot: Option<&str> , since: Option<i64> ) -> Reply {
		let mut waiter = self.inner.wake.subscribe();
		let current = lock( &self.inner.state ).stamp;
		let up_to_date = boot == Some( self.inner.boot.as_str() )
			&& since.is_some_and( |since| since == current as i64 );
		if up_to_date && !self.inner.closed.load( Ordering::Acquire ) {
			let held = async {
				while !self.inner.closed.load( Ordering::Acquire ) {
					if waiter.changed().await.is_err() || *waiter.borrow() != current {
						break;
					}
				}
			};
			let _ = tokio::time::timeout( self.inner.hold , held ).await;
		}
		let state = lock( &self.inner.state );
		let one_behind = since.is_some_and( |since| since + 1 == state.stamp as i64 );
		Reply {
			boot: self.inner.boot.clone(),
			stamp: state.stamp,
			changed: one_behind.then( || state.changed.clone() ),
		}
	}
}

fn lock<T>( mutex: &Mutex<T> ) -> std::sync::MutexGuard<'_ , T> {
	mutex.lock().unwrap_or_else( |poisoned| poisoned.into_inner() )
}

/// Every file under `root` with its modification time and size, leaving out
/// names that start with a dot (editor swap files).
fn scan( root: &Path ) -> Files {
	let mut files = Files::new();
	walk( root , root , &mut files );
	files
}

fn walk( root: &Path , folder: &Path , files: &mut Files ) {
	let Ok( entries ) = std::fs::read_dir( folder ) else { return };
	for entry in entries.flatten() {
		if entry.file_name().to_string_lossy().starts_with( '.' ) {
			continue;
		}
		let path = entry.path();
		let Ok( meta ) = entry.metadata() else { continue };
		if meta.is_dir() {
			walk( root , &path , files );
		} else if let ( Ok( modified ) , Ok( relative ) ) = ( meta.modified() , path.strip_prefix( root ) ) {
			let name = relative
				.components()
				.map( |part| part.as_os_str().to_string_lossy() )
				.collect::<Vec<_>>()
				.join( "/" );
			files.insert( name , ( modified , meta.len() ) );
		}
	}
}

fn differences( before: &Files , after: &Files ) -> Vec<String> {
	let mut changed: Vec<String> = after
		.iter()
		.filter( |( name , state )| before.get( *name ) != Some( state ) )
		.map( |( name , _ )| name.clone() )
		.chain( before.keys().filter( |name| !after.contains_key( *name ) ).cloned() )
		.collect();
	changed.sort();
	changed
}

#[cfg( test )]
mod tests {
	use super::*;

	fn quick( root: &Path ) -> Reload {
		Reload::start_with(
			Some( root.to_path_buf() ),
			Duration::from_millis( 20 ),
			Duration::from_secs( 5 ),
		)
	}

	#[test]
	fn auto_is_for_a_development_build_with_static_files_on_disk() {
		assert!( enabled( "auto" , "dev" , true ) );
		assert!( !enabled( "auto" , "dev" , false ) );
		assert!( !enabled( "auto" , "1.2.3" , true ) );
		assert!( enabled( "always" , "1.2.3" , false ) );
		assert!( !enabled( "never" , "dev" , true ) );
	}

	#[tokio::test]
	async fn a_new_page_is_answered_at_once_with_nothing_changed() {
		let dir = tempfile::tempdir().unwrap();
		let reload = quick( dir.path() );
		let reply = reload.poll( None , None ).await;
		assert_eq!( reply.stamp , 0 );
		assert_eq!( reply.changed , None );
		reload.close();
	}

	#[tokio::test]
	async fn a_page_that_is_up_to_date_waits_and_hears_what_changed() {
		let dir = tempfile::tempdir().unwrap();
		let reload = quick( dir.path() );
		let first = reload.poll( None , None ).await;
		let waiting = {
			let reload = reload.clone();
			let boot = first.boot.clone();
			tokio::spawn( async move { reload.poll( Some( &boot ) , Some( 0 ) ).await } )
		};
		tokio::time::sleep( Duration::from_millis( 100 ) ).await;
		std::fs::write( dir.path().join( "a.css" ) , "x" ).unwrap();
		let reply = tokio::time::timeout( Duration::from_secs( 3 ) , waiting ).await.unwrap().unwrap();
		assert_eq!( reply.stamp , 1 );
		assert_eq!( reply.changed , Some( vec![ "a.css".to_string() ] ) );
		reload.close();
	}

	#[tokio::test]
	async fn a_page_two_stamps_behind_gets_null() {
		let dir = tempfile::tempdir().unwrap();
		let reload = quick( dir.path() );
		let boot = reload.poll( None , None ).await.boot;
		for ( seen , name ) in [ "one.js" , "two.js" ].into_iter().enumerate() {
			std::fs::write( dir.path().join( name ) , "x" ).unwrap();
			while reload.poll( Some( &boot ) , Some( seen as i64 ) ).await.stamp == seen as u64 {}
		}
		let reply = reload.poll( Some( "other" ) , Some( 0 ) ).await;
		assert!( reply.stamp >= 2 );
		assert_eq!( reply.changed , None );
		reload.close();
	}

	#[tokio::test]
	async fn a_different_boot_is_answered_at_once() {
		let dir = tempfile::tempdir().unwrap();
		let reload = quick( dir.path() );
		let started = std::time::Instant::now();
		let reply = reload.poll( Some( "an-old-process" ) , Some( 0 ) ).await;
		assert!( started.elapsed() < Duration::from_secs( 1 ) );
		assert_ne!( reply.boot , "an-old-process" );
		reload.close();
	}

	#[tokio::test]
	async fn dot_files_are_ignored() {
		let dir = tempfile::tempdir().unwrap();
		let reload = quick( dir.path() );
		std::fs::write( dir.path().join( ".swp" ) , "x" ).unwrap();
		tokio::time::sleep( Duration::from_millis( 150 ) ).await;
		assert_eq!( reload.poll( None , None ).await.stamp , 0 );
		reload.close();
	}

	#[tokio::test]
	async fn closing_answers_waiting_requests() {
		let dir = tempfile::tempdir().unwrap();
		let reload = quick( dir.path() );
		let first = reload.poll( None , None ).await;
		let waiting = {
			let reload = reload.clone();
			tokio::spawn( async move { reload.poll( Some( &first.boot ) , Some( 0 ) ).await } )
		};
		tokio::time::sleep( Duration::from_millis( 50 ) ).await;
		reload.close();
		let reply = tokio::time::timeout( Duration::from_secs( 2 ) , waiting ).await.unwrap().unwrap();
		assert_eq!( reply.stamp , 0 );
	}
}
