//! The job registry (JOB-1 to JOB-9): named jobs that run on an interval, a
//! record of how each run went, and a stop that waits a little for what is
//! running.
//!
//! The registry knows nothing of the app: it asks a [`Host`] to keep records,
//! tell the pages and report failures. The jobs themselves are in `builtin`.

mod builtin;
mod record;
pub mod scopes;
mod social;

use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{ AtomicBool , AtomicUsize , Ordering };
use std::sync::{ Arc , Mutex , MutexGuard };
use std::time::Duration;

use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use builtin::{ start , stop };
pub use record::Record;

use crate::errors::Result;
use crate::time::Time;

/// How often the scheduler looks for jobs that are due (JOB-2).
pub const TICK: Duration = Duration::from_secs( 30 );
/// How long a stop waits for jobs that are running (JOB-8).
pub const STOP_WAIT: Duration = Duration::from_secs( 5 );
/// A tick lands a little before a job's interval is up, because the start was
/// written after the previous tick fired. Without this a job whose interval is
/// one tick would run on every second tick.
const EARLY: Duration = Duration::from_secs( 1 );

/// What a job does: a one-line note, or an error. Blocking work belongs in
/// `spawn_blocking`.
pub type Run = Arc<dyn Fn() -> BoxFuture<'static , Result<String>> + Send + Sync>;
/// Resolves when something wants its job to run at once.
pub type Wake = fn() -> BoxFuture<'static , ()>;

pub struct Def {
	pub name: String,
	pub interval: Duration,
	pub run: Run,
	pub wake: Option<Wake>,
}

/// What the registry needs from the app around it.
pub trait Host: Send + Sync + 'static {
	/// Blocking.
	fn load( &self , name: &str ) -> Result<Option<Record>>;
	/// Blocking.
	fn save( &self , record: &Record ) -> Result<()>;
	/// The registry changed: every page hears it (LIVE-9). Cheap.
	fn changed( &self );
	/// A run failed (JOB-4). Blocking.
	fn failed( &self , name: &str , error: &str );
}

/// Why a job could not be started.
#[derive( Debug , Clone , Copy , PartialEq , Eq , thiserror::Error )]
pub enum RunError {
	#[error( "not found" )]
	Unknown,
	#[error( "job already running" )]
	Running,
}

/// One row of the Jobs screen (JOB-6).
#[derive( Debug , Clone , PartialEq )]
pub struct Status {
	pub name: String,
	pub interval_seconds: u64,
	pub running: bool,
	pub interrupted: bool,
	pub runs: u64,
	pub next_due: Time,
	pub last_started: Option<Time>,
	pub last_finished: Option<Time>,
	pub last_ok: Option<bool>,
	pub last_note: String,
	pub last_error: String,
	pub last_success: Option<Time>,
	pub last_failure: Option<Time>,
}

struct Slot {
	interval: Duration,
	run: Run,
	running: bool,
	/// Something asked for a run while one was going: run again at its end.
	again: bool,
	record: Record,
}

impl Slot {
	fn is_due( &self , now: Time ) -> bool {
		match self.record.last_started {
			None => true,
			// A clock that was set back would otherwise hold the job for good.
			Some( last ) => {
				let waited = now.unix_millis() - last.unix_millis();
				last > now || waited >= millis( self.interval ) - millis( EARLY )
			}
		}
	}

	fn status( &self , now: Time ) -> Status {
		let record = &self.record;
		Status {
			name: record.name.clone(),
			interval_seconds: self.interval.as_secs(),
			running: self.running,
			interrupted: !self.running && record.is_unfinished(),
			runs: record.runs,
			next_due: record
				.last_started
				.map_or( now , |at| at.plus_seconds( self.interval.as_secs() as i64 ) ),
			last_started: record.last_started,
			last_finished: record.last_finished,
			last_ok: record.last_ok,
			last_note: record.last_note.clone(),
			last_error: record.last_error.clone(),
			last_success: record.last_success,
			last_failure: record.last_failure,
		}
	}
}

fn millis( duration: Duration ) -> i64 {
	i64::try_from( duration.as_millis() ).unwrap_or( i64::MAX )
}

struct Inner {
	slots: Mutex<BTreeMap<String , Slot>>,
	host: Mutex<Option<Arc<dyn Host>>>,
	stopped: AtomicBool,
	/// Runs in progress, from their start to their record being saved.
	active: AtomicUsize,
	idle: Notify,
	cancel: CancellationToken,
	tasks: Mutex<Vec<JoinHandle<()>>>,
}

fn lock<T>( mutex: &Mutex<T> ) -> MutexGuard<'_ , T> {
	mutex.lock().unwrap_or_else( |poisoned| poisoned.into_inner() )
}

/// The registry. Clones share it.
#[derive( Clone )]
pub struct Jobs {
	inner: Arc<Inner>,
}

impl Default for Jobs {
	fn default() -> Jobs {
		Jobs::new()
	}
}

impl Jobs {
	/// An empty registry that has not started.
	pub fn new() -> Jobs {
		Jobs {
			inner: Arc::new( Inner {
				slots: Mutex::default(),
				host: Mutex::default(),
				stopped: AtomicBool::new( false ),
				active: AtomicUsize::new( 0 ),
				idle: Notify::new(),
				cancel: CancellationToken::new(),
				tasks: Mutex::default(),
			} ),
		}
	}

	/// Registers `defs` and starts the scheduler. Call it inside the runtime.
	///
	/// # Panics
	/// When a name is registered twice (JOB-1): a programming error that must
	/// stop the server at startup.
	pub fn start( &self , host: Arc<dyn Host> , defs: Vec<Def> ) {
		let mut wakes = Vec::new();
		{
			let mut slots = lock( &self.inner.slots );
			for def in defs {
				assert!( !slots.contains_key( &def.name ) , "job {:?} is registered twice" , def.name );
				let record = host
					.load( &def.name )
					.unwrap_or_else( |err| {
						eprintln!( "[jobs] {}: could not read its record: {err:#}" , def.name );
						None
					} )
					.unwrap_or_else( || Record::new( &def.name ) );
				if let Some( wake ) = def.wake {
					wakes.push( ( def.name.clone() , wake ) );
				}
				let slot = Slot {
					interval: def.interval,
					run: def.run,
					running: false,
					again: false,
					record,
				};
				slots.insert( def.name , slot );
			}
		}
		*lock( &self.inner.host ) = Some( host );
		let mut tasks = lock( &self.inner.tasks );
		tasks.push( tokio::spawn( schedule( self.inner.clone() ) ) );
		for ( name , wake ) in wakes {
			tasks.push( tokio::spawn( wait_for_wake( self.inner.clone() , name , wake ) ) );
		}
	}

	/// Starts a job at once (JOB-5). It does not wait for the run.
	pub fn run_now( &self , name: &str ) -> Result<() , RunError> {
		begin( &self.inner , name , false )
	}

	/// Every job, by name (JOB-6).
	pub fn status( &self ) -> Vec<Status> {
		let now = Time::now();
		lock( &self.inner.slots ).values().map( |slot| slot.status( now ) ).collect()
	}

	/// Stops starting jobs and waits up to `wait` for the ones running. Cancels
	/// nothing: a job still going afterwards is left behind (JOB-8). Answers
	/// whether all had finished.
	pub async fn stop( &self , wait: Duration ) -> bool {
		{
			// Under the lock, so no start slips in after the count is read.
			let _slots = lock( &self.inner.slots );
			self.inner.stopped.store( true , Ordering::SeqCst );
		}
		self.inner.cancel.cancel();
		let tasks = std::mem::take( &mut *lock( &self.inner.tasks ) );
		for task in tasks {
			let _ = task.await;
		}
		let idle = async {
			while self.inner.active.load( Ordering::SeqCst ) > 0 {
				self.inner.idle.notified().await;
			}
		};
		tokio::time::timeout( wait , idle ).await.is_ok()
	}

	/// How many runs are going now.
	pub fn running( &self ) -> usize {
		self.inner.active.load( Ordering::SeqCst )
	}
}

impl Inner {
	fn host( &self ) -> Option<Arc<dyn Host>> {
		lock( &self.host ).clone()
	}
}

/// Marks a run in progress until it is dropped.
struct Active( Arc<Inner> );

impl Drop for Active {
	fn drop( &mut self ) {
		self.0.active.fetch_sub( 1 , Ordering::SeqCst );
		self.0.idle.notify_one();
	}
}

async fn schedule( inner: Arc<Inner> ) {
	let mut ticker = tokio::time::interval( TICK );
	ticker.set_missed_tick_behavior( tokio::time::MissedTickBehavior::Delay );
	loop {
		tokio::select! {
			() = inner.cancel.cancelled() => return,
			_ = ticker.tick() => run_due( &inner , Time::now() ),
		}
	}
}

/// Starts every job that is due (JOB-2).
fn run_due( inner: &Arc<Inner> , now: Time ) {
	let due: Vec<String> = lock( &inner.slots )
		.iter()
		.filter( |( _ , slot )| !slot.running && slot.is_due( now ) )
		.map( |( name , _ )| name.clone() )
		.collect();
	for name in due {
		let _ = begin( inner , &name , false );
	}
}

async fn wait_for_wake( inner: Arc<Inner> , name: String , wake: Wake ) {
	loop {
		tokio::select! {
			() = inner.cancel.cancelled() => return,
			() = wake() => {
				let _ = begin( &inner , &name , true );
			}
		}
	}
}

/// Starts a run: the slot is marked and its start counted here, so a second
/// attempt is refused at once; the record is written by the run, before the
/// job's own work (JOB-2). `wanted_again` is for a wake: a job that is running
/// then runs once more when it ends, so what woke it is not missed.
fn begin( inner: &Arc<Inner> , name: &str , wanted_again: bool ) -> Result<() , RunError> {
	let mut slots = lock( &inner.slots );
	let slot = slots.get_mut( name ).ok_or( RunError::Unknown )?;
	if inner.stopped.load( Ordering::SeqCst ) {
		return Err( RunError::Running );
	}
	if slot.running {
		slot.again |= wanted_again;
		return Err( RunError::Running );
	}
	slot.running = true;
	slot.record.runs += 1;
	slot.record.last_started = Some( Time::now() );
	let ( started , run ) = ( slot.record.clone() , slot.run.clone() );
	inner.active.fetch_add( 1 , Ordering::SeqCst );
	drop( slots );
	tokio::spawn( execute( inner.clone() , name.to_string() , started , run ) );
	Ok( () )
}

async fn execute( inner: Arc<Inner> , name: String , started: Record , run: Run ) {
	let _active = Active( inner.clone() );
	let Some( host ) = inner.host() else { return };

	save( &host , started ).await;
	host.changed();

	// A panic is a failed run, never the end of the scheduler (JOB-3).
	let result = AssertUnwindSafe( async { run().await } ).catch_unwind().await;
	let result =
		result.unwrap_or_else( |panic| Err( anyhow::anyhow!( "panic: {}" , panic_text( &*panic ) ) ) );
	let finished = Time::now();

	let kept = {
		let mut slots = lock( &inner.slots );
		slots.get_mut( &name ).map( |slot| {
			let record = &mut slot.record;
			record.last_finished = Some( finished );
			record.last_ok = Some( result.is_ok() );
			match &result {
				Ok( note ) => {
					record.last_note = note.clone();
					record.last_error.clear();
					record.last_success = Some( finished );
				}
				Err( err ) => {
					record.last_note.clear();
					record.last_error = format!( "{err:#}" );
					record.last_failure = Some( finished );
				}
			}
			slot.running = false;
			( record.clone() , std::mem::take( &mut slot.again ) )
		} )
	};
	let Some( ( record , again ) ) = kept else { return };
	save( &host , record ).await;
	if let Err( err ) = &result {
		let ( host , name , error ) = ( host.clone() , name.clone() , format!( "{err:#}" ) );
		let _ = tokio::task::spawn_blocking( move || host.failed( &name , &error ) ).await;
	}
	host.changed();
	if again {
		let _ = begin( &inner , &name , false );
	}
}

async fn save( host: &Arc<dyn Host> , record: Record ) {
	let host = host.clone();
	let saved = tokio::task::spawn_blocking( move || {
		host.save( &record ).map_err( |err| format!( "{}: {err:#}" , record.name ) )
	} )
	.await;
	match saved {
		Ok( Ok( () ) ) => {}
		Ok( Err( problem ) ) => eprintln!( "[jobs] could not save the record of {problem}" ),
		Err( _ ) => eprintln!( "[jobs] saving a record panicked" ),
	}
}

/// What a caught panic said.
pub( crate ) fn panic_text( panic: &( dyn std::any::Any + Send ) ) -> String {
	panic
		.downcast_ref::<&str>()
		.map( |text| text.to_string() )
		.or_else( || panic.downcast_ref::<String>().cloned() )
		.unwrap_or_default()
}
