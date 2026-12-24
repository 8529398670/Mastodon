//! The log's files and the thread that writes them (LOG-2 to LOG-4, LOG-22).
//!
//! A caller of [`Logs::log`] only ever takes a short lock to queue an entry;
//! it never waits on the disk. One thread writes, and the readers and the
//! pruner share the lock it writes under, so a file is never compressed or
//! deleted mid-write.

use std::collections::{ HashMap , VecDeque };
use std::fs::{ File , OpenOptions };
use std::io::{ self , Write };
use std::path::PathBuf;
use std::sync::atomic::{ AtomicBool , AtomicU64 , Ordering };
use std::sync::{ Arc , Condvar , Mutex , MutexGuard };
use std::thread::JoinHandle;
use std::time::Duration;

use super::entry::Entry;
use super::files;
use crate::encryption::Key;

/// Entries waiting for the writer (LOG-4).
pub const QUEUE_LIMIT: usize = 10_000;
/// The writer flushes when this many are waiting, or every second.
const BATCH: usize = 200;
const FLUSH_EVERY: Duration = Duration::from_secs( 1 );

/// What opening the log needs, as plain values.
pub struct LogSettings {
	/// `<app dir>/logs`.
	pub dir: PathBuf,
	/// The `logs` subkey (CRYPTO-19). Needed even when sealing is off, to
	/// read lines sealed earlier.
	pub key: Key,
	/// `server.encrypt_at_rest`: write sealed lines.
	pub encrypt: bool,
	/// `logs.max_file_mb`, in bytes (LOG-2).
	pub max_file_bytes: u64,
}

#[derive( Default )]
struct Queue {
	entries: VecDeque<Entry>,
	closed: bool,
	flush_wanted: bool,
	busy: bool,
}

/// The file being appended to.
struct OpenFile {
	date: String,
	file: File,
	bytes: u64,
}

#[derive( Default )]
pub( super ) struct Files {
	open: Option<OpenFile>,
}

pub( super ) struct Inner {
	pub dir: PathBuf,
	pub key: Key,
	pub encrypt: bool,
	max_file_bytes: AtomicU64,
	dropped: AtomicU64,
	reported_dropped: AtomicU64,
	failing: AtomicBool,
	queue: Mutex<Queue>,
	work: Condvar,
	idle: Condvar,
	files: Mutex<Files>,
	/// File path to (size, modified, counts), so a quiet day is not read
	/// again for every days list.
	pub counts: Mutex<HashMap<PathBuf , ( u64 , Option<std::time::SystemTime> , u64 , u64 )>>,
	thread: Mutex<Option<JoinHandle<()>>>,
	on_flush: Box<dyn Fn() + Send + Sync>,
}

/// The activity log. Clones share one log.
#[derive( Clone )]
pub struct Logs {
	pub( super ) inner: Arc<Inner>,
}

fn locked<T>( mutex: &Mutex<T> ) -> MutexGuard<'_ , T> {
	mutex.lock().unwrap_or_else( |poisoned| poisoned.into_inner() )
}

impl Logs {
	/// Opens the log and starts its writer. `on_flush` is called after each
	/// batch reaches the disk (LIVE-6 turns it into a nudge).
	pub fn open(
		settings: LogSettings,
		on_flush: impl Fn() + Send + Sync + 'static,
	) -> io::Result<Logs> {
		create_dir( &settings.dir )?;
		let inner = Arc::new( Inner {
			dir: settings.dir,
			key: settings.key,
			encrypt: settings.encrypt,
			max_file_bytes: AtomicU64::new( settings.max_file_bytes.max( 1 ) ),
			dropped: AtomicU64::new( 0 ),
			reported_dropped: AtomicU64::new( 0 ),
			failing: AtomicBool::new( false ),
			queue: Mutex::new( Queue::default() ),
			work: Condvar::new(),
			idle: Condvar::new(),
			files: Mutex::new( Files::default() ),
			counts: Mutex::new( HashMap::new() ),
			thread: Mutex::new( None ),
			on_flush: Box::new( on_flush ),
		} );
		let writer = inner.clone();
		let handle =
			std::thread::Builder::new().name( "log-writer".into() ).spawn( move || writer.run() )?;
		*locked( &inner.thread ) = Some( handle );
		Ok( Logs { inner } )
	}

	/// Queues an entry. Never waits for the disk; when the queue is full, or
	/// the log is closed, the entry is dropped and counted (LOG-4).
	pub fn log( &self , entry: Entry ) {
		let mut queue = locked( &self.inner.queue );
		if queue.closed || queue.entries.len() >= QUEUE_LIMIT {
			drop( queue );
			self.inner.dropped.fetch_add( 1 , Ordering::Relaxed );
			return;
		}
		queue.entries.push_back( entry );
		if queue.entries.len() == BATCH {
			self.inner.work.notify_one();
		}
	}

	/// Entries dropped since start: the Logs screen and
	/// `app_logs_dropped_total`.
	pub fn dropped( &self ) -> u64 {
		self.inner.dropped.load( Ordering::Relaxed )
	}

	/// `logs.max_file_mb` changed (live).
	pub fn set_max_file_bytes( &self , bytes: u64 ) {
		self.inner.max_file_bytes.store( bytes.max( 1 ) , Ordering::Relaxed );
	}

	/// Waits until everything queued so far is on the disk.
	pub fn flush( &self ) {
		let mut queue = locked( &self.inner.queue );
		if queue.closed && !queue.busy && queue.entries.is_empty() {
			return;
		}
		queue.flush_wanted = true;
		self.inner.work.notify_one();
		while ( !queue.entries.is_empty() || queue.busy || queue.flush_wanted ) && !self.writer_gone()
		{
			queue = self
				.inner
				.idle
				.wait_timeout( queue , Duration::from_millis( 50 ) )
				.unwrap_or_else( |poisoned| poisoned.into_inner() )
				.0;
		}
	}

	fn writer_gone( &self ) -> bool {
		locked( &self.inner.thread ).is_none()
	}

	/// Writes what is queued and ends the writer (LOG-22). Entries logged
	/// after this are dropped.
	pub fn close( &self ) {
		{
			let mut queue = locked( &self.inner.queue );
			queue.closed = true;
			self.inner.work.notify_one();
		}
		let handle = locked( &self.inner.thread ).take();
		if let Some( handle ) = handle {
			let _ = handle.join();
		}
		locked( &self.inner.files ).open = None;
		self.inner.idle.notify_all();
	}

	pub( super ) fn lock_files( &self ) -> MutexGuard<'_ , Files> {
		locked( &self.inner.files )
	}
}

impl Files {
	/// Lets go of the file being written when it belongs to `date`, before
	/// the day is compressed or deleted.
	pub( super ) fn release_day( &mut self , date: &str ) {
		if self.open.as_ref().is_some_and( |open| open.date == date ) {
			self.open = None;
		}
	}
}

#[cfg( test )]
impl Inner {
	/// Holds the writer back while a test fills the queue.
	pub( super ) fn files_lock_for_test( &self ) -> MutexGuard<'_ , Files> {
		locked( &self.files )
	}

	pub( super ) fn add_dropped_for_test( &self , count: u64 ) {
		self.dropped.fetch_add( count , Ordering::Relaxed );
	}
}

impl Inner {
	fn run( self: Arc<Inner> ) {
		let mut queue = locked( &self.queue );
		loop {
			if queue.entries.len() < BATCH && !queue.closed && !queue.flush_wanted {
				queue = self
					.work
					.wait_timeout( queue , FLUSH_EVERY )
					.unwrap_or_else( |poisoned| poisoned.into_inner() )
					.0;
			}
			let batch = std::mem::take( &mut queue.entries );
			let closing = queue.closed;
			queue.busy = true;
			drop( queue );

			if !batch.is_empty() || self.dropped_unreported() > 0 {
				self.write_batch( batch );
			}

			queue = locked( &self.queue );
			queue.busy = false;
			if queue.entries.is_empty() {
				queue.flush_wanted = false;
			}
			self.idle.notify_all();
			if closing && queue.entries.is_empty() {
				return;
			}
		}
	}

	fn dropped_unreported( &self ) -> u64 {
		self.dropped.load( Ordering::Relaxed ) - self.reported_dropped.load( Ordering::Relaxed )
	}

	fn write_batch( &self , mut batch: VecDeque<Entry> ) {
		let lost = self.dropped_unreported();
		if lost > 0 {
			self.reported_dropped.fetch_add( lost , Ordering::Relaxed );
			let mut warning =
				Entry::system( format!( "{lost} log entries dropped: the writer fell behind" ) );
			warning.level = super::entry::Level::Warn;
			batch.push_back( warning );
		}
		let count = batch.len() as u64;
		let mut files = locked( &self.files );
		match self.append( &mut files , batch ) {
			Ok( () ) => {
				self.failing.store( false , Ordering::Relaxed );
			}
			Err( err ) => {
				// A full or broken disk loses lines; it never stops the server.
				self.dropped.fetch_add( count , Ordering::Relaxed );
				self.reported_dropped.fetch_add( count , Ordering::Relaxed );
				if !self.failing.swap( true , Ordering::Relaxed ) {
					eprintln!( "[error] could not write the activity log: {err}" );
				}
			}
		}
		drop( files );
		( self.on_flush )();
	}

	/// Writes the entries, each to the file of its day, rolling to a new part
	/// when a file is full (LOG-2).
	fn append( &self , files: &mut Files , batch: VecDeque<Entry> ) -> io::Result<()> {
		let key = self.encrypt.then_some( &self.key );
		let mut pending: Vec<u8> = Vec::new();
		for entry in batch {
			let Ok( json ) = serde_json::to_string( &entry ) else { continue };
			let mut line = files::seal_line( key , &json );
			line.push( '\n' );
			let date = entry.ts.date();
			let usable = files
				.open
				.as_ref()
				.is_some_and( |open| open.date == date && open.bytes < self.max() );
			if !usable {
				flush_pending( files , &mut pending )?;
				self.open_part( files , &date )?;
			}
			if let Some( open ) = files.open.as_mut() {
				open.bytes += line.len() as u64;
			}
			pending.extend_from_slice( line.as_bytes() );
		}
		flush_pending( files , &mut pending )
	}

	fn max( &self ) -> u64 {
		self.max_file_bytes.load( Ordering::Relaxed )
	}

	/// Opens the file the next line of `date` goes to: the newest plain part
	/// when it has room, else a new part after every part there is.
	fn open_part( &self , files: &mut Files , date: &str ) -> io::Result<()> {
		let existing = files::day_files( &self.dir , date )?;
		let newest_plain =
			existing.iter().filter( |file| !file.compressed ).max_by_key( |file| file.part );
		let part = match newest_plain {
			Some( file ) if file.bytes < self.max() => file.part,
			_ => existing.iter().map( |file| file.part + 1 ).max().unwrap_or( 0 ),
		};
		let path = self.dir.join( files::file_name( date , part , false ) );
		let file = open_append( &path )?;
		let bytes = file.metadata()?.len();
		files.open = Some( OpenFile { date: date.to_string() , file , bytes } );
		Ok( () )
	}
}

/// Writes what is waiting to the open file. `bytes` already counts it.
fn flush_pending( files: &mut Files , pending: &mut Vec<u8> ) -> io::Result<()> {
	if pending.is_empty() {
		return Ok( () );
	}
	let result = match files.open.as_mut() {
		Some( open ) => open.file.write_all( pending ),
		None => Ok( () ),
	};
	pending.clear();
	if result.is_err() {
		// The handle may be dead; the next batch opens it again.
		files.open = None;
	}
	result
}

fn create_dir( dir: &std::path::Path ) -> io::Result<()> {
	std::fs::create_dir_all( dir )?;
	#[cfg( unix )]
	{
		use std::os::unix::fs::PermissionsExt;
		std::fs::set_permissions( dir , std::fs::Permissions::from_mode( 0o700 ) )?;
	}
	Ok( () )
}

fn open_append( path: &std::path::Path ) -> io::Result<File> {
	let mut options = OpenOptions::new();
	options.create( true ).append( true );
	#[cfg( unix )]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode( 0o600 );
	}
	options.open( path )
}
