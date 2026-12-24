//! The server's side of the socket (CLI-15 to CLI-21).

use std::path::{ Path , PathBuf };
use std::sync::Arc;
use std::sync::atomic::{ AtomicUsize , Ordering };
use std::time::Duration;

use super::http::{ READ_PATIENCE , Reply , Request , read_request , write_reply };
use crate::config::Layout;
use crate::errors::Result;

/// What answers a request: `manage`'s operations on the open databases.
pub type Handler = Arc<dyn Fn( Request ) -> Reply + Send + Sync>;

/// How long one call may take (CLI-21), and a backup or a restore.
const CALL: Duration = Duration::from_secs( 10 );
const LONG_CALL: Duration = Duration::from_secs( 30 * 60 );
/// How long closing waits for calls in flight.
const CLOSE_PATIENCE: Duration = Duration::from_secs( 5 );

/// The open socket. Closing it stops new calls, waits briefly for the ones
/// running, and removes the file (CLI-21).
pub struct Control {
	path: PathBuf,
	stop: tokio::sync::watch::Sender<bool>,
	active: Arc<AtomicUsize>,
	accepting: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Control {
	pub fn path( &self ) -> &Path {
		&self.path
	}

	/// Stops answering and removes the socket file. Safe to call twice.
	pub async fn close( &self ) {
		let _ = self.stop.send( true );
		let task = self.accepting.lock().unwrap_or_else( |p| p.into_inner() ).take();
		if let Some( task ) = task {
			let _ = task.await;
		}
		remove_file( &self.path );
		let started = std::time::Instant::now();
		while self.active.load( Ordering::SeqCst ) > 0 && started.elapsed() < CLOSE_PATIENCE {
			tokio::time::sleep( Duration::from_millis( 20 ) ).await;
		}
	}
}

impl Drop for Control {
	fn drop( &mut self ) {
		remove_file( &self.path );
	}
}

fn remove_file( path: &Path ) {
	let _ = std::fs::remove_file( path );
}

/// Opens the socket, if the config asks for one and the platform has them.
/// Called after the databases are open (CLI-15).
pub async fn start( layout: &Layout , wanted: bool , handler: Handler ) -> Result<Option<Control>> {
	if !wanted {
		println!( "[control] off (server.control_socket: false): manage needs the server stopped" );
		return Ok( None );
	}
	#[cfg( unix )]
	{
		let control = unix::open( layout , handler ).await?;
		println!( "[control] {}" , control.path().display() );
		Ok( Some( control ) )
	}
	#[cfg( not( unix ) )]
	{
		let _ = ( layout , handler );
		println!( "[control] this platform has no unix sockets: manage needs the server stopped" );
		Ok( None )
	}
}

/// A call's time allowance: the long ones are the backup, the restore and an import.
fn allowance( request: &Request ) -> Duration {
	match request.path.as_str() {
		"/v1/backup" | "/v1/instances/restore" | super::http::IMPORT => LONG_CALL,
		_ => CALL,
	}
}

/// Reads one request from `stream`, answers it, and ends the connection.
/// Shared by the socket and the tests.
pub( super ) async fn serve_one<S>( stream: S , handler: Handler , active: Arc<AtomicUsize> )
where
	S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
	let ( mut reader , mut writer ) = tokio::io::split( stream );
	let reply = match tokio::time::timeout( READ_PATIENCE , read_request( &mut reader ) ).await {
		Err( _ ) => Reply::error( 408 , "the request did not arrive in time" ),
		Ok( Err( rejected ) ) => rejected.into(),
		Ok( Ok( request ) ) => {
			active.fetch_add( 1 , Ordering::SeqCst );
			let patience = allowance( &request );
			let work = tokio::task::spawn_blocking( move || handler( request ) );
			let reply = match tokio::time::timeout( patience , work ).await {
				Ok( Ok( reply ) ) => reply,
				Ok( Err( _ ) ) => Reply::error( 500 , "the operation failed unexpectedly" ),
				Err( _ ) => Reply::error( 503 , "the operation took too long" ),
			};
			active.fetch_sub( 1 , Ordering::SeqCst );
			reply
		}
	};
	let _ = write_reply( &mut writer , &reply ).await;
}

#[cfg( unix )]
mod unix {
	use std::os::unix::fs::{ FileTypeExt , MetadataExt , PermissionsExt };

	use anyhow::{ Context , bail };
	use tokio::net::UnixListener;

	use super::*;
	use crate::control::{ MAX_PATH_CHARS , too_long };

	/// The user id this process runs as. A call with no arguments that cannot
	/// fail; there is no safe way to ask in the standard library.
	fn effective_uid() -> u32 {
		// SAFETY: geteuid takes nothing and only reads the process's identity.
		unsafe { libc::geteuid() }
	}

	pub( super ) async fn open( layout: &Layout , handler: Handler ) -> Result<Control> {
		let path = layout.control_socket();
		if path.as_os_str().len() > MAX_PATH_CHARS {
			bail!( "{}" , too_long( &path ) );
		}
		prepare_folder( &path , &layout.app_dir )?;
		clear_stale( &path )?;
		let listener = UnixListener::bind( &path )
			.with_context( || format!( "binding the control socket {}" , path.display() ) )?;
		std::fs::set_permissions( &path , std::fs::Permissions::from_mode( 0o600 ) )
			.with_context( || format!( "restricting {}" , path.display() ) )?;
		let ( stop , stopped ) = tokio::sync::watch::channel( false );
		let active = Arc::new( AtomicUsize::new( 0 ) );
		let task = tokio::spawn( accept( listener , handler , stopped , active.clone() ) );
		Ok( Control { path , stop , active , accepting: std::sync::Mutex::new( Some( task ) ) } )
	}

	/// The folder must be the user's alone (CLI-16). The app dir already is,
	/// so only another folder (the container's) is made and checked.
	fn prepare_folder( socket: &Path , app_dir: &Path ) -> Result<()> {
		let Some( folder ) = socket.parent() else { bail!( "the control socket has no folder" ) };
		if folder == app_dir {
			return Ok( () );
		}
		match std::fs::symlink_metadata( folder ) {
			Err( err ) if err.kind() == std::io::ErrorKind::NotFound => {
				std::fs::create_dir_all( folder )
					.with_context( || format!( "creating {}" , folder.display() ) )?;
				std::fs::set_permissions( folder , std::fs::Permissions::from_mode( 0o700 ) )?;
			}
			Err( err ) => return Err( err ).with_context( || format!( "{}" , folder.display() ) ),
			Ok( _ ) => {}
		}
		let meta = std::fs::symlink_metadata( folder )?;
		if !meta.file_type().is_dir() {
			bail!( "{} must be a real folder, not a link" , folder.display() );
		}
		if meta.uid() != effective_uid() {
			bail!( "{} is not owned by the user the server runs as" , folder.display() );
		}
		if meta.mode() & 0o077 != 0 {
			bail!( "{} must not be open to the group or others: chmod 700 it" , folder.display() );
		}
		Ok( () )
	}

	/// A file left by a process that was killed goes (CLI-18); anything that
	/// is not a socket is never touched.
	fn clear_stale( path: &Path ) -> Result<()> {
		match std::fs::symlink_metadata( path ) {
			Err( err ) if err.kind() == std::io::ErrorKind::NotFound => Ok( () ),
			Err( err ) => Err( err ).with_context( || format!( "{}" , path.display() ) ),
			Ok( meta ) if meta.file_type().is_socket() => {
				std::fs::remove_file( path ).with_context( || format!( "removing {}" , path.display() ) )
			}
			Ok( _ ) => bail!( "{} exists and is not a socket: move it away" , path.display() ),
		}
	}

	async fn accept(
		listener: UnixListener,
		handler: Handler,
		mut stopped: tokio::sync::watch::Receiver<bool>,
		active: Arc<AtomicUsize>,
	) {
		loop {
			tokio::select! {
				_ = stopped.changed() => return,
				accepted = listener.accept() => {
					let Ok( ( stream , _ ) ) = accepted else {
						// Out of file handles, say: wait rather than spin.
						tokio::time::sleep( Duration::from_millis( 100 ) ).await;
						continue;
					};
					tokio::spawn( serve_one( stream , handler.clone() , active.clone() ) );
				}
			}
		}
	}
}
