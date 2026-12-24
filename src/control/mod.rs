//! The control socket (CLI-15 to CLI-21): the one door into the databases for
//! every process that is not the web server. The database file belongs to
//! exactly one process, so the server answers on a unix socket and `manage`
//! asks it; with no server the CLI opens the files itself.
//!
//! There is no token: the folder the socket is in is private to the user, and
//! whoever can open it can already read `secret.key` (CLI-17).

mod client;
mod dispatch;
mod http;
mod server;

pub use client::dial;
pub use dispatch::dispatch;
pub use http::{ Reply , Request };
pub use server::{ Control , Handler , start };

/// The longest socket path the kernel takes (`sun_path`, CLI-16).
pub const MAX_PATH_CHARS: usize = 103;

/// Whether this platform has unix sockets. Windows does not here: `manage`
/// there needs the server stopped.
pub const SUPPORTED: bool = cfg!( unix );

/// What to say when the path is too long for the kernel.
pub fn too_long( path: &std::path::Path ) -> String {
	let length = path.as_os_str().len();
	format!(
		"the control socket path is {length} characters, past the {MAX_PATH_CHARS} the kernel allows: {}\n\
         Set server.app_dir in config.yaml to a shorter path, or server.control_socket: false to run \
         without the socket (manage then needs the server stopped).",
		path.display()
	)
}
