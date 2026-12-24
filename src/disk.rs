//! Free and total space of the filesystem holding a path (FILE-23). The one
//! place that needs `unsafe`: `statvfs` has no safe wrapper in the standard
//! library.

use std::path::Path;

#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub struct Space {
	/// What an unprivileged process may use.
	pub free_bytes: u64,
	pub total_bytes: u64,
}

/// The space on the filesystem holding `path`, or `None` where the system
/// will not say.
#[cfg( unix )]
pub fn space( path: &Path ) -> Option<Space> {
	use std::ffi::CString;
	use std::os::unix::ffi::OsStrExt;

	let c_path = CString::new( path.as_os_str().as_bytes() ).ok()?;
	let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
	// SAFETY: `c_path` is a valid NUL-terminated string and `stats` is a
	// writable `statvfs`, which the call fills in when it returns 0.
	let status = unsafe { libc::statvfs( c_path.as_ptr() , stats.as_mut_ptr() ) };
	if status != 0 {
		return None;
	}
	// SAFETY: a return of 0 means the call initialized `stats`.
	let stats = unsafe { stats.assume_init() };
	let unit = u64::from( stats.f_frsize );
	Some( Space {
		free_bytes: ( stats.f_bavail as u64 ).saturating_mul( unit ),
		total_bytes: ( stats.f_blocks as u64 ).saturating_mul( unit ),
	} )
}

#[cfg( not( unix ) )]
pub fn space( _path: &Path ) -> Option<Space> {
	None
}

#[cfg( all( test , unix ) )]
mod tests {
	use super::*;

	#[test]
	fn a_real_folder_has_space_and_free_is_never_more_than_total() {
		let dir = tempfile::tempdir().unwrap();
		let space = space( dir.path() ).unwrap();
		assert!( space.total_bytes > 0 );
		assert!( space.free_bytes <= space.total_bytes );
	}

	#[test]
	fn a_path_that_does_not_exist_has_no_answer() {
		assert_eq!( space( Path::new( "/definitely/not/here" ) ) , None );
	}
}
