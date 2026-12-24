//! Backups of the whole container and exports of one instance (spec 08
//! BAK-1 to BAK-12, spec 14 INST-36 to INST-38).
//!
//! These are library functions: the command line and the control socket call
//! them. A container backup is made while the server runs, each database
//! copied by [`Store::snapshot`](crate::db::Store::snapshot).

mod archive;
mod container;
mod instance;
pub mod pipe;

mod scheduled;

#[cfg( test )]
pub( crate ) mod tests;

use serde::{ Deserialize , Serialize };

use crate::db::{ CONTROL_MIGRATIONS , INSTANCE_MIGRATIONS };
use crate::encryption::Key;
use crate::time::Time;

pub use container::{ BackupOptions , RestoreOptions , Source , create , restore };
pub use instance::{ RestoreInstanceOptions , export_instance , restore_instance };
pub use scheduled::scheduled;

/// The stamp for the names of what a restore sets aside: now, with a number
/// after it (`-2`, `-3`, ...) when something of that second is there already. A rename over an
/// older one would delete it (BAK-10).
fn free_stamp( taken: impl Fn( &str ) -> bool ) -> String {
	let now = Time::now().stamp();
	let numbered = ( 2.. ).map( |count| format!( "{now}-{count}" ) );
	std::iter::once( now.clone() ).chain( numbered ).find( |stamp| !taken( stamp ) ).unwrap_or( now )
}

/// The manifest `format` this build writes: a whole container (INST-36).
pub const FORMAT: u64 = 2;

/// The manifest of a backup or an instance export (BAK-4, INST-37).
#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
#[serde( default )]
pub struct Manifest {
	pub format: u64,
	pub app: String,
	pub created_at: Time,
	/// Every manifest this app writes has one. Reading a missing one as 0
	/// would let a newer schema through.
	pub schema_version: Option<usize>,
	pub encrypt_at_rest: bool,
	pub key_fingerprint: String,
	pub contains_key: bool,
	/// The instances a container backup holds.
	pub instances: Vec<String>,
	/// The instance an export holds. Absent in a container backup.
	#[serde( skip_serializing_if = "Option::is_none" )]
	pub instance: Option<String>,
}

impl Default for Manifest {
	fn default() -> Manifest {
		Manifest {
			format: 0,
			app: String::new(),
			created_at: Time::ZERO,
			schema_version: None,
			encrypt_at_rest: false,
			key_fingerprint: String::new(),
			contains_key: false,
			instances: Vec::new(),
			instance: None,
		}
	}
}

impl Manifest {
	fn new( key: &Key , encrypt: bool , include_key: bool ) -> Manifest {
		Manifest {
			format: FORMAT,
			app: crate::app_info::SLUG.to_string(),
			created_at: Time::now(),
			schema_version: Some( newest_schema() ),
			encrypt_at_rest: encrypt,
			key_fingerprint: key.fingerprint(),
			contains_key: include_key,
			instances: Vec::new(),
			instance: None,
		}
	}

	/// Refuses a manifest from a newer build, or one that does not say.
	fn check_schema( &self , kind: &str ) -> anyhow::Result<()> {
		let Some( version ) = self.schema_version else {
			anyhow::bail!(
				"this {kind}'s manifest has no schema_version, so there is no telling whether this build can read it"
			);
		};
		if version > newest_schema() {
			anyhow::bail!(
				"this {kind} was written by a newer version (schema {version}, this build knows {})",
				newest_schema()
			);
		}
		Ok( () )
	}

	#[cfg( test )]
	pub fn for_test() -> Manifest {
		Manifest::new( &Key::parse( &"ab".repeat( 32 ) ).unwrap() , true , false )
	}
}

/// The newest schema this build knows, in either kind of database.
pub fn newest_schema() -> usize {
	CONTROL_MIGRATIONS.len().max( INSTANCE_MIGRATIONS.len() )
}
