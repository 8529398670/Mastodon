//! A job's record in `control.db` (JOB-3).

use serde::{ Deserialize , Serialize };

use crate::time::Time;

/// What is kept of a job, by its name.
#[derive( Debug , Clone , Default , PartialEq , Serialize , Deserialize )]
#[serde( default )]
pub struct Record {
	pub name: String,
	pub runs: u64,
	/// Written before the run, so a job that kills the process still spent
	/// its turn (JOB-2).
	#[serde( deserialize_with = "crate::time::never" , skip_serializing_if = "Option::is_none" )]
	pub last_started: Option<Time>,
	#[serde( deserialize_with = "crate::time::never" , skip_serializing_if = "Option::is_none" )]
	pub last_finished: Option<Time>,
	#[serde( skip_serializing_if = "Option::is_none" )]
	pub last_ok: Option<bool>,
	pub last_note: String,
	pub last_error: String,
	#[serde( deserialize_with = "crate::time::never" , skip_serializing_if = "Option::is_none" )]
	pub last_success: Option<Time>,
	#[serde( deserialize_with = "crate::time::never" , skip_serializing_if = "Option::is_none" )]
	pub last_failure: Option<Time>,
}

impl Record {
	pub fn new( name: &str ) -> Record {
		Record { name: name.to_string() , ..Record::default() }
	}

	/// A start with no later finish (the process died mid-run) is only
	/// "interrupted" while the job is not running now.
	pub fn is_unfinished( &self ) -> bool {
		match ( self.last_started , self.last_finished ) {
			( Some( _ ) , None ) => true,
			( Some( started ) , Some( finished ) ) => finished < started,
			_ => false,
		}
	}
}
