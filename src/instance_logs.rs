//! One activity log per scope, opened when it is first written or read. No
//! entry, count or nudge crosses from one instance to another.

use std::collections::HashMap;
use std::sync::{ Arc , Mutex , MutexGuard };
use std::time::Duration;

use crate::errors::Result;
use crate::instances::Scope;
use crate::live::hub::{ Hub , LOG_CLIENTS , Nudge };
use crate::logs::{ EventBudget , LogSettings , Logs };

/// The purpose of the key log lines are sealed with (CRYPTO-19).
const PURPOSE: &str = "logs";

/// How often a watcher of a log is told of new entries (LIVE-6).
const NUDGE_EVERY: Duration = Duration::from_secs( 1 );

pub struct ScopeLog {
	pub logs: Logs,
	pub watchers: Hub<()>,
	/// What each account may still send from its page.
	pub budget: EventBudget,
}

pub struct InstanceLogs {
	encrypt: bool,
	open: Mutex<HashMap<String , Arc<ScopeLog>>>,
}

impl InstanceLogs {
	pub fn new( encrypt: bool ) -> InstanceLogs {
		InstanceLogs { encrypt , open: Mutex::default() }
	}

	fn open( &self ) -> MutexGuard<'_ , HashMap<String , Arc<ScopeLog>>> {
		self.open.lock().unwrap_or_else( |poisoned| poisoned.into_inner() )
	}

	/// The scope's log. Call it on a thread of the runtime.
	pub fn of( &self , scope: &Scope , max_file_mb: i64 ) -> Result<Arc<ScopeLog>> {
		let mut open = self.open();
		if let Some( log ) = open.get( &scope.id ) {
			return Ok( log.clone() );
		}
		let watchers = Hub::new( LOG_CLIENTS );
		let nudge = Nudge::start( watchers.clone() , NUDGE_EVERY );
		let settings = LogSettings {
			dir: scope.folder.join( "logs" ),
			key: scope.store.key( PURPOSE ),
			encrypt: self.encrypt,
			max_file_bytes: megabytes( max_file_mb ),
		};
		let logs = Logs::open( settings , move || nudge.nudge() )?;
		let log = Arc::new( ScopeLog { logs , watchers , budget: EventBudget::default() } );
		open.insert( scope.id.clone() , log.clone() );
		Ok( log )
	}

	pub fn opened( &self ) -> Vec<Arc<ScopeLog>> {
		self.open().values().cloned().collect()
	}

	/// Entries lost in every log since the start.
	pub fn dropped( &self ) -> u64 {
		self.opened().iter().map( |log| log.logs.dropped() ).sum()
	}

	/// Writes out and closes one scope's log, before its folder moves.
	pub fn close( &self , scope: &str ) {
		let log = self.open().remove( scope );
		if let Some( log ) = log {
			log.watchers.close();
			log.logs.close();
		}
	}

	pub fn close_all( &self ) {
		let open: Vec<_> = self.open().drain().collect();
		for ( _ , log ) in open {
			log.watchers.close();
			log.logs.close();
		}
	}
}

pub fn megabytes( count: i64 ) -> u64 {
	u64::try_from( count ).unwrap_or( 0 ) * 1024 * 1024
}
