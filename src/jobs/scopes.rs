//! Running a job once per scope (INST-9): control first, then every active
//! instance with its own database. A failure or a panic in one is kept and
//! never stops the others.

use std::future::Future;
use std::panic::{ AssertUnwindSafe , catch_unwind };
use std::sync::Arc;

use futures_util::FutureExt;

use super::panic_text;
use crate::app::App;
use crate::errors::Result;
use crate::instances::{ CONTROL , Scope };

/// Control, then the active instances.
pub fn scope_ids( app: &App ) -> Vec<String> {
	let mut ids = vec![ CONTROL.to_string() ];
	ids.extend( app.instances.active().into_iter().map( |row| row.iid ) );
	ids
}

pub fn enter( app: &App , id: &str ) -> Result<Scope> {
	if id == CONTROL { Ok( app.instances.control() ) } else { app.instances.enter_named( id ) }
}

/// What a job did in each scope it ran in.
pub struct Gathered<T> {
	pub done: Vec<T>,
	/// `(scope, what went wrong)`.
	pub failed: Vec<( String , String )>,
}

impl<T> Gathered<T> {
	fn new() -> Gathered<T> {
		Gathered { done: Vec::new() , failed: Vec::new() }
	}

	/// The job's answer: `note` over what every scope gave, or, when any
	/// failed, all the failures together.
	pub fn into_result( self , note: impl FnOnce( Vec<T> ) -> String ) -> Result<String> {
		if self.failed.is_empty() {
			return Ok( note( self.done ) );
		}
		let all: Vec<String> =
			self.failed.iter().map( |( scope , why )| format!( "{scope}: {why}" ) ).collect();
		Err( anyhow::anyhow!( all.join( "; " ) ) )
	}
}

/// One line for the notes of several scopes: the only one, or how many ran.
pub fn joined( notes: Vec<String> ) -> String {
	match notes.len() {
		1 => notes.into_iter().next().unwrap_or_default(),
		count => format!( "ran in {count} databases" ),
	}
}

/// Runs `work` in each scope, on this thread. Blocking.
pub fn each<T>( app: &App , job: &str , work: impl Fn( &Scope ) -> Result<T> ) -> Gathered<T> {
	let mut gathered = Gathered::new();
	for id in scope_ids( app ) {
		let ran = catch_unwind( AssertUnwindSafe( || work( &enter( app , &id )? ) ) );
		match ran {
			Ok( Ok( value ) ) => gathered.done.push( value ),
			Ok( Err( err ) ) => fail( app , job , &id , format!( "{err:#}" ) , &mut gathered ),
			Err( panic ) => {
				fail( app , job , &id , format!( "panic: {}" , panic_text( &*panic ) ) , &mut gathered )
			}
		}
	}
	gathered
}

/// Like [`each`], for work that awaits. Entering a scope may open a database,
/// so it is done off the async threads.
pub async fn each_async<T , Work , Fut>( app: &Arc<App> , job: &str , work: Work ) -> Gathered<T>
where
	Work: Fn( Scope ) -> Fut,
	Fut: Future<Output = Result<T>>,
{
	let mut gathered = Gathered::new();
	for id in scope_ids( app ) {
		let entering = {
			let ( app , id ) = ( app.clone() , id.clone() );
			tokio::task::spawn_blocking( move || enter( &app , &id ) ).await
		};
		let ran = match entering {
			Ok( Ok( scope ) ) => AssertUnwindSafe( work( scope ) ).catch_unwind().await,
			Ok( Err( err ) ) => Ok( Err( err ) ),
			Err( joined ) => Ok( Err( anyhow::anyhow!( "could not open the scope: {joined}" ) ) ),
		};
		match ran {
			Ok( Ok( value ) ) => gathered.done.push( value ),
			Ok( Err( err ) ) => fail( app , job , &id , format!( "{err:#}" ) , &mut gathered ),
			Err( panic ) => {
				fail( app , job , &id , format!( "panic: {}" , panic_text( &*panic ) ) , &mut gathered )
			}
		}
	}
	gathered
}

/// Keeps a failure, and says it in the instance's own log and to its own
/// webhooks: the registry says the job's failure in control's. Endpoints exist
/// only inside instances, so this is where one hears of it (INST-9).
#[allow( unused_variables )]
fn fail<T>( app: &App , job: &str , id: &str , why: String , gathered: &mut Gathered<T> ) {
	if id != CONTROL
		&& let Ok( scope ) = enter( app , id )
	{
		let mut entry = crate::logs::Entry::new(
			crate::logs::Kind::System,
			crate::logs::Level::Error,
			"background job failed",
		);
		entry.detail = Some( serde_json::json!( { "job": job , "error": why } ) );
		app.log( &scope , entry );
	}
	// The sender's own failure queues nothing: a broken delivery must not feed
	// itself (JOB-4).
	if id != CONTROL
		&& job != "webhooks"
		&& let Ok( scope ) = enter( app , id )
	{
		super::builtin::queue_job_failed( &scope.store , job );
	}
	gathered.failed.push( ( id.to_string() , why ) );
}
