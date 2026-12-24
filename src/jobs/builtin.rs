//! The jobs the template has (JOB-7), and what ties the registry to the app.

use std::sync::{ Arc , Weak };
use std::time::Duration;

use super::scopes::{ each , joined };
use super::{ Def , Host , Record , Run , STOP_WAIT , panic_text };
use crate::app::App;
use crate::db::{ JOBS , Store , Tx };
use crate::errors::Result;
use crate::models::user_data::Places;
use crate::models::{ api_keys , login_tokens , mirrors , sessions , users , view_links };

const HOURLY: Duration = Duration::from_secs( 60 * 60 );
/// A change in one account reaches its mirror within about a minute (AUTH-75).
const MIRRORS_EVERY: Duration = Duration::from_secs( 30 );
/// A post that waits for its time goes out within this of it.
const SOCIAL_EVERY: Duration = Duration::from_secs( 20 );
const WEBHOOKS_EVERY: Duration = Duration::from_secs( 60 );

/// Registers the jobs and starts the scheduler (JOB-1, JOB-2).
pub fn start( app: &Arc<App> ) {
	let host = Arc::new( AppHost { app: Arc::downgrade( app ) } );
	app.jobs.start( host , definitions( app ) );
}

/// Stops the registry, waiting a little for what is running (JOB-8, JOB-9).
pub async fn stop( app: &App ) {
	if !app.jobs.stop( STOP_WAIT ).await {
		app.system_warning( &format!(
			"{} background jobs were still running {} seconds after the stop and were left behind",
			app.jobs.running(),
			STOP_WAIT.as_secs()
		) );
	}
}

#[allow( unused_mut )]
fn definitions( app: &Arc<App> ) -> Vec<Def> {
	let mut defs = vec![
		def( "purge" , HOURLY , blocking( app , purge ) ),
		def( "instances" , HOURLY , blocking( app , purge_instances ) ),
		def( "mirrors" , MIRRORS_EVERY , blocking( app , sync_mirrors ) ),
	];
	// Whether the log runs is fixed for the life of the process (LOG-23).
	if app.config().logs.enabled {
		defs.push( def( "prune-logs" , HOURLY , blocking( app , prune_logs ) ) );
	}
	defs.push( def( "backup" , HOURLY , blocking( app , scheduled_backup ) ) );
	defs.push( def( "social" , SOCIAL_EVERY , blocking( app , super::social::due ) ) );
	defs.push( def( "social-sweep" , HOURLY , blocking( app , super::social::sweep ) ) );
	defs.push( def( "files" , HOURLY , blocking( app , sweep_files ) ) );
	let mut sender = def( "webhooks" , WEBHOOKS_EVERY , awaiting( app , send_webhooks ) );
	// An event that is queued does not wait for the minute (HOOK-6).
	sender.wake = Some( || Box::pin( crate::models::webhooks::queued() ) );
	defs.push( sender );
	let mut federation = def( "federation" , WEBHOOKS_EVERY , awaiting( app , crate::federation::sender::send_due ) );
	federation.wake = Some( || Box::pin( crate::federation::queued() ) );
	defs.push( federation );
	defs
}

fn def( name: &str , interval: Duration , run: Run ) -> Def {
	Def { name: name.to_string() , interval , run , wake: None }
}

fn stopping() -> anyhow::Error {
	anyhow::anyhow!( "the server is stopping" )
}

/// A job made of blocking calls: it runs on a thread of its own, and a panic
/// there is a failed run.
fn blocking( app: &Arc<App> , work: fn( &App ) -> Result<String> ) -> Run {
	let app = Arc::downgrade( app );
	Arc::new( move || {
		let app = app.upgrade();
		Box::pin( async move {
			let app = app.ok_or_else( stopping )?;
			match tokio::task::spawn_blocking( move || work( &app ) ).await {
				Ok( result ) => result,
				Err( ended ) => Err( match ended.try_into_panic() {
					Ok( panic ) => anyhow::anyhow!( "panic: {}" , panic_text( &*panic ) ),
					Err( other ) => anyhow::anyhow!( "{other}" ),
				} ),
			}
		} )
	} )
}

/// A job that awaits its work.
fn awaiting(
	app: &Arc<App>,
	work: fn( Arc<App> ) -> futures_util::future::BoxFuture<'static , Result<String>>,
) -> Run {
	let app = Arc::downgrade( app );
	Arc::new( move || match app.upgrade() {
		Some( app ) => work( app ),
		None => Box::pin( async { Err( stopping() ) } ),
	} )
}

// ---------------------------------------------------------------------------
// purge (DATA-20)

/// What one run of purge removed.
#[derive( Debug , Clone , Copy , Default , PartialEq , Eq )]
struct Counts {
	expired: usize,
	sessions: usize,
	login_links: usize,
	view_links: usize,
	keys: usize,
	invite_links: usize,
	challenges: usize,
	webhook_rows: usize,
}

impl Counts {
	fn add( &mut self , other: Counts ) {
		self.expired += other.expired;
		self.sessions += other.sessions;
		self.login_links += other.login_links;
		self.view_links += other.view_links;
		self.keys += other.keys;
		self.invite_links += other.invite_links;
		self.challenges += other.challenges;
		self.webhook_rows += other.webhook_rows;
	}

	fn note( &self ) -> String {
		let mut note = format!(
			"expired {} accounts, removed {} sessions, {} login links, {} view links, {} keys",
			self.expired , self.sessions , self.login_links , self.view_links , self.keys
		);
		let more: Vec<String> = vec![
			format!( ", {} invite links" , self.invite_links ),
			format!( ", {} challenges" , self.challenges ),
			format!( ", {} webhook rows" , self.webhook_rows ),
		];
		note.extend( more );
		note
	}
}

/// Every database gets the same steps, one write each. A step that fails does
/// not hold back the next; the failures come back together.
fn purge( app: &App ) -> Result<String> {
	each( app , "purge" , |scope| purge_store( &scope.store ) ).into_result( |done| {
		let mut total = Counts::default();
		done.into_iter().for_each( |counts| total.add( counts ) );
		total.note()
	} )
}

fn purge_store( store: &Store ) -> Result<Counts> {
	let mut problems = Vec::new();
	let mut step = |label: &str , work: &dyn Fn( &Tx ) -> Result<usize>| match store.write( work ) {
		Ok( count ) => count,
		Err( err ) => {
			problems.push( format!( "{label}: {err:#}" ) );
			0
		}
	};
	let counts = Counts {
		expired: step( "expiring accounts" , &expire_accounts ),
		sessions: step( "sessions" , &sessions::purge ),
		login_links: step( "login links" , &login_tokens::purge ),
		view_links: step( "view links" , &view_links::purge ),
		keys: step( "api keys" , &api_keys::purge ),
		invite_links: step( "invite links" , &crate::models::invite_links::purge ),
		challenges: step( "challenges" , &crate::models::two_factor::purge ),
		webhook_rows: step( "webhook rows" , &crate::models::webhooks::purge ),
		..Counts::default()
	};
	if problems.is_empty() { Ok( counts ) } else { Err( anyhow::anyhow!( problems.join( "; " ) ) ) }
}

/// The first step: accounts past their expiry are disabled and lose their
/// access, and an endpoint hears of it as of any other disabling (HOOK-4).
fn expire_accounts( tx: &Tx ) -> Result<usize> {
	let expired = users::expire_due( tx )?;
	for account in &expired {
		let data = serde_json::json!( { "user_id": account.change.after.id , "disabled": true } );
		crate::models::webhooks::emit(
			tx,
			&crate::models::By::Operator,
			crate::models::webhooks::event::USER_DISABLED,
			data,
		);
	}
	Ok( expired.len() )
}

// ---------------------------------------------------------------------------
// The other jobs

fn purge_instances( app: &App ) -> Result<String> {
	crate::instances::operations::purge_archived( app )
}

fn sync_mirrors( app: &App ) -> Result<String> {
	each( app , "mirrors" , |scope| mirrors::sync_all( &scope.store , &Places::new( &scope.folder ) ) )
		.into_result( joined )
}

fn scheduled_backup( app: &App ) -> Result<String> {
	crate::backup::scheduled( app )
}

/// Runs with `files.enabled` off too: switching uploads off is no reason to
/// keep a deleted file past its undo window (FILE-24).
fn sweep_files( app: &App ) -> Result<String> {
	use crate::models::files;

	let config = app.config();
	let settings = files::Settings {
		max_file_bytes: u64::try_from( config.files.max_file_bytes ).unwrap_or( 0 ),
		quota_bytes_per_user: u64::try_from( config.files.quota_bytes_per_user ).unwrap_or( 0 ),
		abandoned_upload_hours: u64::try_from( config.files.abandoned_upload_hours ).unwrap_or( 24 ),
	};
	each( app , "files" , |scope| {
		files::sweep( &scope.store , &files::Dirs::new( &scope.folder ) , &settings )
	} )
	.into_result( joined )
}

/// LOG-21 on the log of every scope, and the page-event budgets forget the
/// accounts that sent nothing for a minute.
fn prune_logs( app: &App ) -> Result<String> {
	use crate::logs::{ PruneResult , Retention };

	let config = app.config();
	let settings = &config.logs;
	let retention = Retention {
		retention_days: settings.retention_days,
		max_total_bytes: crate::instance_logs::megabytes( settings.max_total_mb ),
		compress_after_days: settings.compress_after_days,
	};
	each( app , "prune-logs" , |scope| {
		let log = app.logs.of( scope , settings.max_file_mb )?;
		log.budget.sweep( crate::time::Time::now().unix_millis() );
		Ok( log.logs.prune( retention )? )
	} )
	.into_result( |done| {
		let mut total = PruneResult::default();
		for result in done {
			total.compressed += result.compressed;
			total.deleted += result.deleted;
		}
		format!( "compressed {} days, deleted {} days" , total.compressed , total.deleted )
	} )
}

/// HOOK-14 in every database, the totals together.
fn send_webhooks( app: Arc<App> ) -> futures_util::future::BoxFuture<'static , Result<String>> {
	use crate::models::webhooks::{ self , Outcome , Settings };

	Box::pin( async move {
		let config = app.config();
		if !config.webhooks.enabled {
			return Ok( webhooks::SWITCHED_OFF.to_string() );
		}
		let settings = Settings {
			timeout_seconds: u64::try_from( config.webhooks.timeout_seconds ).unwrap_or( 10 ),
			allow_private_targets: config.webhooks.allow_private_targets,
		};
		let gathered = super::scopes::each_async( &app , "webhooks" , |scope| async move {
			webhooks::send_due( &scope.store , &settings ).await
		} )
		.await;
		gathered.into_result( |done| {
			let mut total = Outcome::default();
			done.into_iter().for_each( |outcome| total.add( outcome ) );
			total.note()
		} )
	} )
}

// ---------------------------------------------------------------------------
// The registry's host

/// Keeps the records in `control.db` (INST-9), tells the pages, and reports a
/// failed run. It holds the app weakly: the app holds the registry.
struct AppHost {
	app: Weak<App>,
}

impl AppHost {
	fn app( &self ) -> Result<Arc<App>> {
		self.app.upgrade().ok_or_else( stopping )
	}
}

impl Host for AppHost {
	fn load( &self , name: &str ) -> Result<Option<Record>> {
		self.app()?.instances.control().store.read( |tx| tx.get::<Record>( JOBS , name ) )
	}

	fn save( &self , record: &Record ) -> Result<()> {
		self.app()?.instances.control().store.write( |tx| tx.put( JOBS , record.name.as_str() , record ) )
	}

	fn changed( &self ) {
		if let Some( app ) = self.app.upgrade() {
			app.changes.jobs_changed();
		}
	}

	#[allow( unused_variables )]
	fn failed( &self , name: &str , error: &str ) {
		eprintln!( "[jobs] {name} failed: {error}" );
		let Some( app ) = self.app.upgrade() else { return };
		let mut entry = crate::logs::Entry::new(
			crate::logs::Kind::System,
			crate::logs::Level::Error,
			"background job failed",
		);
		entry.detail = Some( serde_json::json!( { "job": name , "error": error } ) );
		app.log( &app.instances.control() , entry );
	}
}

/// Tells the endpoints of one database that a job failed there (JOB-4).
pub( super ) fn queue_job_failed( store: &Store , job: &str ) {
	use crate::models::webhooks::{ emit , event };

	let queued = store.write( |tx| {
		let data = serde_json::json!( { "job": job } );
		emit( tx , &crate::models::By::Operator , event::JOB_FAILED , data );
		Ok( () )
	} );
	if let Err( err ) = queued {
		eprintln!( "[jobs] could not queue job.failed: {err:#}" );
	}
}
