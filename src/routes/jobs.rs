use macros::{ route , schema };

use super::types::Job;
use crate::errors::{ Result , conflict , not_found };
use crate::http::Ctx;
use crate::jobs::{ RunError , Status };

#[schema]
pub struct ListJobsOut {
	pub jobs: Vec<Job>,
}

#[route(
	"GET /api/owner/jobs",
	summary = "Background jobs",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "jobs",
)]
fn list_jobs( c: &Ctx ) -> Result<ListJobsOut> {
	Ok( ListJobsOut { jobs: c.app.jobs.status().into_iter().map( row ).collect() } )
}

#[schema]
pub struct RunJobIn {
	/// The job's name, from GET /api/owner/jobs.
	#[field( path )]
	pub name: String,
}

#[schema]
pub struct RunJobOut {
	pub ok: bool,
}

#[route(
	"POST /api/owner/jobs/{name}/run",
	summary = "Run a job now",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "jobs",
	status = 202,
	errors = [ 409 ],
)]
fn run_job( c: &Ctx , input: RunJobIn ) -> Result<RunJobOut> {
	match c.app.jobs.run_now( &input.name ) {
		Ok( () ) => {}
		Err( RunError::Unknown ) => return Err( not_found( "not found" ).into() ),
		Err( RunError::Running ) => return Err( conflict( "job already running" ).into() ),
	}
	c.audit( crate::logs::Kind::Admin , "job_run" , serde_json::json!( { "name": input.name } ) );
	Ok( RunJobOut { ok: true } )
}

/// A row of the Jobs screen. What the screen has no use for is left out when
/// it is empty.
fn row( status: Status ) -> Job {
	let text = |text: String| ( !text.is_empty() ).then_some( text );
	Job {
		interrupted: status.interrupted,
		interval_seconds: status.interval_seconds,
		last_error: text( status.last_error ),
		last_finished: status.last_finished,
		last_note: text( status.last_note ),
		last_ok: status.last_ok,
		last_started: status.last_started,
		name: status.name,
		next_due: status.next_due,
		running: status.running,
		runs: status.runs,
	}
}
