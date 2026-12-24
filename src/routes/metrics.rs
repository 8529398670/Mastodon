use macros::route;

use crate::errors::Result;
use crate::http::{ Ctx , Response };
use crate::metrics::{ CONTENT_TYPE , JobTimes };
use crate::time::Time;

#[route(
	"GET /metrics",
	summary = "Prometheus metrics",
	tag = "Monitoring",
	access = KEY_ONLY,
	role = ADMIN,
	feature = "metrics",
	reply_type = "text/plain",
	mcp_http = "Scraped by Prometheus over HTTP.",
)]
fn get_metrics( c: &Ctx ) -> Result<Response> {
	#[allow( unused_assignments , unused_mut )]
	let mut dropped = 0;
	dropped = c.app.logs.dropped();
	#[allow( unused_mut )]
	let mut jobs: Vec<( String , Option<Time> , Option<Time> )> = Vec::new();
	jobs.extend(
		c.app.jobs.status().into_iter().map( |job| ( job.name , job.last_success , job.last_failure ) ),
	);
	let times: Vec<JobTimes> = jobs
		.iter()
		.map( |( name , last_success , last_failure )| JobTimes {
			name,
			last_success: *last_success,
			last_failure: *last_failure,
		} )
		.collect();
	Ok( Response::bytes( 200 , CONTENT_TYPE , c.app.metrics.render( dropped , &times ) ) )
}
