use macros::{ route , schema };

use super::paging::Page;
use super::types::*;
use crate::errors::Result;
use crate::errors::refuse;
use crate::http::{ Ctx , Response };
use crate::models::{ owner , users };
use std::sync::{ Arc , Condvar , Mutex };
use std::time::Duration;

/// How long `/api/ready` waits for the probe (HTTP-31).
const READY_WAIT: Duration = Duration::from_secs( 2 );

/// One check of the control database, shared by every request that comes
/// while it runs (HTTP-31).
struct Probe {
	result: Mutex<Option<bool>>,
	done: Condvar,
}

static CURRENT: Mutex<Option<Arc<Probe>>> = Mutex::new( None );

/// The running probe, or a new one started on its own thread.
fn probe( c: &Ctx ) -> Arc<Probe> {
	let mut current = CURRENT.lock().unwrap_or_else( |p| p.into_inner() );
	if let Some( running ) = current.as_ref() {
		return running.clone();
	}
	let running = Arc::new( Probe { result: Mutex::new( None ) , done: Condvar::new() } );
	*current = Some( running.clone() );
	let store = c.app.instances.control().store;
	let task = running.clone();
	std::thread::spawn( move || {
		let ok = std::panic::catch_unwind( std::panic::AssertUnwindSafe( || {
			let current =
				store.schema_version().is_ok_and( |v| v == crate::db::CONTROL_MIGRATIONS.len() );
			current && store.read( |tx| Ok( owner::owner_id( tx )?.is_some() ) ).unwrap_or( false )
		} ) )
		.unwrap_or( false );
		*CURRENT.lock().unwrap_or_else( |p| p.into_inner() ) = None;
		*task.result.lock().unwrap_or_else( |p| p.into_inner() ) = Some( ok );
		task.done.notify_all();
	} );
	running
}

#[schema]
pub struct GetHealthOut {
	pub ok: bool,
}

#[route(
	"GET /api/health",
	summary = "Is the process up",
	tag = "Monitoring",
	access = PUBLIC,
)]
fn get_health( _c: &Ctx ) -> Result<GetHealthOut> {
	Ok( GetHealthOut { ok: true } )
}

#[route(
	"GET /api/language",
	summary = "The UI's text",
	tag = "Account",
	access = PUBLIC,
	reply_type = "application/json",
)]
fn get_language( c: &Ctx ) -> Result<Response> {
	let json = c.app.language.json().to_vec();
	Ok( Response::bytes( 200 , "application/json" , json )
		.header( axum::http::header::CACHE_CONTROL , "no-store" ) )
}

#[schema]
pub struct GetReadyOut {
	pub ok: bool,
}

#[route(
	"GET /api/ready",
	summary = "Can the server do real work",
	tag = "Monitoring",
	access = PUBLIC,
)]
fn get_ready( c: &Ctx ) -> Result<GetReadyOut> {
	let probe = probe( c );
	let result = probe.result.lock().unwrap_or_else( |p| p.into_inner() );
	let ( result , _ ) = probe
		.done
		.wait_timeout_while( result , READY_WAIT , |result| result.is_none() )
		.unwrap_or_else( |p| p.into_inner() );
	if *result == Some( true ) {
		return Ok( GetReadyOut { ok: true } );
	}
	Err( refuse( 503 , "not ready" ).with( "ok" , false ).into() )
}

#[schema]
pub struct ListTeamIn {
	#[field( flatten )]
	pub page: Page,
}

#[schema]
pub struct ListTeamOut {
	pub members: Vec<Member>,
	/// Offset of the next page, or null on the last one.
	pub next: Option<u64>,
	pub total: u64,
}

/// People with an active account, a page at a time: id and display name.
#[route(
	"GET /api/team",
	summary = "List team",
	tag = "Account",
	mcp = "list_team",
	mcp_note = "Use the id wherever another tool asks for a user. next is the offset of the following page, or null on the last one.",
)]
fn list_team( c: &Ctx , input: ListTeamIn ) -> Result<ListTeamOut> {
	let people = c.store()?.read( users::list )?;
	let members: Vec<Member> = people
		.into_iter()
		.filter( |user| user.is_live() )
		.map( |user| Member { display_name: user.display_name , id: user.id } )
		.collect();
	let cut = input.page.cut( members );
	Ok( ListTeamOut { members: cut.rows , next: cut.next , total: cut.total } )
}
