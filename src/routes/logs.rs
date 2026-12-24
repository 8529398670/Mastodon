use std::io::{ self , Read , Write };
use std::sync::Arc;
use std::sync::mpsc::{ Receiver , SyncSender , sync_channel };

use macros::{ route , schema };
use serde::Serialize;
use serde_json::{ Map , Value , json };

use super::changes::{ serve_events , stream_headers , too_many_streams };
use super::types::{ IPNames , IPNamesName , LogDay , LogDays , PruneResult };
use crate::errors::{ Error , Result };
use crate::http::{ Ctx , Response };
use crate::instance_logs::{ ScopeLog , megabytes };
use crate::live::hub;
use crate::logs::{ ClientBatch , ClientEvent , Kind , LogError , Query , Retention };
use crate::models::sessions::{ self , Lookup };
use crate::models::{ Role , ip_names , owner };
use crate::security;
use crate::time::Time;

#[schema]
pub struct RecordUiEventsIn {
	pub events: Vec<Map<String , Value>>,
	pub tab: String,
}

#[schema]
pub struct RecordUiEventsOut {
	pub accepted: u64,
}

#[route(
	"POST /api/logs/events",
	summary = "Record what happened on the page",
	tag = "Account",
	feature = "logs",
	mcp_http = "The browser's own activity reports (track.js), not an action.",
)]
fn record_ui_events( c: &Ctx , input: RecordUiEventsIn ) -> Result<RecordUiEventsOut> {
	// An event that does not read is dropped like one with an action the log
	// does not know (LOG-11).
	let events: Vec<ClientEvent> = input
		.events
		.into_iter()
		.filter_map( |event| serde_json::from_value( Value::Object( event ) ).ok() )
		.collect();
	let mut entries = crate::logs::bound_events( ClientBatch { tab: input.tab , events } );
	let log = scope_log( c )?;
	let allowed = log.budget.take( c.user_id()? , entries.len() , Time::now().unix_millis() );
	entries.truncate( allowed );
	let ( actor , ip ) = ( c.log_actor() , c.ip.to_string() );
	let accepted = entries.len() as u64;
	for entry in entries {
		let entry = entry.with_request_id( &c.id ).with_actor( actor.clone() );
		log.logs.log( entry.with_origin( &ip , c.user_agent() ) );
	}
	Ok( RecordUiEventsOut { accepted } )
}

#[schema]
pub struct ListLogDaysIn {
	/// The Logs screen's search.
	#[field( query )]
	pub q: Option<String>,
}

#[route(
	"GET /api/owner/logs/days",
	summary = "The days on record",
	tag = "Owner",
	access = SESSION_ONLY,
	role = INSTANCE_ADMIN,
	feature = "logs",
)]
fn list_log_days( c: &Ctx , input: ListLogDaysIn ) -> Result<LogDays> {
	let log = scope_log( c )?;
	let query = Query::parse( input.q.as_deref().unwrap_or_default() );
	let names = c.store()?.read( ip_names::names )?;
	let list = log.logs.days( &query , &names ).map_err( refused )?;
	let settings = c.actor()?.is_owner.then( || settings( &c.config() ) );
	Ok( LogDays {
		days: list.days.iter().map( object ).collect(),
		dropped: list.dropped,
		settings,
		total_bytes: list.total_bytes,
	} )
}

#[schema]
pub struct GetLogDayIn {
	/// The day's date, from GET /api/owner/logs/days.
	#[field( path )]
	pub date: String,
	/// The Logs screen's search.
	#[field( query )]
	pub q: Option<String>,
	#[field( query , nullable , minimum = 0 , error = "before must be a line number" )]
	pub before: Option<u64>,
	/// Rows to return. Default 200.
	#[field( query , default = 200 , minimum = 1 , maximum = 1000 , error = "limit must be 1-1000" )]
	pub limit: u64,
}

#[route(
	"GET /api/owner/logs/days/{date}",
	summary = "One day's entries",
	tag = "Owner",
	access = SESSION_ONLY,
	role = INSTANCE_ADMIN,
	feature = "logs",
)]
fn get_log_day( c: &Ctx , input: GetLogDayIn ) -> Result<LogDay> {
	let log = scope_log( c )?;
	let query = Query::parse( input.q.as_deref().unwrap_or_default() );
	let names = c.store()?.read( ip_names::names )?;
	let limit = usize::try_from( input.limit ).unwrap_or( 1000 );
	let page =
		log.logs.read_day( &input.date , &query , &names , input.before , limit ).map_err( refused )?;
	Ok( LogDay {
		date: page.date,
		entries: page.entries.iter().map( object ).collect(),
		next: page.next,
	} )
}

#[schema]
pub struct DeleteLogDayIn {
	/// The day's date, from GET /api/owner/logs/days.
	#[field( path )]
	pub date: String,
}

#[schema]
pub struct DeleteLogDayOut {
	pub deleted: bool,
}

#[route(
	"POST /api/owner/logs/days/{date}/delete",
	summary = "Delete one day",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "logs",
	errors = [ 409 ],
)]
fn delete_log_day( c: &Ctx , input: DeleteLogDayIn ) -> Result<DeleteLogDayOut> {
	scope_log( c )?.logs.delete_day( &input.date ).map_err( refused )?;
	c.audit( Kind::Admin , "log day deleted" , json!( { "date": input.date } ) );
	Ok( DeleteLogDayOut { deleted: true } )
}

#[schema]
pub struct DownloadLogDayIn {
	/// The day's date, from GET /api/owner/logs/days.
	#[field( path )]
	pub date: String,
}

#[route(
	"GET /api/owner/logs/days/{date}/download",
	summary = "One day's entries as a file",
	tag = "Owner",
	access = SESSION_ONLY,
	role = INSTANCE_ADMIN,
	feature = "logs",
	reply_type = "application/x-ndjson",
)]
fn download_log_day( c: &Ctx , input: DownloadLogDayIn ) -> Result<Response> {
	if !crate::logs::valid_day( &input.date ) {
		return Err( refused( LogError::BadDay ) );
	}
	let log = scope_log( c )?;
	let names = c.store()?.read( ip_names::names )?;
	let ( sender , receiver ) = sync_channel( 4 );
	let date = input.date.clone();
	// The log writes, the reply reads: a day is never held whole in memory.
	std::thread::Builder::new().name( "log-download".into() ).spawn( move || {
		let outcome = log.logs.download( &date , &names , &mut Sink( sender.clone() ) );
		if let Err( err ) = outcome {
			let _ = sender.send( Err( io::Error::other( err.to_string() ) ) );
		}
	} )?;
	let disposition = format!( "attachment; filename=\"logs-{}.jsonl\"" , input.date );
	Ok( Response::reader( "application/x-ndjson" , Pipe { receiver , chunk: Vec::new() , at: 0 } )
		.header( axum::http::header::CONTENT_DISPOSITION , disposition ) )
}

#[route(
	"GET /api/owner/logs/ip-names",
	summary = "What the owner calls addresses",
	tag = "Owner",
	access = SESSION_ONLY,
	role = INSTANCE_ADMIN,
	feature = "logs",
	errors = [ 403 ],
)]
fn list_ip_names( c: &Ctx ) -> Result<IPNames> {
	let rows = c.store()?.read( ip_names::list )?;
	let names = rows
		.into_iter()
		.map( |row| IPNamesName {
			created_at: row.created_at.unwrap_or( Time::ZERO ),
			name: row.name,
			target: row.target,
		} )
		.collect();
	Ok( IPNames { names } )
}

#[schema]
pub struct SetIpNameIn {
	#[field( min_length = 1 , max_length = 80 , error = "bad_ip_name" )]
	pub name: String,
	/// An address, or a range such as 10.0.0.0/24.
	#[field( example = "10.0.0.0/24" , error = "bad_ip_target" )]
	pub target: String,
}

#[schema]
pub struct SetIpNameOut {
	pub name: String,
	pub target: String,
}

#[route(
	"POST /api/owner/logs/ip-names",
	summary = "Name an address or a range, or rename one",
	tag = "Owner",
	access = SESSION_ONLY,
	role = INSTANCE_ADMIN,
	feature = "logs",
)]
fn set_ip_name( c: &Ctx , input: SetIpNameIn ) -> Result<SetIpNameOut> {
	let row = c.store()?.write( |tx| ip_names::set( tx , &input.target , &input.name ) )?;
	c.audit( Kind::Admin , "ip name set" , json!( { "target": row.target } ) );
	Ok( SetIpNameOut { name: row.name , target: row.target } )
}

#[schema]
pub struct DeleteIpNameIn {
	/// An address, or a range such as 10.0.0.0/24.
	#[field( example = "10.0.0.0/24" , error = "bad_ip_target" )]
	pub target: String,
}

#[schema]
pub struct DeleteIpNameOut {
	pub deleted: bool,
}

#[route(
	"POST /api/owner/logs/ip-names/delete",
	summary = "Take a name off an address or a range",
	tag = "Owner",
	access = SESSION_ONLY,
	role = INSTANCE_ADMIN,
	feature = "logs",
)]
fn delete_ip_name( c: &Ctx , input: DeleteIpNameIn ) -> Result<DeleteIpNameOut> {
	let target = c.store()?.write( |tx| ip_names::remove( tx , &input.target ) )?;
	c.audit( Kind::Admin , "ip name removed" , json!( { "target": target } ) );
	Ok( DeleteIpNameOut { deleted: true } )
}

#[route(
	"POST /api/owner/logs/prune",
	summary = "Apply the retention rules now",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "logs",
)]
fn prune_logs( c: &Ctx ) -> Result<PruneResult> {
	let config = c.config();
	let retention = Retention {
		retention_days: config.logs.retention_days,
		max_total_bytes: megabytes( config.logs.max_total_mb ),
		compress_after_days: config.logs.compress_after_days,
	};
	let done = scope_log( c )?.logs.prune( retention )?;
	c.audit(
		Kind::Admin,
		"logs pruned",
		json!( { "compressed": done.compressed , "deleted": done.deleted } ),
	);
	Ok( PruneResult {
		bytes_after: done.bytes_after,
		bytes_before: done.bytes_before,
		compressed: done.compressed,
		deleted: done.deleted,
	} )
}

#[schema]
pub struct StreamLogsIn {
	/// The Logs screen's search.
	#[field( query )]
	pub q: Option<String>,
}

#[route(
	"GET /api/owner/logs/stream",
	summary = "New log entries as they happen",
	tag = "Owner",
	access = SESSION_ONLY,
	role = INSTANCE_ADMIN,
	feature = "logs",
	reply_type = "text/event-stream",
)]
fn stream_logs( c: &Ctx , _input: StreamLogsIn ) -> Result<Response> {
	let log = scope_log( c )?;
	if c.method == "HEAD" {
		return Ok( stream_headers() );
	}
	let Ok( subscription ) = log.watchers.subscribe() else { return Ok( too_many_streams() ) };
	let ( app , whole ) = ( c.app.clone() , format!( "{}.{}" , c.scope()?.id , c.credential ) );
	Ok( serve_events(
		subscription,
		|()| hub::changed_frame(),
		move || still_reads_logs( &app , &whole ),
	) )
}

// ---------------------------------------------------------------------------

/// The log of the request's own scope: control's in control, an instance's in
/// it (INST-29).
fn scope_log( c: &Ctx ) -> Result<Arc<ScopeLog>> {
	let scope = c.scope()?;
	c.app.logs.of( &scope , c.config().logs.max_file_mb )
}

/// A log's refusals, in the words the Logs screen knows.
fn refused( err: LogError ) -> Error {
	match err.refusal() {
		Some( refusal ) => refusal.into(),
		None => err.into(),
	}
}

fn object( value: &impl Serialize ) -> Map<String , Value> {
	match serde_json::to_value( value ) {
		Ok( Value::Object( map ) ) => map,
		_ => Map::new(),
	}
}

/// `logs.*` and whether the lines are sealed, for the owner (LOG-14).
fn settings( config: &crate::config::Config ) -> Map<String , Value> {
	let logs = &config.logs;
	object( &json!( {
		"enabled": logs.enabled,
		"retention_days": logs.retention_days,
		"max_total_mb": logs.max_total_mb,
		"max_file_mb": logs.max_file_mb,
		"compress_after_days": logs.compress_after_days,
		"static_assets": logs.static_assets,
		"ui_clicks": logs.ui_clicks,
		"echo": logs.echo,
		"encrypted": config.server.encrypt_at_rest,
	} ) )
}

/// The live stream's access check (LIVE-6): the session is still good and
/// still the owner's, or an instance admin's inside their instance.
fn still_reads_logs( app: &crate::app::App , whole: &str ) -> bool {
	let read = || -> Result<bool> {
		let Some( ( scope , credential ) ) = security::open_scope( app , whole )? else { return Ok( false ) };
		scope.store.read( |tx| match sessions::lookup( tx , credential )? {
			Lookup::Live( found ) if found.role.is_admin() => {
				if found.role == Role::InstanceAdmin && !scope.is_control() {
					return Ok( true );
				}
				owner::is_owner( tx , &found.user )
			}
			_ => Ok( false ),
		} )
	};
	read().unwrap_or( false )
}

/// The writing end of a download.
struct Sink( SyncSender<io::Result<Vec<u8>>> );

impl Write for Sink {
	fn write( &mut self , bytes: &[ u8 ] ) -> io::Result<usize> {
		self.0
			.send( Ok( bytes.to_vec() ) )
			.map_err( |_| io::Error::new( io::ErrorKind::BrokenPipe , "the client left" ) )?;
		Ok( bytes.len() )
	}

	fn flush( &mut self ) -> io::Result<()> {
		Ok( () )
	}
}

/// The reading end: what the log writes, as the reply body reads it.
struct Pipe {
	receiver: Receiver<io::Result<Vec<u8>>>,
	chunk: Vec<u8>,
	at: usize,
}

impl Read for Pipe {
	fn read( &mut self , out: &mut [ u8 ] ) -> io::Result<usize> {
		while self.at >= self.chunk.len() {
			match self.receiver.recv() {
				Ok( chunk ) => ( self.chunk , self.at ) = ( chunk? , 0 ),
				Err( _ ) => return Ok( 0 ),
			}
		}
		let count = out.len().min( self.chunk.len() - self.at );
		out[ ..count ].copy_from_slice( &self.chunk[ self.at..self.at + count ] );
		self.at += count;
		Ok( count )
	}
}
