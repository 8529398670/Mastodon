//! Everything a request may need, made once at the start.

use std::sync::Arc;
use std::sync::atomic::{ AtomicBool , Ordering };
use std::time::Duration;

use axum::http::{ HeaderMap , header };

use crate::assets::Assets;
use crate::brand::BrandCache;
use crate::config::{ Config , Layout , Live , layout , layout::Address };
use crate::encryption::Key;
use crate::http::limits::Limiter;
use crate::http::{ Body , Ctx , Request , Response , Routes };
use crate::instance_logs::{ InstanceLogs , megabytes };
use crate::jobs::Jobs;
use crate::instances::Registry;
use crate::language::Language;
use crate::live::changes::Changes;
use crate::live::reload::Reload;
use crate::metrics::Metrics;

pub struct App {
	pub live: Live,
	pub layout: Layout,
	/// `secret.key`: the root of every other key.
	key: Key,
	pub instances: Registry,
	pub routes: Routes,
	pub visitors: Limiter,
	/// Each instance's requests in a minute (INST-26).
	pub busy_instances: Limiter<String>,
	pub assets: Assets,
	pub brand: BrandCache,
	pub language: Language,
	pub changes: Changes,
	/// Apps and pages waiting for new posts.
	pub social: crate::social::Streams,
	/// Only while someone works on the frontend (LIVE-10).
	pub reload: Option<Reload>,
	pub jobs: Jobs,
	pub logs: InstanceLogs,
	pub metrics: Metrics,
	warned_about_proxy: AtomicBool,
}

/// What [`App::new`] cannot make itself.
pub struct Parts {
	pub live: Live,
	pub layout: Layout,
	pub key: Key,
	pub instances: Registry,
	pub assets: Assets,
	pub language: Language,
	pub reload: Option<Reload>,
}

impl App {
	pub fn new( parts: Parts ) -> App {
		let encrypt = parts.live.boot().server.encrypt_at_rest;
		crate::models::webhooks::set_enabled( parts.live.boot().webhooks.enabled );
		App {
			live: parts.live,
			layout: parts.layout,
			key: parts.key,
			instances: parts.instances,
			routes: Routes::collect(),
			visitors: Limiter::default(),
			busy_instances: Limiter::default(),
			assets: parts.assets,
			brand: BrandCache::default(),
			language: parts.language,
			changes: Changes::new(),
			social: crate::social::Streams::default(),
			reload: parts.reload,
			jobs: Jobs::new(),
			logs: InstanceLogs::new( encrypt ),
			metrics: Metrics::new(),
			warned_about_proxy: AtomicBool::new( false ),
		}
	}

	/// The configuration in force now. Take it once per piece of work, so an
	/// edit never lands in the middle of it.
	pub fn config( &self ) -> Arc<Config> {
		self.live.current()
	}

	pub fn root_key( &self ) -> &Key {
		&self.key
	}

	/// The address a request reached the server by.
	pub fn base_url( &self , headers: &HeaderMap ) -> String {
		let text = |name| headers.get( name ).and_then( |value| value.to_str().ok() );
		let host = text( "host" ).unwrap_or( "localhost" );
		// Only a proxy can say that the browser used HTTPS.
		let is_https =
			self.config().server.trust_proxy && text( "x-forwarded-proto" ) == Some( "https" );
		format!( "{}://{host}" , if is_https { "https" } else { "http" } )
	}

	/// Says once that a proxy seems to be in front while the settings say
	/// there is none (HTTP-15).
	pub fn warn_about_proxy( &self , request: &Request ) {
		const SENT_BY_PROXIES: [ &str; 3 ] = [ "cf-connecting-ip" , "x-forwarded-for" , "x-real-ip" ];
		let Some( name ) = SENT_BY_PROXIES.iter().find( |name| request.headers.contains_key( **name ) )
		else {
			return;
		};
		if !self.warned_about_proxy.swap( true , Ordering::Relaxed ) {
			self.system_warning( &format!(
				"a request came with {name}, but server.trust_proxy is off: every visitor behind \
                 that proxy shares one address and one rate limit"
			) );
		}
	}

	/// Tells the operator: on the console, and in the control log.
	pub fn system_warning( &self , message: &str ) {
		eprintln!( "[warn] {message}" );
		let mut entry = crate::logs::Entry::system( message );
		entry.level = crate::logs::Level::Warn;
		self.log( &self.instances.control() , entry );
	}

	/// Writes down something the server did itself.
	#[allow( unused_variables )]
	pub fn system_note( &self , message: &str ) {
		self.log( &self.instances.control() , crate::logs::Entry::system( message ) );
	}

	/// The address printed links start with (CFG-18).
	pub fn link_address( &self ) -> Address {
		let config = self.config();
		if crate::config::IN_CONTAINER {
			layout::docker_address( &config )
		} else {
			layout::server_address( &config )
		}
	}

	/// Tells what keeps a setting of its own about an edit to `config.yaml`.
	pub fn config_applied( &self ) {
		let config = self.config();
		crate::models::webhooks::set_enabled( config.webhooks.enabled );
		for log in self.logs.opened() {
			log.logs.set_max_file_bytes( megabytes( config.logs.max_file_mb ) );
		}
	}

	/// Writes to a scope's activity log, unless the log is off.
	pub fn log( &self , scope: &crate::instances::Scope , entry: crate::logs::Entry ) {
		let config = self.config();
		if !config.logs.enabled {
			return;
		}
		match self.logs.of( scope , config.logs.max_file_mb ) {
			Ok( log ) => log.logs.log( entry ),
			Err( err ) => eprintln!( "[logs] {}: {err:#}" , scope.id ),
		}
	}

	/// Counts and logs a request that has its answer.
	#[allow( unused_variables )]
	pub fn finished( &self , c: &Ctx , response: &Response , took: Duration ) {
		let is_stream = matches!( response.body , Body::Stream( _ ) );
		let seconds = ( !is_stream ).then_some( took.as_secs_f64() );
		self.metrics.finish( &c.method , response.status , seconds );
		self.log_request( c , response , took );
	}

	fn log_request( &self , c: &Ctx , response: &Response , took: Duration ) {
		use crate::logs::{ Entry , RequestInfo , clean_referer , clean_target };

		let settings = self.config();
		let settings = &settings.logs;
		if !settings.enabled || !is_logged( &c.method , &c.normal_path , settings.static_assets ) {
			return;
		}
		let target = match c.query_string.as_str() {
			"" => clean_target( &c.path ),
			query => clean_target( &format!( "{}?{query}" , c.path ) ),
		};
		let ms = ( took.as_secs_f64() * 1e6 ).round() / 1e3;
		let actor = c.log_actor();
		if settings.echo {
			let ( method , status , ip , name ) = ( &c.method , response.status , c.ip , &actor.name );
			println!( "[req] {method} {target} {status} {ms}ms {ip} {name}" );
		}
		let bytes_out = match &response.body {
			Body::Bytes( bytes ) => bytes.len() as u64,
			_ => 0,
		};
		let referer = c.headers.get( header::REFERER ).and_then( |value| value.to_str().ok() );
		let mut entry = Entry::request( RequestInfo {
			method: c.method.clone(),
			path: target,
			status: response.status,
			ms,
			bytes_out,
			referer: clean_referer( referer.unwrap_or_default() ),
		} )
		.with_request_id( &c.id )
		.with_actor( actor )
		.with_origin( c.ip.to_string() , c.user_agent() );
		if let Some( failure ) = c.failure.borrow().as_ref() {
			entry.msg = crate::logs::cut( failure , crate::logs::MSG_LIMIT );
		}
		match c.try_scope() {
			Some( scope ) => self.log( &scope , entry ),
			None => self.log( &self.instances.control() , entry ),
		}
	}

	/// Ends every open stream, so none holds the server up (LIVE-5).
	pub fn close_streams( &self ) {
		self.changes.close();
		self.social.close();
		if let Some( reload ) = &self.reload {
			reload.close();
		}
		for log in self.logs.opened() {
			log.watchers.close();
		}
	}

	/// Writes out what is not yet written, and closes the databases.
	pub fn close( &self ) {
		self.logs.close_all();
		self.instances.close();
	}
}

/// LOG-7.
fn is_logged( method: &str , path: &str , static_assets: bool ) -> bool {
	![ "/api/logs/events" , "/api/health" , "/api/ready" , "/metrics" , "/api/live" ].contains( &path )
		&& !path.starts_with( "/api/owner/logs" )
		&& ( static_assets || !crate::http::limits::is_static_asset( method , path ) )
}
