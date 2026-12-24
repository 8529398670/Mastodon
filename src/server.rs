//! Starting the server, and stopping it without losing anything (JOB-9).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::extract::{ ConnectInfo , Request };

use crate::app::{ App , Parts };
use crate::assets::{ Assets , check_static_dir };
use crate::config::{ self , Layout , layout , live };
use crate::control;
use crate::db::{ CONTROL_MIGRATIONS , Options , Store };
use crate::errors::Result;
use crate::instances::Registry;
use crate::language::Language;
use crate::live::reload::{ self , Reload };
use crate::models::{ login_tokens , owner };
use crate::{ app_info , banner };

/// How long requests may take to finish once the server is told to stop.
const DRAIN: Duration = Duration::from_secs( 10 );

/// Runs the server until it is told to stop.
pub fn run() -> Result<()> {
	let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
	let result = runtime.block_on( serve() );
	// A job still running does not keep the process alive.
	runtime.shutdown_timeout( Duration::from_secs( 1 ) );
	result
}

async fn serve() -> Result<()> {
	let is_first_start = !layout::locate().exists;
	let started = config::start( crate::rotate::finish )?;
	let boot = started.live.boot().clone();
	let ( server , key ) = ( &boot.server , started.key );

	let app_dir = started.layout.app_dir.clone();
	let config_dir = started.location.folder();
	check_static_dir( &started.layout.static_dir , &[ &app_dir , &config_dir ] )
		.map_err( |problem| anyhow::anyhow!( problem ) )?;
	let on_disk = started.layout.static_on_disk().then_some( started.layout.static_dir.as_path() );
	let options = Options {
		root: key.clone(),
		encrypt: server.encrypt_at_rest,
		migrations: CONTROL_MIGRATIONS,
	};
	let path = started.layout.control_database();
	let control = Store::open( &path , &options ).with_context( || format!( "{}" , path.display() ) )?;
	let control = Arc::new( control );
	let max_open = usize::try_from( boot.instances.max_open ).unwrap_or( 1 );
	let instances =
		Registry::load( control.clone() , &app_dir , key.clone() , server.encrypt_at_rest , max_open )?;
	let watches =
		reload::enabled( &server.live_reload , &app_info::build().version , on_disk.is_some() );
	let app = Arc::new( App::new( Parts {
		assets: Assets::new( on_disk ),
		language: Language::load( std::slice::from_ref( &started.layout.language_file ) )?,
		reload: watches.then( || Reload::start( on_disk.map( |path| path.to_path_buf() ) ) ),
		live: started.live,
		layout: started.layout,
		key,
		instances,
	} ) );

	let address = SocketAddr::new(
		server.host.parse().with_context( || format!( "server.host \"{}\"" , server.host ) )?,
		u16::try_from( server.port ).context( "server.port" )?,
	);
	let listener = tokio::net::TcpListener::bind( address )
		.await
		.with_context( || format!( "listening on {address}" ) )?;
	describe( &app , address , is_first_start );
	first_run( &control , &app )?;
	app.system_note( "server started" );
	let control = open_control( &app ).await?;
	let config_watch = tokio::spawn( watch_config( app.clone() ) );
	crate::jobs::start( &app );

	let ( stop , mut stopping ) = tokio::sync::watch::channel( false );
	let answers = {
		let app = app.clone();
		axum::Router::new().fallback(
			move |ConnectInfo( peer ): ConnectInfo<SocketAddr> , request: Request| {
				crate::http::handle( app.clone() , peer , request )
			},
		)
	};
	let service = answers.into_make_service_with_connect_info::<SocketAddr>();
	let mut serving = tokio::spawn(
		axum::serve( listener , service )
			.with_graceful_shutdown( async move {
				let _ = stopping.changed().await;
			} )
			.into_future(),
	);
	tokio::select! {
		ended = &mut serving => ended??,
		() = told_to_stop() => {
			println!( "[shutdown] draining connections..." );
			if let Some( control ) = &control {
				control.close().await;
			}
			let _ = stop.send( true );
			app.close_streams();
			let _ = tokio::time::timeout( DRAIN , &mut serving ).await;
			serving.abort();
		}
	}
	config_watch.abort();
	if let Some( control ) = &control {
		control.close().await;
	}
	crate::jobs::stop( &app ).await;
	app.system_note( "server stopped" );
	app.close();
	Ok( () )
}

/// Opens the control socket once the databases are open (CLI-15).
async fn open_control( app: &Arc<App> ) -> Result<Option<control::Control>> {
	let handler: control::Handler = {
		let app = app.clone();
		Arc::new( move |request| crate::manage::served::answer( &app , &request ) )
	};
	control::start( &app.layout , app.config().server.control_socket , handler ).await
}

/// Waits for Ctrl-C, or for the stop signal a container or service gets.
fn told_to_stop() -> impl Future<Output = ()> {
	async {
		#[cfg( unix )]
		{
			use tokio::signal::unix::{ SignalKind , signal };
			if let Ok( mut terminate ) = signal( SignalKind::terminate() ) {
				tokio::select! {
					_ = terminate.recv() => return,
					_ = tokio::signal::ctrl_c() => return,
				}
			}
		}
		let _ = tokio::signal::ctrl_c().await;
	}
}

/// Applies edits to `config.yaml` while the server runs (CFG-19).
async fn watch_config( app: Arc<App> ) {
	loop {
		tokio::time::sleep( Duration::from_secs( live::CHECK_EVERY_SECONDS ) ).await;
		let looking = app.clone();
		let Ok( reports ) = tokio::task::spawn_blocking( move || looking.live.check() ).await else {
			continue;
		};
		for report in reports {
			match report.level {
				live::Level::Warn => app.system_warning( &format!( "[config] {}" , report.message ) ),
				live::Level::Info => {
					println!( "[config] {}" , report.message );
					app.system_note( &report.message );
				}
			}
		}
		app.config_applied();
	}
}

fn describe( app: &App , listening: SocketAddr , is_first_start: bool ) {
	let config = app.config();
	let url = app.link_address();
	let location = app.live.location();
	println!(
		"[start] {} {} listening on {listening} (secure cookies: {})",
		config.app.name,
		app_info::build().version,
		config.server.secure_cookies
	);
	println!( "[url]    {}  (from {})" , url.url , url.source );
	let created = if is_first_start { "created; " } else { "" };
	let file = location.config_file.display();
	println!( "[config] {file} ({created}edits apply while the server runs)" );
	println!( "[secret] {}" , location.secret_file.display() );
	for warning in config::secret::permission_warnings( location ) {
		app.system_warning( &warning );
	}
	let Layout { app_dir , static_dir , .. } = &app.layout;
	println!( "[state]  {}" , app_dir.display() );
	match app.assets.disk_root() {
		Some( _ ) => println!( "[assets] {}" , static_dir.display() ),
		None => println!( "[assets] built into the program" ),
	}
}

/// Makes sure there is an owner and an instance: on a fresh server that is the
/// first admin, whose one link is printed, and "Default" (AUTH-20).
fn first_run( control: &Store , app: &App ) -> Result<()> {
	control.write( owner::ensure_owner )?;
	crate::instances::operations::ensure_one( &app.instances )?;
	let ttl = app.config().auth.login_token_ttl_seconds;
	let Some( first ) = owner::first_run( control , "Owner" , ttl )? else { return Ok( () ) };
	let Some( link ) = control.read( |tx| login_tokens::live_for_user( tx , first.user.id ) )? else {
		return Ok( () );
	};
	let label = format!( "first-run owner \"{}\"" , first.user.display_name );
	let credential = format!( "{}.{}" , crate::instances::CONTROL , first.credential );
	banner::login_link( &app.link_address() , &label , &credential , &link );
	Ok( () )
}
