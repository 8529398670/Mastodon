//! What every request goes through, in this order (HTTP-5). It is one
//! function, read from top to bottom, not a stack of layers.

use std::net::SocketAddr;
use std::panic::{ AssertUnwindSafe , catch_unwind };
use std::sync::Arc;
use std::time::{ Duration , Instant };

use axum::body::{ Body as AxumBody , Bytes };
use axum::http::{ HeaderName , header };
use http_body_util::{ BodyExt , Limited };
use tokio_stream::StreamExt;
use tokio_util::io::{ StreamReader , SyncIoBridge };

use super::limits::{ Budget , Network , budget_key , budget_of , client_address , normalise };
use super::response::Response;
use super::route::{ Found , answer , failed };
use super::{ Ctx , Request , Sent , headers };
use crate::app::App;
use crate::errors::{ Error , Refusal , Result , code , not_found , refuse };
use crate::models::sessions;
use crate::security::{ self , Caller , guards };
use crate::{ app_info , encryption , pages };

const REQUEST_ID: HeaderName = HeaderName::from_static( "x-request-id" );
const APP_VERSION: HeaderName = HeaderName::from_static( "x-app-version" );

/// Answers one request.
pub async fn handle(
	app: Arc<App>,
	peer: SocketAddr,
	request: axum::extract::Request,
) -> axum::response::Response {
	let started = Instant::now();
	let ( mut parts , body ) = request.into_parts();
	let upgrade = super::wire::socket_of( &mut parts ).await;
	let config = app.config();
	let trusted: Vec<Network> = if config.server.trust_proxy {
		config.server.trusted_proxies.iter().filter_map( |text| Network::parse( text ) ).collect()
	} else {
		Vec::new()
	};
	let forwarded =
		parts.headers.get( &config.server.proxy_header ).and_then( |value| value.to_str().ok() );
	let mut request = Request {
		id: hex::encode( encryption::random_bytes::<8>() ),
		method: parts.method.to_string(),
		path: parts.uri.path().to_string(),
		query_string: parts.uri.query().unwrap_or_default().to_string(),
		ip: client_address( peer.ip() , &trusted , forwarded ),
		headers: parts.headers,
	};
	if !config.server.trust_proxy {
		app.warn_about_proxy( &request );
	}
	super::wire::lift_stream_token( &mut request );
	// HTTP/2 and absolute-form requests carry the host in the address.
	if !request.headers.contains_key( header::HOST )
		&& let Some( host ) = parts.uri.host().and_then( |host| host.parse().ok() )
	{
		request.headers.insert( header::HOST , host );
	}

	let _turn = super::wire::upload_turn( &normalise( &request.path ) ).await;
	let early = match rate_limit( &app , &request ) {
		Err( refusal ) => Err( refusal ),
		Ok( () ) => read_body( &app , &request , body ).await,
	};
	let work = move || {
		let refused = early.as_ref().err().cloned();
		let sent = early.unwrap_or_else( |_| Sent::Bytes( Bytes::new() ) );
		run( app , request , sent , refused , started )
	};
	match tokio::task::spawn_blocking( work ).await {
		Ok( response ) => super::wire::open_socket( upgrade , response ),
		// Only a panic in the pipeline itself comes here.
		Err( _ ) => Response::new( 500 ).into_axum(),
	}
}

fn rate_limit( app: &App , request: &Request ) -> Result<() , Refusal> {
	let path = normalise( &request.path );
	let Some( budget ) = budget_of( &request.method , &path ) else { return Ok( () ) };
	let server = &app.config().server;
	let max = match budget {
		Budget::General => server.rate_limit_max,
		Budget::Client => server.rate_limit_client_max,
		Budget::Federation => server.rate_limit_federation_max,
		Budget::SignIn => server.rate_limit_signin_max,
		Budget::Upload => server.rate_limit_upload_max,
		// No path has this budget: the search route counts it.
		Budget::Search => return Ok( () ),
	};
	let window = Duration::from_secs( server.rate_limit_window_seconds.max( 0 ) as u64 );
	let key = budget_key( request.ip );
	app.visitors.take( ( budget , key.clone() ) , max , window ).map_err( |over| {
		if over.first {
			app.system_warning( &format!(
				"rate limit reached: {} budget used up for {key} ({} {path})",
				budget.as_str(),
				request.method
			) );
		}
		too_many( over.retry_after )
	} )
}

pub fn too_many( retry_after: u64 ) -> Refusal {
	refuse( 429 , "too many requests" ).code( code::RATE_LIMITED ).retry_after( retry_after )
}

/// Reads the body whole, up to the limit (HTTP-6). A route that says so gets it
/// as a stream instead, under a limit of its own.
async fn read_body( app: &App , request: &Request , body: AxumBody ) -> Result<Sent , Refusal> {
	if let Found::Route( found ) = app.routes.find( &request.method , &request.path )
		&& found.route.doc.op.stream_body
	{
		let stream = body
			.into_data_stream()
			.map( |piece| piece.map_err( |err| std::io::Error::other( err.to_string() ) ) );
		return Ok( Sent::Reader( Box::new( SyncIoBridge::new( StreamReader::new( Box::pin( stream ) ) ) ) ) );
	}
	let max = super::wire::body_limit( &app.config() , &normalise( &request.path ) );
	match Limited::new( body , max ).collect().await {
		Ok( whole ) => Ok( Sent::Bytes( whole.to_bytes() ) ),
		Err( err ) if err.is::<http_body_util::LengthLimitError>() => {
			Err( refuse( 413 , "request body too large" ) )
		}
		Err( _ ) => Err( refuse( 400 , "bad request" ) ),
	}
}

fn run(
	app: Arc<App>,
	request: Request,
	sent: Sent,
	refused: Option<Refusal>,
	started: Instant,
) -> Response {
	// A refused request is not worth a look at the database.
	let caller = match refused {
		Some( _ ) => Ok( Caller::default() ),
		None => security::identify( &app , &request.headers ),
	};
	let ( caller , trouble ) = match caller {
		Ok( caller ) => ( caller , refused.map( Error::from ) ),
		Err( err ) => ( Caller::default() , Some( err ) ),
	};
	let c = Ctx::new( app.clone() , request , caller , sent );
	let _in_flight = app.metrics.begin();
	let result = match trouble {
		Some( err ) => Err( err ),
		None => catch_unwind( AssertUnwindSafe( || respond( &c ) ) )
			.unwrap_or_else( |panic| Err( Error::msg( panic_text( &*panic ) ) ) ),
	};
	let mut response = result.unwrap_or_else( |err| refusal_page( &c , &err ) );
	// Vary may be named by both: the rest is set once.
	for ( name , value ) in &c.take_headers() {
		if name == header::SET_COOKIE {
			response.headers.append( name , value.clone() );
		} else {
			response.headers.insert( name , value.clone() );
		}
	}
	renew_session( &c , &mut response );
	if headers::is_shareable( &response.headers ) {
		response.headers.remove( header::SET_COOKIE );
	}
	super::wire::share( &c , &mut response );
	headers::complete( &mut response.headers , c.config().server.secure_cookies );
	response = response.header( REQUEST_ID , &c.id );
	if c.normal_path.starts_with( "/api/" ) {
		response = response.header( APP_VERSION , &app_info::build().version );
	}
	c.app.finished( &c , &response , started.elapsed() );
	response
}

/// The part of the chain that decides: may this request go on, and to what.
fn respond( c: &Ctx ) -> Result<Response> {
	let path = c.normal_path.as_str();
	let is_api = path == "/api" || path.starts_with( "/api/" ) || path == "/mcp";
	if let Some( answer ) = super::wire::prepare( c )? {
		return Ok( answer );
	}
	if c.offline && is_api {
		return Err( crate::instances::offline().into() );
	}
	if let Some( scope ) = c.try_scope().filter( |scope| !scope.is_control() ) {
		let config = c.config();
		let own = scope.instance.limits.requests_per_minute;
		let max = if own > 0 { own } else { config.instances.default_requests_per_minute };
		c.app
			.busy_instances
			.take( scope.id.clone() , max , Duration::from_secs( 60 ) )
			.map_err( |over| too_many( over.retry_after ) )?;
	}
	if c.in_control() && !guards::control_may_call( path ) {
		return Err( not_found( "not found" ).into() );
	}
	crate::maintenance::check( c )?;
	if let Some( actor ) = c.actor.borrow().as_ref() {
		guards::view_only( actor , &c.method , path )?;
	}
	match c.app.routes.find( &c.method , &c.path ) {
		Found::Route( found ) => answer( c , &found ),
		Found::OtherMethod => Err( refuse( 405 , "method not allowed" ).into() ),
		Found::Nothing => pages::serve( c ),
	}
}

/// A person gets a page, a program gets JSON (HTTP-19).
fn refusal_page( c: &Ctx , err: &Error ) -> Response {
	let response = failed( c , err );
	if !loads_a_page( &c.method , &c.normal_path , c.header( "accept" ) ) {
		return response;
	}
	let mut page = pages::error( c , response.status );
	if let Some( wait ) = response.headers.get( header::RETRY_AFTER ) {
		page.headers.insert( header::RETRY_AFTER , wait.clone() );
	}
	page
}

/// Slides the session's expiry on (AUTH-9), unless a shared cache may keep the
/// reply, or the handler has just set or cleared the cookie.
fn renew_session( c: &Ctx , response: &mut Response ) {
	if c.credential.is_empty() || c.session_cookie_set() || headers::is_shareable( &response.headers )
	{
		return;
	}
	let Some( scope ) = c.try_scope() else { return };
	let actor = c.actor.borrow();
	let Some( session ) = actor.as_ref().and_then( |actor| actor.session() ) else { return };
	if !sessions::needs_renewal( session ) {
		return;
	}
	let policy = security::policy( &c.config() );
	let renewed = scope.store.write( |tx| sessions::renew( tx , &policy , &session.id ) );
	match renewed {
		Ok( Some( _ ) ) => {
			let whole = format!( "{}.{}" , scope.id , c.credential );
			if let Ok( cookie ) = security::session_cookie( &c.app , &whole ).parse() {
				response.headers.append( header::SET_COOKIE , cookie );
			}
		}
		Ok( None ) => {}
		Err( err ) => c.report( &err ),
	}
}

fn panic_text( panic: &( dyn std::any::Any + Send ) ) -> String {
	let text = panic
		.downcast_ref::<&str>()
		.map( |text| text.to_string() )
		.or_else( || panic.downcast_ref::<String>().cloned() )
		.unwrap_or_default();
	format!( "panic: {text}" )
}

/// Whether a browser is loading a page, and so gets one as its error (HTTP-19).
fn loads_a_page( method: &str , path: &str , accept: Option<&str> ) -> bool {
	matches!( method , "GET" | "HEAD" )
		&& ![ "/api" , "/mcp" , "/metrics" ].contains( &path )
		&& !path.starts_with( "/api/" )
		&& accept.is_some_and( |accept| accept.contains( "text/html" ) )
}

#[cfg( test )]
mod tests {
	use super::loads_a_page;

	#[test]
	fn only_a_browser_loading_a_page_gets_an_error_page() {
		let html = Some( "text/html,*/*;q=0.8" );
		assert!( loads_a_page( "GET" , "/nowhere" , html ) );
		assert!( loads_a_page( "HEAD" , "/apiary" , html ) );
		assert!( !loads_a_page( "POST" , "/nowhere" , html ) );
		assert!( !loads_a_page( "GET" , "/nowhere" , Some( "*/*" ) ) );
		assert!( !loads_a_page( "GET" , "/nowhere" , None ) );
		for path in [ "/api" , "/api/me" , "/mcp" , "/metrics" ] {
			assert!( !loads_a_page( "GET" , path , html ) , "{path}" );
		}
	}
}
