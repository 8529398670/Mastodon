//! One request, as a handler sees it.

use std::cell::{ Cell , Ref , RefCell };
use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::http::{ HeaderMap , HeaderName , HeaderValue , header };
use serde_json::{ Map , Value };

use crate::app::App;
use crate::config::Config;
use crate::db::Store;
use crate::errors::{ Error , Result , invalid };
use crate::instances::{ Overrides , Scope };
use crate::security::{ self , Actor , Caller , guards };

/// The request's body.
pub enum Sent {
	Bytes( Bytes ),
	/// A body too large to hold, read as it arrives.
	Reader( Box<dyn Read + Send> ),
}

pub struct Ctx {
	pub app: Arc<App>,
	/// The request's id: made here, never taken from the caller (HTTP-7).
	pub id: String,
	pub method: String,
	/// The path as it was sent.
	pub path: String,
	/// The path as rules compare it.
	pub normal_path: String,
	pub query_string: String,
	query: Vec<( String , String )>,
	pub ip: IpAddr,
	pub headers: HeaderMap,
	pub actor: RefCell<Option<Actor>>,
	/// The session's credential without its scope, or empty.
	pub credential: String,
	/// The credential names an instance that is being restored.
	pub offline: bool,
	scope: RefCell<Option<Arc<Scope>>>,
	/// The files of a multipart form, by field name.
	pub uploads: RefCell<Vec<( String , super::wire::Upload )>>,
	sent: RefCell<Option<Sent>>,
	outgoing: RefCell<HeaderMap>,
	/// The handler set the session cookie itself.
	cookie_set: Cell<bool>,
	/// The first unexpected failure, for the log.
	pub failure: RefCell<Option<String>>,
}

/// What a [`Ctx`] is made from.
pub struct Request {
	pub id: String,
	pub method: String,
	pub path: String,
	pub query_string: String,
	pub ip: IpAddr,
	pub headers: HeaderMap,
}

impl Ctx {
	pub fn new( app: Arc<App> , request: Request , caller: Caller , sent: Sent ) -> Ctx {
		let query = url::form_urlencoded::parse( request.query_string.as_bytes() );
		Ctx {
			app,
			id: request.id,
			method: request.method,
			normal_path: super::limits::normalise( &request.path ),
			path: request.path,
			query: query.into_owned().collect(),
			query_string: request.query_string,
			ip: request.ip,
			headers: request.headers,
			actor: RefCell::new( caller.actor ),
			credential: caller.credential,
			offline: caller.offline,
			scope: RefCell::new( caller.scope.map( Arc::new ) ),
			uploads: RefCell::default(),
			sent: RefCell::new( Some( sent ) ),
			outgoing: RefCell::default(),
			cookie_set: Cell::new( false ),
			failure: RefCell::default(),
		}
	}

	pub fn config( &self ) -> Arc<Config> {
		self.app.config()
	}

	/// The account behind the request. A route that is not PUBLIC has one.
	pub fn actor( &self ) -> Result<Ref<'_ , Actor>> {
		Ref::filter_map( self.actor.borrow() , Option::as_ref )
			.map_err( |_| guards::not_authenticated().into() )
	}

	/// The account's id.
	pub fn user_id( &self ) -> Result<u64> {
		Ok( self.actor()?.user.id )
	}

	/// The scope the request's credential named. There is no other way to a
	/// database, and none to fall back to (INST-7).
	pub fn scope( &self ) -> Result<Arc<Scope>> {
		self.try_scope().ok_or_else( || {
			anyhow::anyhow!( "{} {} is bound to no database" , self.method , self.normal_path )
		} )
	}

	pub fn try_scope( &self ) -> Option<Arc<Scope>> {
		self.scope.borrow().clone()
	}

	pub fn store( &self ) -> Result<Arc<Store>> {
		Ok( self.scope()?.store.clone() )
	}

	/// Binds the scope a credential in the body named: signing in, joining.
	pub fn bind( &self , scope: Scope ) -> Arc<Scope> {
		let scope = Arc::new( scope );
		*self.scope.borrow_mut() = Some( scope.clone() );
		scope
	}

	pub fn in_control( &self ) -> bool {
		self.scope.borrow().as_ref().is_some_and( |scope| scope.is_control() )
	}

	pub fn overrides( &self ) -> Overrides {
		self.scope.borrow().as_ref().map( |scope| scope.instance.auth_overrides ).unwrap_or_default()
	}

	/// Asks again who the caller is: an earlier item of a bulk request may
	/// have changed it.
	pub fn reload( &self ) -> Result<()> {
		let caller = security::identify( &self.app , &self.headers )?;
		*self.actor.borrow_mut() = caller.actor;
		Ok( () )
	}

	pub fn header( &self , name: &str ) -> Option<&str> {
		self.headers.get( name ).and_then( |value| value.to_str().ok() )
	}

	pub fn user_agent( &self ) -> &str {
		self.header( "user-agent" ).unwrap_or_default()
	}

	/// A query parameter. Of several with the name, the first counts.
	pub fn query( &self , name: &str ) -> Option<&str> {
		self.query.iter().find( |( own , _ )| own == name ).map( |( _ , value )| value.as_str() )
	}

	/// The address this request reached the server by, without a slash at the
	/// end: what a link in a reply starts with.
	pub fn base_url( &self ) -> String {
		self.app.base_url( &self.headers )
	}

	/// The name the request reached the server by, as an instance's address is
	/// written.
	pub fn host( &self ) -> String {
		host_name( self.header( "host" ).unwrap_or_default() )
	}

	/// The body, once.
	pub fn take_body( &self ) -> Sent {
		self.sent.borrow_mut().take().unwrap_or( Sent::Bytes( Bytes::new() ) )
	}

	/// The body's bytes, for a route that takes them raw.
	pub fn body_bytes( &self ) -> Result<Bytes> {
		match self.take_body() {
			Sent::Bytes( bytes ) => Ok( bytes ),
			Sent::Reader( _ ) => Err( anyhow::anyhow!( "this route reads its body as a stream" ) ),
		}
	}

	/// The body as a JSON object. An empty one has no fields.
	pub fn json_body( &self ) -> Result<Map<String , Value>> {
		let bytes = self.body_bytes()?;
		if bytes.iter().all( u8::is_ascii_whitespace ) {
			return Ok( Map::new() );
		}
		match serde_json::from_slice( &bytes ) {
			Ok( Value::Object( values ) ) => Ok( values ),
			_ => Err( invalid( "malformed request body" ).into() ),
		}
	}

	/// Adds a header to the reply.
	pub fn set_header( &self , name: HeaderName , value: &str ) {
		if let Ok( value ) = HeaderValue::from_str( value ) {
			self.outgoing.borrow_mut().insert( name , value );
		}
	}

	pub fn add_cookie( &self , cookie: &str ) {
		if let Ok( value ) = HeaderValue::from_str( cookie ) {
			self.outgoing.borrow_mut().append( header::SET_COOKIE , value );
		}
	}

	/// Gives this browser a session: `whole` is its credential with the
	/// scope. Empty signs it out.
	pub fn set_session_cookie( &self , whole: &str ) {
		self.add_cookie( &security::session_cookie( &self.app , whole ) );
		self.cookie_set.set( true );
	}

	pub fn session_cookie_set( &self ) -> bool {
		self.cookie_set.get()
	}

	/// The headers the handler added.
	pub fn take_headers( &self ) -> HeaderMap {
		std::mem::take( &mut self.outgoing.borrow_mut() )
	}

	/// The caller, as the activity log names them.
	pub fn log_actor( &self ) -> crate::logs::Actor {
		use crate::logs::Actor;

		let actor = self.actor.borrow();
		let Some( actor ) = actor.as_ref() else { return Actor::anonymous() };
		let key = actor.key();
		Actor {
			user_id: actor.user.id,
			name: actor.user.display_name.clone(),
			role: actor.role.to_string(),
			method: match &actor.via {
				security::Via::Session( _ ) => "session",
				security::Via::Key( _ ) => "api_key",
				security::Via::OAuth( _ ) => "app",
			}
			.into(),
			key_id: match &actor.via {
				security::Via::OAuth( token ) => token.id.clone(),
				_ => key.map( |key| key.id.clone() ).unwrap_or_default(),
			},
			key_name: match &actor.via {
				security::Via::OAuth( token ) => token.app_name.clone(),
				_ => key.map( |key| key.name.clone() ).unwrap_or_default(),
			},
		}
	}

	/// Writes down something an account did, with ids and names only (LOG-6).
	pub fn audit( &self , kind: crate::logs::Kind , message: &str , detail: Value ) {
		use crate::logs::{ Entry , Level };

		let entry = Entry::new( kind , Level::Info , message )
			.with_request_id( &self.id )
			.with_actor( self.log_actor() )
			.with_origin( self.ip.to_string() , self.user_agent() )
			.with_detail( detail );
		if let Some( scope ) = self.try_scope() {
			self.app.log( &scope , entry );
		}
	}

	/// Keeps an unexpected failure for the log. The caller is told only the
	/// request's id.
	pub fn report( &self , err: &Error ) {
		let detail = format!( "{err:#}" );
		eprintln!( "[error] {} {} {}: {detail}" , self.id , self.method , self.normal_path );
		self.failure.borrow_mut().get_or_insert( detail );
	}
}

/// `A.example.:443` is `a.example`. Another port stays.
fn host_name( sent: &str ) -> String {
	let sent = sent.trim().to_ascii_lowercase();
	let ( name , port ) = match sent.rsplit_once( ':' ) {
		Some( ( name , port ) ) if !port.contains( ']' ) => ( name , port ),
		_ => ( sent.as_str() , "" ),
	};
	let name = name.strip_suffix( '.' ).unwrap_or( name );
	if matches!( port , "" | "80" | "443" ) { name.to_string() } else { format!( "{name}:{port}" ) }
}

#[cfg( test )]
mod tests {
	use super::host_name;

	#[test]
	fn one_host_has_one_name() {
		for sent in [ "a.example" , "A.Example" , "a.example:443" , "a.example.:80" , " a.example. " ] {
			assert_eq!( host_name( sent ) , "a.example" , "{sent}" );
		}
		assert_eq!( host_name( "a.localhost:29735" ) , "a.localhost:29735" );
		assert_eq!( host_name( "[::1]" ) , "[::1]" );
		assert_eq!( host_name( "" ) , "" );
	}
}
