//! Routes whose shapes belong to another protocol: the API that Mastodon apps
//! use, OAuth, and what servers of the fediverse say to each other.
//!
//! They are declared with `#[route(..., wire = "mastodon")]` like any other,
//! and differ in what their protocol fixes: a body may be a form, a field
//! nobody knows is ignored, other sites may call them, and they are described
//! by that protocol's documents rather than by `config/api.json`.

use std::sync::{ Arc , LazyLock };

use axum::body::Bytes;
use axum::extract::FromRequestParts;
use axum::extract::ws::WebSocketUpgrade;
use axum::http::{ HeaderName , HeaderValue , header };
use serde_json::{ Map , Value };
use tokio::sync::{ OwnedSemaphorePermit , Semaphore };

use super::route::{ Match , Reply , Values };
use super::{ Body , Ctx , Request , Response };
use crate::app::App;
use crate::apidoc::Access;
use crate::config::Config;
use crate::errors::{ Refusal , Result , code , forbidden , not_found , refuse };
use crate::features;
use crate::instances::Scope;
use crate::security::{ Via , guards };

/// Who a path is for.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Family {
	/// An app someone signed in to.
	Client,
	/// Another server.
	Federation,
}

/// Which protocol a path belongs to, if to one of these. `path` is normalised.
pub fn family( path: &str ) -> Option<Family> {
	const CLIENT: &[ &str ] = &[ "/api/v1/" , "/api/v2/" , "/oauth/" , "/media/" ];
	const FEDERATION: &[ &str ] = &[ "/.well-known/" , "/nodeinfo/" , "/users/" , "/actor/" ];
	let within = |folders: &[ &str ]| folders.iter().any( |folder| path.starts_with( folder ) );
	if within( CLIENT ) || path == "/.well-known/oauth-authorization-server" {
		Some( Family::Client )
	} else if within( FEDERATION ) || path == "/inbox" || path == "/actor" {
		Some( Family::Federation )
	} else {
		None
	}
}

/// Whether the body is a picture or a video.
fn is_upload( path: &str ) -> bool {
	matches!( path , "/api/v1/media" | "/api/v2/media" | "/api/v1/accounts/update_credentials" )
}

pub fn body_limit( config: &Config , path: &str ) -> usize {
	const ENVELOPE: i64 = 64 * 1024;
	let most = if is_upload( path ) {
		config.social.max_image_bytes.max( config.social.max_video_bytes ) + ENVELOPE
	} else {
		config.server.body_limit_bytes
	};
	usize::try_from( most ).unwrap_or( 0 )
}

/// Uploads are held in memory while they are checked, so only a few run at a
/// time. Everything else has its turn at once.
pub async fn upload_turn( path: &str ) -> Option<OwnedSemaphorePermit> {
	static TURNS: LazyLock<Arc<Semaphore>> = LazyLock::new( || Arc::new( Semaphore::new( 3 ) ) );
	if is_upload( path ) { TURNS.clone().acquire_owned().await.ok() } else { None }
}

/// The instance that apps and other servers reach by an address: they name
/// none. It is the one the owner gave that address, else the home instance.
pub fn instance_at( app: &App , host: &str ) -> Result<Option<Scope>> {
	match app.instances.at_address( host ) {
		Some( row ) => app.instances.enter( &row.iid ),
		None => home( app ),
	}
}

/// The instance of every address that is no instance's own. It comes from the
/// settings alone, never from the request.
pub fn home( app: &App ) -> Result<Option<Scope>> {
	let wanted = &app.config().social.home_instance;
	if !wanted.is_empty() {
		return app.instances.enter( wanted );
	}
	match app.instances.active().as_slice() {
		[ only ] => app.instances.enter( &only.iid ),
		_ => Ok( None ),
	}
}

/// Before anything looks at the path: answers a preflight, keeps an app's
/// token to the app API and to its instance's address, and binds the address's
/// instance where no credential names one.
pub fn prepare( c: &Ctx ) -> Result<Option<Response>> {
	let family = family( &c.normal_path );
	let by_app =
		c.actor.borrow().as_ref().is_some_and( |actor| matches!( actor.via , Via::OAuth( _ ) ) );
	if by_app && family != Some( Family::Client ) {
		return Err( guards::not_authenticated().into() );
	}
	match family {
		None => return Ok( None ),
		Some( Family::Federation ) => {
			if c.config().federation.mode == "off" {
				return Err( not_found( "not found" ).into() );
			}
			// Who a browser is signed in as means nothing here.
			*c.actor.borrow_mut() = None;
			let own = instance_at( &c.app , &c.host() )?.ok_or_else( || not_found( "not found" ) )?;
			c.bind( own );
		}
		Some( Family::Client ) => {
			if c.method == "OPTIONS" {
				return Ok( Some( Response::new( 204 ) ) );
			}
			let owner = c.app.instances.at_address( &c.host() );
			let is_elsewhere = c
				.try_scope()
				.is_some_and( |scope| owner.as_ref().is_some_and( |row| row.iid != scope.id ) );
			if by_app && is_elsewhere {
				return Err( token_invalid().into() );
			}
			// Signing an app in is about the address it was given, whichever
			// instance this browser is signed in to.
			let is_sign_in = c.normal_path.starts_with( "/oauth/" );
			if ( c.try_scope().is_none() || ( is_sign_in && is_elsewhere ) )
				&& let Some( own ) = instance_at( &c.app , &c.host() )?
			{
				*c.actor.borrow_mut() = None;
				c.bind( own );
			}
			if c.try_scope().is_none() {
				return Err( not_found( "this server has no social instance yet" ).into() );
			}
		}
	}
	Ok( None )
}

/// Lets a web app on another site read the reply. No cookie ever travels with
/// such a request, so it can only use a token it was given.
pub fn share( c: &Ctx , response: &mut Response ) {
	let path = c.normal_path.as_str();
	if family( path ).is_none() || path == "/oauth/authorize" {
		return;
	}
	const HEADERS: &[ ( &str , &str ) ] = &[
		( "access-control-allow-origin" , "*" ),
		( "access-control-allow-methods" , "GET, POST, PUT, PATCH, DELETE, OPTIONS" ),
		( "access-control-allow-headers" , "Authorization, Content-Type, Idempotency-Key" ),
		( "access-control-expose-headers" , "Link" ),
		( "access-control-max-age" , "86400" ),
		( "cross-origin-resource-policy" , "cross-origin" ),
	];
	for ( name , value ) in HEADERS {
		response.headers.insert( HeaderName::from_static( name ) , HeaderValue::from_static( value ) );
	}
}

/// A stream is opened by a browser API that cannot set `Authorization`, so its
/// token comes in the query or as the WebSocket protocol. It is the only
/// request where that is believed. The activity log hides both.
pub fn lift_stream_token( request: &mut Request ) {
	let path = super::limits::normalise( &request.path );
	if !( path == "/api/v1/streaming" || path.starts_with( "/api/v1/streaming/" ) )
		|| request.headers.contains_key( header::AUTHORIZATION )
	{
		return;
	}
	let in_query = url::form_urlencoded::parse( request.query_string.as_bytes() )
		.find( |( name , _ )| name == "access_token" )
		.map( |( _ , value )| value.into_owned() );
	let token = in_query.or_else( || {
		let sent = request.headers.get( header::SEC_WEBSOCKET_PROTOCOL )?;
		Some( sent.to_str().ok()?.trim().to_string() )
	} );
	if let Some( value ) = token
		.filter( |token| !token.is_empty() )
		.and_then( |token| HeaderValue::from_str( &format!( "Bearer {token}" ) ).ok() )
	{
		request.headers.insert( header::AUTHORIZATION , value );
	}
}

/// The start of a WebSocket, if a request to the streams is one.
pub async fn socket_of( parts: &mut axum::http::request::Parts ) -> Option<WebSocketUpgrade> {
	if super::limits::normalise( parts.uri.path() ) != "/api/v1/streaming" {
		return None;
	}
	let sent = parts.headers.get( header::SEC_WEBSOCKET_PROTOCOL );
	let protocol = sent.and_then( |value| value.to_str().ok() ).map( ToString::to_string );
	let upgrade = WebSocketUpgrade::from_request_parts( parts , &() ).await.ok()?;
	let upgrade = upgrade.max_message_size( 16 * 1024 ).max_frame_size( 16 * 1024 );
	// The app sent its token there and hangs up unless it comes back.
	Some( match protocol {
		Some( protocol ) => upgrade.protocols( [ protocol ] ),
		None => upgrade,
	} )
}

/// Sends the reply, or switches to the socket it is about.
pub fn open_socket(
	upgrade: Option<WebSocketUpgrade>,
	response: Response,
) -> axum::response::Response {
	match ( response.body , upgrade ) {
		( Body::Socket( talk ) , Some( upgrade ) ) => upgrade.on_upgrade( talk ),
		( Body::Socket( _ ) , None ) => Response::new( 400 ).into_axum(),
		( body , _ ) => Response { status: response.status , headers: response.headers , body }.into_axum(),
	}
}

/// Answers a declared route of another protocol.
pub fn answer( c: &Ctx , found: &Match , protocol: &str ) -> Result<Response> {
	let op = &found.route.doc.op;
	if let Some( feature ) = op.feature {
		features::require( c , feature )?;
	}
	admit( c , op.access , op.scope )?;
	found.route.guards.iter().try_for_each( |guard| guard( c ) )?;
	let mut values = Map::new();
	for ( name , value ) in url::form_urlencoded::parse( c.query_string.as_bytes() ) {
		insert( &mut values , &name , Value::String( value.into_owned() ) );
	}
	// An activity's bytes are what its signature covers: its handler reads them.
	if protocol != "activitypub" && !op.reads() {
		read_body( c , &mut values )?;
	}
	let sent = values.remove( "csrf_token" );
	if !op.reads() && op.access != Access::Public {
		let in_body = sent.as_ref().and_then( Value::as_str );
		let sent = c.header( "x-csrf-token" ).or( in_body ).unwrap_or_default();
		guards::csrf( c , sent )?;
	}
	for ( name , value ) in &found.parameters {
		values.insert( name.clone() , Value::String( value.clone() ) );
	}
	Ok( match ( found.route.run )( c , values , false )? {
		Reply::Written( response ) => response,
		Reply::Value( value ) => Response::json( op.status , &value ),
	} )
}

fn admit( c: &Ctx , access: Access , scope: Option<&str> ) -> Result<() , Refusal> {
	let actor = c.actor.borrow();
	let Some( actor ) = actor.as_ref() else {
		return if access == Access::Public { Ok( () ) } else { Err( token_invalid() ) };
	};
	if actor.user.is_service() && access != Access::Public {
		return Err( forbidden( code::SERVICE_ACCOUNT , "a service account has no profile" ) );
	}
	if access == Access::SessionOnly && actor.session().is_none() {
		return Err( guards::session_only() );
	}
	if let ( Via::OAuth( token ) , Some( scope ) ) = ( &actor.via , scope )
		&& !token.allows( scope )
	{
		return Err( forbidden(
			code::FORBIDDEN,
			"This action is outside the authorized scopes",
		) );
	}
	Ok( () )
}

pub fn token_invalid() -> Refusal {
	refuse( 401 , "The access token is invalid" ).code( code::NOT_AUTHENTICATED )
}

/// What a wire handler may answer with.
pub trait Answer {
	fn reply( self ) -> Reply;
}

impl Answer for Value {
	fn reply( self ) -> Reply {
		Reply::Value( self )
	}
}

impl Answer for Response {
	fn reply( self ) -> Reply {
		Reply::Written( self )
	}
}

/// Runs the handler. The `route` macro writes the call.
pub fn serve<O: Answer>(
	c: &Ctx,
	values: Values,
	handler: impl FnOnce( &Ctx , Params ) -> Result<O>,
) -> Result<Reply> {
	Ok( handler( c , Params( values ) )?.reply() )
}

/// One file of a multipart form.
#[derive( Debug , Clone )]
pub struct Upload {
	pub bytes: Bytes,
}

/// What a request sent, wherever it sent it. Reading is forgiving, as the
/// apps expect: a number may be text, and a field of the wrong type is as if
/// it were not there.
#[derive( Debug , Default , Clone )]
pub struct Params( pub Values );

impl Params {
	pub fn get( &self , name: &str ) -> Option<&Value> {
		self.0.get( name ).filter( |value| !value.is_null() )
	}

	pub fn has( &self , name: &str ) -> bool {
		self.0.contains_key( name )
	}

	pub fn text( &self , name: &str ) -> Option<String> {
		as_text( self.get( name )? )
	}

	/// The text, unless it is empty.
	pub fn filled( &self , name: &str ) -> Option<String> {
		self.text( name ).filter( |text| !text.trim().is_empty() )
	}

	pub fn number( &self , name: &str ) -> Option<u64> {
		self.text( name )?.trim().parse().ok()
	}

	pub fn flag( &self , name: &str ) -> Option<bool> {
		as_flag( self.get( name )? )
	}

	pub fn is( &self , name: &str ) -> bool {
		self.flag( name ).unwrap_or( false )
	}

	/// A list, sent as JSON or as `name[]`. One value alone is a list of one.
	pub fn list( &self , name: &str ) -> Vec<String> {
		self.items( name ).iter().filter_map( as_text ).collect()
	}

	pub fn numbers( &self , name: &str ) -> Vec<u64> {
		self.list( name ).iter().filter_map( |text| text.trim().parse().ok() ).collect()
	}

	/// The entries of a list or of a numbered object (`name[0][key]`).
	pub fn items( &self , name: &str ) -> Vec<Value> {
		match self.get( name ) {
			Some( Value::Array( items ) ) => items.clone(),
			Some( Value::Object( members ) ) => {
				let mut members: Vec<_> = members.iter().collect();
				members.sort_by_key( |( name , _ )| name.parse::<u64>().unwrap_or( u64::MAX ) );
				members.into_iter().map( |( _ , value )| value.clone() ).collect()
			}
			Some( value ) => vec![ value.clone() ],
			None => Vec::new(),
		}
	}

	/// The fields of an object sent as JSON or as `name[key]`.
	pub fn inner( &self , name: &str ) -> Option<Params> {
		match self.get( name )? {
			Value::Object( members ) => Some( Params( members.clone() ) ),
			_ => None,
		}
	}

	/// The id in the path.
	pub fn id( &self ) -> Result<u64> {
		self.number( "id" ).ok_or_else( || not_found( "Record not found" ).into() )
	}
}

pub fn as_text( value: &Value ) -> Option<String> {
	match value {
		Value::String( text ) => Some( text.clone() ),
		Value::Number( number ) => Some( number.to_string() ),
		Value::Bool( flag ) => Some( flag.to_string() ),
		_ => None,
	}
}

pub fn as_flag( value: &Value ) -> Option<bool> {
	match value {
		Value::Bool( flag ) => Some( *flag ),
		Value::Number( number ) => Some( number.as_i64() != Some( 0 ) ),
		Value::String( text ) => match text.to_ascii_lowercase().as_str() {
			"" => None,
			"0" | "f" | "false" | "off" => Some( false ),
			_ => Some( true ),
		},
		_ => None,
	}
}

fn unreadable() -> Refusal {
	refuse( 400 , "the request body could not be read" )
}

fn read_body( c: &Ctx , values: &mut Values ) -> Result<()> {
	let kind = c.header( "content-type" ).unwrap_or_default().to_string();
	let plain = kind.split( ';' ).next().unwrap_or_default().trim().to_ascii_lowercase();
	let bytes = c.body_bytes()?;
	if bytes.is_empty() {
		return Ok( () );
	}
	match plain.as_str() {
		"application/x-www-form-urlencoded" => {
			for ( name , value ) in url::form_urlencoded::parse( &bytes ) {
				insert( values , &name , Value::String( value.into_owned() ) );
			}
		}
		"multipart/form-data" => {
			let boundary = multer::parse_boundary( &kind ).map_err( |_| unreadable() )?;
			let parts = futures_util::stream::once( async { Ok::<_ , std::io::Error>( bytes ) } );
			let mut form = multer::Multipart::new( parts , boundary );
			let read = async {
				while let Some( field ) = form.next_field().await? {
					let name = field.name().unwrap_or_default().to_string();
					let is_file = field.file_name().is_some();
					let bytes = field.bytes().await?;
					if is_file {
						if !bytes.is_empty() {
							c.uploads.borrow_mut().push( ( name , Upload { bytes } ) );
						}
					} else {
						let text = String::from_utf8_lossy( &bytes ).into_owned();
						insert( values , &name , Value::String( text ) );
					}
				}
				Ok::<_ , multer::Error>( () )
			};
			// Everything is in memory, so this never waits.
			futures_util::FutureExt::now_or_never( read )
				.unwrap_or( Ok( () ) )
				.map_err( |_| unreadable() )?;
		}
		_ => match serde_json::from_slice( &bytes ) {
			Ok( Value::Object( body ) ) => values.extend( body ),
			_ => return Err( unreadable().into() ),
		},
	}
	Ok( () )
}

/// How deep `a[b][c]` may go, and how many entries one list may have.
const MOST_DEEP: usize = 6;
const MOST_ITEMS: usize = 1000;

/// Puts `poll[options][]` or `fields_attributes[0][name]` where it belongs.
fn insert( values: &mut Values , name: &str , value: Value ) {
	let ( first , rest ) = match name.split_once( '[' ) {
		Some( ( first , rest ) ) if !first.is_empty() && name.ends_with( ']' ) => ( first , rest ),
		_ => {
			values.insert( name.to_string() , value );
			return;
		}
	};
	let keys: Vec<&str> = rest[ ..rest.len() - 1 ].split( "][" ).collect();
	if keys.len() > MOST_DEEP {
		return;
	}
	place( values.entry( first ).or_insert( Value::Null ) , &keys , value );
}

fn place( slot: &mut Value , keys: &[ &str ] , value: Value ) {
	let Some( ( key , rest ) ) = keys.split_first() else {
		*slot = value;
		return;
	};
	if key.is_empty() {
		if !slot.is_array() {
			*slot = Value::Array( Vec::new() );
		}
		if let Value::Array( items ) = slot
			&& items.len() < MOST_ITEMS
		{
			let mut item = Value::Null;
			place( &mut item , rest , value );
			items.push( item );
		}
		return;
	}
	if !slot.is_object() {
		*slot = Value::Object( Map::new() );
	}
	if let Value::Object( members ) = slot {
		place( members.entry( key.to_string() ).or_insert( Value::Null ) , rest , value );
	}
}

#[cfg( test )]
mod tests {
	use serde_json::json;

	use super::*;

	fn form( text: &str ) -> Params {
		let mut values = Map::new();
		for ( name , value ) in url::form_urlencoded::parse( text.as_bytes() ) {
			insert( &mut values , &name , Value::String( value.into_owned() ) );
		}
		Params( values )
	}

	#[test]
	fn a_form_reads_like_json() {
		let sent = form( "status=hi&media_ids[]=1&media_ids[]=2&poll[options][]=a&poll[options][]=b&poll[expires_in]=60&sensitive=true" );
		assert_eq!( sent.text( "status" ).as_deref() , Some( "hi" ) );
		assert_eq!( sent.numbers( "media_ids" ) , [ 1 , 2 ] );
		let poll = sent.inner( "poll" ).unwrap();
		assert_eq!( poll.list( "options" ) , [ "a" , "b" ] );
		assert_eq!( poll.number( "expires_in" ) , Some( 60 ) );
		assert!( sent.is( "sensitive" ) );
		let fields = form( "fields_attributes[1][name]=b&fields_attributes[0][name]=a" );
		assert_eq!( fields.items( "fields_attributes" ) , [ json!( { "name": "a" } ) , json!( { "name": "b" } ) ] );
	}

	#[test]
	fn odd_names_do_no_harm() {
		for text in [ "a[=1" , "[]=1" , "a]b=1" , "a[b][c][d][e][f][g][h]=1" , "a[b=1" ] {
			form( text );
		}
		let mixed = form( "a=1&a[]=2&a[b]=3" );
		assert_eq!( mixed.0[ "a" ] , json!( { "b": "3" } ) );
	}

	#[test]
	fn paths_belong_to_one_family() {
		assert_eq!( family( "/api/v1/statuses" ) , Some( Family::Client ) );
		assert_eq!( family( "/.well-known/webfinger" ) , Some( Family::Federation ) );
		assert_eq!( family( "/.well-known/oauth-authorization-server" ) , Some( Family::Client ) );
		for path in [ "/api/me" , "/" , "/actors" , "/usersx" , "/mcp" , "/api/v10/x" ] {
			assert_eq!( family( path ) , None , "{path}" );
		}
	}
}
