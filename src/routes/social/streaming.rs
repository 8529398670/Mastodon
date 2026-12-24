//! Hearing of posts and notifications as they come: as server-sent events, or
//! over a WebSocket, which most phone apps use.

use std::sync::{ Arc , Mutex };
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{ Message , WebSocket };
use axum::http::HeaderMap;
use macros::route;
use serde_json::{ Value , json };

use super::me;
use crate::app::App;
use crate::errors::{ Result , refuse };
use crate::http::wire::Params;
use crate::http::{ Body , Ctx , Response };
use crate::instances::Scope;
use crate::live::hub::{ self , HEARTBEAT , Subscription , WRITE_DEADLINE };
use crate::models::social::entities::Render;
use crate::models::social::visibility::Viewer;
use crate::models::social::{ Cx , Event , Status , Stream , What , accounts , graph , lists , notifications , statuses };
use crate::routes::changes::{ off_the_async_threads , serve_events , stream_headers , too_many_streams };
use crate::security::{ self , Via };
use crate::social;

/// Streams one socket may listen to.
const MOST_PLACES: usize = 50;

/// One stream someone listens to, by the name the app gave it.
#[derive( Debug , Clone , PartialEq , Eq )]
struct Place {
	label: Vec<String>,
	stream: Stream,
	only_media: bool,
	only_remote: bool,
	only_notifications: bool,
}

impl Place {
	/// Reads what an app asks for. `own` is the account asking.
	fn parse( cx: &Cx , own: u64 , name: &str , p: &Params ) -> Result<Place> {
		let mut label = vec![ name.to_string() ];
		let ( plain , only_media ) = match name.strip_suffix( ":media" ) {
			Some( plain ) => ( plain , true ),
			None => ( name , false ),
		};
		let mut tag = || {
			let tag = p.text( "tag" ).unwrap_or_default().trim_start_matches( '#' ).to_lowercase();
			label.push( tag.clone() );
			if tag.is_empty() { Err( refuse( 400 , "Missing tag name parameter" ) ) } else { Ok( tag ) }
		};
		let stream = match plain {
			"user" | "user:notification" => Stream::User( own ),
			"public" | "public:remote" => Stream::All,
			"public:local" => Stream::Local,
			"hashtag" => Stream::Tag( tag()? ),
			"hashtag:local" => Stream::LocalTag( tag()? ),
			"direct" => Stream::Direct( own ),
			"list" => {
				let id = p.number( "list" ).unwrap_or( 0 );
				label.push( id.to_string() );
				Stream::List( lists::get( cx.tx , own , id )?.id )
			}
			_ => return Err( refuse( 400 , "Unknown stream type" ).into() ),
		};
		Ok( Place {
			label,
			stream,
			only_media,
			only_remote: plain == "public:remote",
			only_notifications: plain == "user:notification",
		} )
	}

	fn wants( &self , event: &Event ) -> bool {
		event.streams.contains( &self.stream )
			&& ( !self.only_notifications || matches!( event.what , What::Notified( _ ) ) )
	}
}

/// What reaches the reader of one event.
struct Told {
	kind: &'static str,
	payload: String,
	/// The post it is about, for the streams that take only some.
	has_media: bool,
	is_local: bool,
}

/// Someone listening, with what is needed long after their request ended.
struct Listener {
	app: Arc<App>,
	scope: Arc<Scope>,
	base: String,
	headers: HeaderMap,
	user: u64,
	own: u64,
	hears_posts: bool,
	hears_notifications: bool,
}

impl Listener {
	fn of( c: &Ctx ) -> Result<Listener> {
		let own = super::read( c , |cx| Ok( me( c , cx )?.id ) )?;
		let may = |wanted: &str| match c.actor.borrow().as_ref().map( |actor| &actor.via ) {
			Some( Via::OAuth( token ) ) => token.allows( wanted ),
			_ => true,
		};
		let ( hears_posts , hears_notifications ) = ( may( "read:statuses" ) , may( "read:notifications" ) );
		if !hears_posts && !hears_notifications {
			return Err( refuse( 403 , "This action is outside the authorized scopes" ).into() );
		}
		Ok( Listener {
			app: c.app.clone(),
			scope: c.scope()?,
			base: c.base_url(),
			headers: c.headers.clone(),
			user: c.user_id()?,
			own,
			hears_posts,
			hears_notifications,
		} )
	}

	fn place( &self , name: &str , p: &Params ) -> Result<Place> {
		social::read( &self.app , &self.scope , &self.base , |cx| Place::parse( cx , self.own , name , p ) )
	}

	/// Whether what they signed in with still works.
	fn still_allowed( &self ) -> bool {
		let is_same = security::identify( &self.app , &self.headers )
			.is_ok_and( |caller| caller.actor.is_some_and( |actor| actor.user.id == self.user ) );
		is_same
			&& self
				.scope
				.store
				.read( |tx| accounts::get( tx , self.own ) )
				.is_ok_and( |own| own.is_some_and( |own| own.is_shown() ) )
	}

	/// The event as this reader may see it, or `None` if they may not.
	fn tell( &self , what: What ) -> Option<Told> {
		let found = social::read( &self.app , &self.scope , &self.base , |cx| self.told( cx , what ) );
		match found {
			Ok( told ) => told,
			Err( err ) => {
				// Gone between the change and now: nothing to tell.
				if crate::errors::as_refusal( &err ).is_none() {
					self.app.system_warning( &format!( "[streaming] {err}" ) );
				}
				None
			}
		}
	}

	fn told( &self , cx: &Cx , what: What ) -> Result<Option<Told>> {
		let viewer = Viewer::Account( self.own );
		let post = |kind: &'static str , status: &Status , shown: Value| Told {
			kind,
			payload: shown.to_string(),
			has_media: shown[ "media_attachments" ].as_array().is_some_and( |files| !files.is_empty() ),
			is_local: status.uri.is_empty(),
		};
		let other = |kind: &'static str , payload: String| Told {
			kind,
			payload,
			has_media: true,
			is_local: false,
		};
		Ok( match what {
			What::New( id ) | What::Edited( id ) if self.hears_posts => {
				let status = statuses::seen( cx.tx , viewer , id )?;
				let author = accounts::require( cx.tx , status.account_id )?;
				if author.id != self.own && graph::hides( cx.tx , self.own , &author )? {
					return Ok( None );
				}
				let shown = Render::new( cx , viewer )?.status( &status )?;
				let kind = if matches!( what , What::New( _ ) ) { "update" } else { "status.update" };
				Some( post( kind , &status , shown ) )
			}
			What::Deleted( id ) if self.hears_posts => Some( other( "delete" , id.to_string() ) ),
			What::Notified( id ) if self.hears_notifications => {
				let told = notifications::get( cx.tx , self.own , id )?;
				if !notifications::still_stands( cx.tx , &told )? {
					return Ok( None );
				}
				let shown = Render::new( cx , viewer )?.notification( &told )?;
				Some( other( "notification" , shown.to_string() ) )
			}
			What::Conversation( id ) if self.hears_posts => {
				let own = notifications::conversation( cx.tx , self.own , id )?;
				let Some( last ) = notifications::last_of( cx.tx , &own )? else { return Ok( None ) };
				let shown = Render::new( cx , viewer )?.conversation( &own , &last )?;
				Some( other( "conversation" , shown.to_string() ) )
			}
			_ => None,
		} )
	}
}

fn fits( place: &Place , told: &Told ) -> bool {
	( !place.only_media || told.has_media ) && ( !place.only_remote || !told.is_local )
}

/// Opens one stream as server-sent events.
fn events( c: &Ctx , p: &Params , name: &str ) -> Result<Response> {
	let listener = Listener::of( c )?;
	let place = listener.place( name , p )?;
	if c.method == "HEAD" {
		return Ok( stream_headers() );
	}
	let wants = {
		let place = place.clone();
		move |event: &Event| place.wants( event )
	};
	let Ok( subscription ) = c.app.social.listen( &listener.scope.id , wants ) else {
		return Ok( too_many_streams() );
	};
	let listener = Arc::new( listener );
	let checks = listener.clone();
	let frame = move |event: &Event| {
		off_the_async_threads( || listener.tell( event.what ) )
			.filter( |told| fits( &place , told ) )
			.map_or_else( Bytes::new , |told| hub::event_frame( told.kind , &told.payload ) )
	};
	Ok( serve_events( subscription , frame , move || checks.still_allowed() ) )
}

/// One address for every stream over a WebSocket, or for the one named in
/// `stream` as server-sent events.
#[route(
	"GET /api/v1/streaming",
	summary = "Listen to streams",
	tag = "Mastodon",
	wire = "mastodon",
)]
fn any( c: &Ctx , p: Params ) -> Result<Response> {
	let name = p.filled( "stream" );
	let is_socket = c.header( "upgrade" ).is_some_and( |value| value.eq_ignore_ascii_case( "websocket" ) );
	if !is_socket {
		return match name {
			Some( name ) => events( c , &p , &name ),
			None => Err( refuse( 400 , "Missing stream name parameter" ).into() ),
		};
	}
	// A cookie would let another site's page open one in someone's name.
	if c.actor()?.session().is_some() {
		return Err( refuse( 403 , "A WebSocket needs an app's token" ).into() );
	}
	let listener = Listener::of( c )?;
	let places = Arc::new( Mutex::new( Vec::new() ) );
	if let Some( name ) = name {
		held( &places ).push( listener.place( &name , &p )? );
	}
	let wants = {
		let places = places.clone();
		move |event: &Event| held( &places ).iter().any( |place| place.wants( event ) )
	};
	let Ok( subscription ) = c.app.social.listen( &listener.scope.id , wants ) else {
		return Ok( too_many_streams() );
	};
	let mut response = Response::new( 101 );
	response.body = Body::Socket( Box::new( move |socket| {
		Box::pin( talk( socket , listener , places , subscription ) )
	} ) );
	Ok( response )
}

type Places = Arc<Mutex<Vec<Place>>>;

fn held( places: &Places ) -> std::sync::MutexGuard<'_ , Vec<Place>> {
	places.lock().unwrap_or_else( |poisoned| poisoned.into_inner() )
}

/// Sends with a deadline: a phone that has gone away frees its place.
async fn send( socket: &mut WebSocket , message: Message ) -> bool {
	matches!( tokio::time::timeout( WRITE_DEADLINE , socket.send( message ) ).await , Ok( Ok( () ) ) )
}

async fn talk(
	mut socket: WebSocket,
	listener: Listener,
	places: Places,
	mut subscription: Subscription<Event>,
) {
	let mut beat = tokio::time::interval( HEARTBEAT );
	beat.tick().await;
	let mut last_heard = tokio::time::Instant::now();
	loop {
		tokio::select! {
			next = subscription.recv() => {
				let event = match next {
					Some( hub::Event::Message( event ) ) => event,
					Some( hub::Event::Lost ) => continue,
					None => break,
				};
				let Some( told ) = off_the_async_threads( || listener.tell( event.what ) ) else { continue };
				let to: Vec<Place> = held( &places )
					.iter()
					.filter( |place| place.wants( &event ) && fits( place , &told ) )
					.cloned()
					.collect();
				for place in to {
					let frame = json!( { "stream": place.label , "event": told.kind , "payload": told.payload } );
					if !send( &mut socket , Message::text( frame.to_string() ) ).await {
						return;
					}
				}
			}
			heard = socket.recv() => {
				last_heard = tokio::time::Instant::now();
				match heard {
					Some( Ok( Message::Text( text ) ) ) => {
						let answer = off_the_async_threads( || listen_to( &listener , &places , &text ) );
						if let Some( problem ) = answer
							&& !send( &mut socket , Message::text( problem.to_string() ) ).await
						{
							return;
						}
					}
					Some( Ok( Message::Close( _ ) ) | Err( _ ) ) | None => return,
					Some( Ok( _ ) ) => {}
				}
			}
			_ = beat.tick() => {
				// Every ping is answered, so silence means nobody is there.
				let is_gone = last_heard.elapsed() > HEARTBEAT * 4;
				if is_gone || !off_the_async_threads( || listener.still_allowed() ) {
					break;
				}
				if !send( &mut socket , Message::Ping( Bytes::new() ) ).await {
					return;
				}
			}
		}
	}
	let _ = tokio::time::timeout( Duration::from_secs( 5 ) , socket.send( Message::Close( None ) ) ).await;
}

/// `{"type":"subscribe","stream":"user"}`. Answers what to say if it cannot be
/// done.
fn listen_to( listener: &Listener , places: &Places , text: &str ) -> Option<Value> {
	let Ok( Value::Object( asked ) ) = serde_json::from_str( text ) else {
		return Some( json!( { "error": "Bad request" , "status": 400 } ) );
	};
	let asked = Params( asked );
	let name = asked.text( "stream" ).unwrap_or_default();
	let place = match listener.place( &name , &asked ) {
		Ok( place ) => place,
		Err( err ) => {
			let status = crate::errors::as_refusal( &err ).map_or( 500 , |refusal| refusal.status );
			return Some( json!( { "error": "Unknown or forbidden stream" , "status": status } ) );
		}
	};
	let mut places = held( places );
	places.retain( |own| own.label != place.label );
	match asked.text( "type" ).as_deref() {
		Some( "subscribe" ) if places.len() < MOST_PLACES => places.push( place ),
		Some( "unsubscribe" ) => {}
		_ => return Some( json!( { "error": "Bad request" , "status": 400 } ) ),
	}
	None
}

macro_rules! stream {
	( $name:ident , $address:literal , $stream:literal ) => {
		#[route( $address , summary = "Listen to one stream" , tag = "Mastodon" , wire = "mastodon" )]
		fn $name( c: &Ctx , p: Params ) -> Result<Response> {
			events( c , &p , $stream )
		}
	};
}

stream!( user , "GET /api/v1/streaming/user" , "user" );
stream!( user_notification , "GET /api/v1/streaming/user/notification" , "user:notification" );
stream!( public , "GET /api/v1/streaming/public" , "public" );
stream!( public_local , "GET /api/v1/streaming/public/local" , "public:local" );
stream!( public_remote , "GET /api/v1/streaming/public/remote" , "public:remote" );
stream!( hashtag , "GET /api/v1/streaming/hashtag" , "hashtag" );
stream!( hashtag_local , "GET /api/v1/streaming/hashtag/local" , "hashtag:local" );
stream!( list , "GET /api/v1/streaming/list" , "list" );
stream!( direct , "GET /api/v1/streaming/direct" , "direct" );

#[route(
	"GET /api/v1/streaming/health",
	summary = "Whether streams can be opened",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn health( _c: &Ctx ) -> Result<Response> {
	Ok( Response::bytes( 200 , "text/plain; charset=utf-8" , "OK" ) )
}
