//! What one log line says (LOG-5, LOG-6), and the bounds on what a page may
//! report about itself (LOG-11, LOG-12).

use std::collections::VecDeque;
use std::sync::Mutex;

use serde::{ Deserialize , Serialize };
use serde_json::{ Map , Value };

use crate::time::Time;

/// Characters kept of a user agent.
pub const UA_LIMIT: usize = 300;
/// Characters kept of a message.
pub const MSG_LIMIT: usize = 500;

#[derive( Debug , Clone , Copy , PartialEq , Eq , Serialize , Deserialize )]
#[serde( rename_all = "snake_case" )]
pub enum Kind {
	Request,
	Ui,
	Auth,
	Admin,
	Error,
	System,
}

#[derive( Debug , Clone , Copy , PartialEq , Eq , Serialize , Deserialize )]
#[serde( rename_all = "snake_case" )]
pub enum Level {
	Info,
	Warn,
	Error,
}

/// Who an entry belongs to. `method` is `session`, `api_key` or `anon`.
#[derive( Debug , Clone , Default , PartialEq , Serialize , Deserialize )]
#[serde( default )]
pub struct Actor {
	#[serde( skip_serializing_if = "is_zero" )]
	pub user_id: u64,
	#[serde( skip_serializing_if = "String::is_empty" )]
	pub name: String,
	#[serde( skip_serializing_if = "String::is_empty" )]
	pub role: String,
	pub method: String,
	/// The public id of an API key, never its secret.
	#[serde( skip_serializing_if = "String::is_empty" )]
	pub key_id: String,
	#[serde( skip_serializing_if = "String::is_empty" )]
	pub key_name: String,
}

impl Actor {
	pub fn anonymous() -> Actor {
		Actor { method: "anon".into() , ..Actor::default() }
	}
}

#[derive( Debug , Clone , Default , PartialEq , Serialize , Deserialize )]
#[serde( default )]
pub struct RequestInfo {
	pub method: String,
	pub path: String,
	pub status: u16,
	pub ms: f64,
	pub bytes_out: u64,
	#[serde( skip_serializing_if = "String::is_empty" )]
	pub referer: String,
}

/// What a person did on the page.
#[derive( Debug , Clone , Default , PartialEq , Serialize , Deserialize )]
#[serde( default )]
pub struct UiInfo {
	pub action: String,
	#[serde( skip_serializing_if = "String::is_empty" )]
	pub screen: String,
	#[serde( skip_serializing_if = "String::is_empty" )]
	pub target: String,
	#[serde( skip_serializing_if = "Vec::is_empty" )]
	pub fields: Vec<String>,
	#[serde( skip_serializing_if = "Option::is_none" )]
	pub detail: Option<Value>,
	/// The browser's own clock, kept beside the server's `ts` (LOG-5).
	#[serde( skip_serializing_if = "String::is_empty" )]
	pub at: String,
}

/// One line of the log. What does not apply is left out.
#[derive( Debug , Clone , PartialEq , Serialize , Deserialize )]
pub struct Entry {
	pub ts: Time,
	pub kind: Kind,
	pub level: Level,
	#[serde( default , skip_serializing_if = "String::is_empty" )]
	pub request_id: String,
	#[serde( default , skip_serializing_if = "Option::is_none" )]
	pub actor: Option<Actor>,
	#[serde( default , skip_serializing_if = "String::is_empty" )]
	pub ip: String,
	#[serde( default , skip_serializing_if = "String::is_empty" )]
	pub ua: String,
	#[serde( default , skip_serializing_if = "Option::is_none" )]
	pub request: Option<RequestInfo>,
	#[serde( default , skip_serializing_if = "Option::is_none" )]
	pub ui: Option<UiInfo>,
	#[serde( default , skip_serializing_if = "Option::is_none" )]
	pub client: Option<Value>,
	#[serde( default , skip_serializing_if = "String::is_empty" )]
	pub msg: String,
	/// Ids and names only, never a credential (LOG-6).
	#[serde( default , skip_serializing_if = "Option::is_none" )]
	pub detail: Option<Value>,
}

impl Entry {
	pub fn new( kind: Kind , level: Level , msg: impl Into<String> ) -> Entry {
		Entry {
			ts: Time::now(),
			kind,
			level,
			request_id: String::new(),
			actor: None,
			ip: String::new(),
			ua: String::new(),
			request: None,
			ui: None,
			client: None,
			msg: cut( &msg.into() , MSG_LIMIT ),
			detail: None,
		}
	}

	pub fn system( msg: impl Into<String> ) -> Entry {
		Entry::new( Kind::System , Level::Info , msg )
	}

	pub fn with_request_id( mut self , request_id: impl Into<String> ) -> Entry {
		self.request_id = request_id.into();
		self
	}

	pub fn with_actor( mut self , actor: Actor ) -> Entry {
		self.actor = Some( actor );
		self
	}

	pub fn with_origin( mut self , ip: impl Into<String> , user_agent: &str ) -> Entry {
		self.ip = ip.into();
		self.ua = cut( user_agent , UA_LIMIT );
		self
	}

	/// The `detail` of an auth or admin entry, with the actor added (LOG-6).
	pub fn with_detail( mut self , detail: Value ) -> Entry {
		let mut map = match detail {
			Value::Object( map ) => map,
			other => Map::from_iter( [ ( "value".to_string() , other ) ] ),
		};
		if let Some( actor ) = self.actor.as_ref().filter( |actor| actor.user_id != 0 ) {
			map.insert( "actor_user_id".into() , actor.user_id.into() );
			map.insert( "actor_name".into() , actor.name.clone().into() );
			if !actor.key_id.is_empty() {
				map.insert( "actor_key_id".into() , actor.key_id.clone().into() );
				map.insert( "actor_key_name".into() , actor.key_name.clone().into() );
			}
		}
		self.detail = Some( Value::Object( map ) );
		self
	}

	/// A finished request (LOG-6): a 5xx is an error entry, a 4xx a warning.
	pub fn request( info: RequestInfo ) -> Entry {
		let ( kind , level ) = match info.status {
			500.. => ( Kind::Error , Level::Error ),
			400..=499 => ( Kind::Request , Level::Warn ),
			_ => ( Kind::Request , Level::Info ),
		};
		let mut entry = Entry::new( kind , level , "" );
		entry.request = Some( info );
		entry
	}
}

fn is_zero( number: &u64 ) -> bool {
	*number == 0
}

/// At most `limit` characters of `text`.
pub fn cut( text: &str , limit: usize ) -> String {
	match text.char_indices().nth( limit ) {
		Some( ( end , _ ) ) => text[ ..end ].to_string(),
		None => text.to_string(),
	}
}

// ---- Client events (LOG-11, LOG-12) ----

/// Events per call; the rest are dropped.
pub const EVENTS_PER_CALL: usize = 50;
/// Events one account may send in a minute.
pub const EVENTS_PER_MINUTE: usize = 600;

/// The actions a page may report. Others are dropped.
pub const ACTIONS: [ &str; 8 ] =
	[ "session_start" , "nav" , "click" , "submit" , "undo" , "redo" , "error" , "fetch_fail" ];

/// One thing the page reports about itself.
#[derive( Default , PartialEq )]
#[macros::schema]
pub struct ClientEvent {
	/// `session_start`, `nav`, `click`, `submit`, `undo`, `redo`, `error` or
	/// `fetch_fail`; other values are dropped.
	#[field( omit )]
	pub action: String,
	#[field( omit )]
	pub screen: String,
	#[field( omit )]
	pub target: String,
	/// Names of the fields of a form, never their values.
	#[field( omit )]
	pub fields: Vec<String>,
	#[field( omit )]
	pub detail: Option<Value>,
	/// Device details; read only from `session_start`.
	#[field( omit )]
	pub client: Option<Value>,
	/// The browser's own clock.
	#[field( omit )]
	pub at: String,
}

/// The body of `POST /api/logs/events`.
#[derive( Default , PartialEq )]
#[macros::schema]
pub struct ClientBatch {
	/// Which tab sent it.
	#[field( omit )]
	pub tab: String,
	#[field( omit )]
	pub events: Vec<ClientEvent>,
}

/// The batch cut down to what LOG-12 allows. The caller adds `ts`, actor,
/// `ip` and `ua`, which the client never sets. The entries are `ui` entries.
pub fn bound_events( batch: ClientBatch ) -> Vec<Entry> {
	let tab = cut( &batch.tab , 32 );
	batch
		.events
		.into_iter()
		.take( EVENTS_PER_CALL )
		.filter( |event| ACTIONS.contains( &event.action.as_str() ) )
		.map( |event| bound_event( &tab , event ) )
		.collect()
}

fn bound_event( tab: &str , event: ClientEvent ) -> Entry {
	let failed = matches!( event.action.as_str() , "error" | "fetch_fail" );
	let mut entry = Entry::new( Kind::Ui , if failed { Level::Error } else { Level::Info } , "" );
	let from_start = event.action == "session_start";
	entry.ui = Some( UiInfo {
		action: event.action,
		screen: cut( &event.screen , 120 ),
		target: cut( &event.target , 120 ),
		fields: event.fields.iter().take( 30 ).map( |field| cut( field , 60 ) ).collect(),
		detail: event.detail.and_then( small_json ),
		at: cut( &event.at , 40 ),
	} );
	entry.client = event.client.filter( |_| from_start ).and_then( small_json );
	entry.detail = ( !tab.is_empty() ).then( || serde_json::json!( { "tab": tab } ) );
	entry
}

/// The value with its strings cut to 200 characters, or `None` when it is
/// still over 2048 bytes as JSON.
fn small_json( value: Value ) -> Option<Value> {
	let cut_value = cut_strings( value );
	let size = serde_json::to_vec( &cut_value ).map( |bytes| bytes.len() ).unwrap_or( usize::MAX );
	( size <= 2048 ).then_some( cut_value )
}

fn cut_strings( value: Value ) -> Value {
	match value {
		Value::String( text ) => Value::String( cut( &text , 200 ) ),
		Value::Array( items ) => Value::Array( items.into_iter().map( cut_strings ).collect() ),
		Value::Object( map ) => {
			Value::Object( map.into_iter().map( |( key , item )| ( key , cut_strings( item ) ) ).collect() )
		}
		other => other,
	}
}

/// How many events one account may still send: 600 a minute, sliding.
#[derive( Default )]
pub struct EventBudget {
	seen: Mutex<std::collections::HashMap<u64 , VecDeque<i64>>>,
}

impl EventBudget {
	/// Takes up to `wanted` events from `account`'s minute and says how many
	/// were allowed; the rest are dropped, not refused.
	pub fn take( &self , account: u64 , wanted: usize , now_millis: i64 ) -> usize {
		let mut seen = self.seen.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
		let window = seen.entry( account ).or_default();
		while window.front().is_some_and( |at| now_millis - at >= 60_000 ) {
			window.pop_front();
		}
		let allowed = wanted.min( EVENTS_PER_MINUTE - window.len() );
		window.extend( std::iter::repeat_n( now_millis , allowed ) );
		if window.is_empty() {
			seen.remove( &account );
		}
		allowed
	}

	/// Forgets accounts with nothing in their last minute.
	pub fn sweep( &self , now_millis: i64 ) {
		let mut seen = self.seen.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
		seen.retain( |_ , window| window.back().is_some_and( |at| now_millis - at < 60_000 ) );
	}
}
