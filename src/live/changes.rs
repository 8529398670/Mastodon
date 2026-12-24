//! The page's change stream (LIVE-8, LIVE-9): topics per scope. A change is
//! a fixed word, never an id or a name, because it goes to everyone in the
//! scope who watches it.

use std::collections::{ HashMap , HashSet };
use std::sync::{ Arc , Mutex };

use super::hub::{ Hub , Refused , SCOPE_CLIENTS , Subscription };

/// Topics one stream may ask for.
pub const MAX_TOPICS: usize = 32;
/// The topic of the job registry (LIVE-9).
pub const JOBS: &str = "jobs";

/// A change, as a client reads it: the topic.
#[derive( Debug , Clone , PartialEq , Eq )]
pub struct Change( pub Arc<str> );

/// A `topics` query that does not read: 400 `bad_topics`.
#[derive( Debug , Clone , Copy , PartialEq , Eq , thiserror::Error )]
#[error( "bad_topics" )]
pub struct BadTopics;

/// Whether `topic` matches `^[a-z][a-z0-9_]{0,39}$`.
pub fn valid_topic( topic: &str ) -> bool {
	let bytes = topic.as_bytes();
	( 1..=40 ).contains( &bytes.len() )
		&& bytes[ 0 ].is_ascii_lowercase()
		&& bytes[ 1.. ]
			.iter()
			.all( |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' )
}

/// The topics of `?topics=a,b,c`: duplicates ignored, 1 to 32 of them.
pub fn parse_topics( query: &str ) -> Result<HashSet<String> , BadTopics> {
	let mut topics = HashSet::new();
	for topic in query.split( ',' ) {
		if !valid_topic( topic ) {
			return Err( BadTopics );
		}
		topics.insert( topic.to_string() );
	}
	if topics.len() > MAX_TOPICS {
		return Err( BadTopics );
	}
	Ok( topics )
}

/// Every scope's hub. A scope is an instance, or the one scope of an app
/// without instances.
#[derive( Clone )]
pub struct Changes {
	scopes: Arc<Mutex<HashMap<String , Hub<Change>>>>,
	closed: Arc<std::sync::atomic::AtomicBool>,
	limit: usize,
}

impl Default for Changes {
	fn default() -> Changes {
		Changes::new()
	}
}

impl Changes {
	pub fn new() -> Changes {
		Changes::with_limit( SCOPE_CLIENTS )
	}

	fn with_limit( limit: usize ) -> Changes {
		Changes { scopes: Default::default() , closed: Default::default() , limit }
	}

	/// A page asking for `topics` in `scope`.
	pub fn subscribe(
		&self,
		scope: &str,
		topics: HashSet<String>,
	) -> Result<Subscription<Change> , Refused> {
		if self.closed.load( std::sync::atomic::Ordering::Acquire ) {
			return Err( Refused::Closed );
		}
		let hub = lock( &self.scopes )
			.entry( scope.to_string() )
			.or_insert_with( || Hub::new( self.limit ) )
			.clone();
		hub.subscribe_where( move |change| topics.contains( &*change.0 ) )
	}

	/// Something changed in `scope`. Call it after the change is saved. Never
	/// blocks; a topic that is not a topic is logged and dropped.
	#[allow( dead_code )] // extension point: an app's routes announce a change with this
	pub fn publish( &self , scope: &str , topic: &str ) {
		if !self.accepted( topic ) {
			return;
		}
		let hub = lock( &self.scopes ).get( scope ).cloned();
		if let Some( hub ) = hub {
			hub.publish( Change( topic.into() ) );
		}
	}

	/// A change to the whole server: every scope hears it.
	pub fn publish_everywhere( &self , topic: &str ) {
		if !self.accepted( topic ) {
			return;
		}
		let hubs: Vec<_> = lock( &self.scopes ).values().cloned().collect();
		for hub in hubs {
			hub.publish( Change( topic.into() ) );
		}
	}

	/// The job registry changed: after a run's start is saved and again after
	/// its finish is saved (LIVE-9).
	pub fn jobs_changed( &self ) {
		self.publish_everywhere( JOBS );
	}

	/// Ends every stream and refuses new ones (LIVE-5).
	pub fn close( &self ) {
		self.closed.store( true , std::sync::atomic::Ordering::Release );
		for hub in lock( &self.scopes ).values() {
			hub.close();
		}
	}

	fn accepted( &self , topic: &str ) -> bool {
		if valid_topic( topic ) {
			return true;
		}
		eprintln!( "[warn] change topic {topic:?} is not a topic and was dropped" );
		false
	}
}

fn lock<T>( mutex: &Mutex<T> ) -> std::sync::MutexGuard<'_ , T> {
	mutex.lock().unwrap_or_else( |poisoned| poisoned.into_inner() )
}

#[cfg( test )]
mod tests {
	use super::super::hub::Event;
	use super::*;

	fn topics( list: &[ &str ] ) -> HashSet<String> {
		list.iter().map( |topic| topic.to_string() ).collect()
	}

	#[test]
	fn topics_follow_the_pattern() {
		assert!( valid_topic( "orders" ) );
		assert!( valid_topic( "a_1" ) );
		assert!( valid_topic( &format!( "a{}" , "b".repeat( 39 ) ) ) );
		for bad in [ "" , "Orders" , "1a" , "_a" , "a-b" , "a b" , &format!( "a{}" , "b".repeat( 40 ) ) ] {
			assert!( !valid_topic( bad ) , "{bad:?}" );
		}
	}

	#[test]
	fn a_topic_list_ignores_duplicates_and_holds_one_to_32() {
		assert_eq!( parse_topics( "a,b,a" ).unwrap() , topics( &[ "a" , "b" ] ) );
		assert_eq!( parse_topics( "" ) , Err( BadTopics ) );
		assert_eq!( parse_topics( "a,,b" ) , Err( BadTopics ) );
		assert_eq!( parse_topics( "a,B" ) , Err( BadTopics ) );
		let many: Vec<String> = ( 0..33 ).map( |n| format!( "t{n}" ) ).collect();
		assert_eq!( parse_topics( &many.join( "," ) ) , Err( BadTopics ) );
		assert!( parse_topics( &many[ ..32 ].join( "," ) ).is_ok() );
	}

	#[tokio::test]
	async fn a_change_reaches_only_pages_that_asked_for_the_topic_in_that_scope() {
		let changes = Changes::new();
		let mut orders = changes.subscribe( "one" , topics( &[ "orders" ] ) ).unwrap();
		let mut other_topic = changes.subscribe( "one" , topics( &[ "users" ] ) ).unwrap();
		let mut other_scope = changes.subscribe( "two" , topics( &[ "orders" ] ) ).unwrap();
		changes.publish( "one" , "orders" );
		changes.publish( "one" , "users" );
		assert_eq!( orders.recv().await , Some( Event::Message( Change( "orders".into() ) ) ) );
		assert_eq!( other_topic.recv().await , Some( Event::Message( Change( "users".into() ) ) ) );
		changes.publish( "two" , "orders" );
		assert_eq!( other_scope.recv().await , Some( Event::Message( Change( "orders".into() ) ) ) );
	}

	#[tokio::test]
	async fn a_change_to_the_whole_server_goes_to_every_scope() {
		let changes = Changes::new();
		let mut one = changes.subscribe( "one" , topics( &[ JOBS ] ) ).unwrap();
		let mut two = changes.subscribe( "two" , topics( &[ JOBS ] ) ).unwrap();
		changes.jobs_changed();
		assert_eq!( one.recv().await , Some( Event::Message( Change( "jobs".into() ) ) ) );
		assert_eq!( two.recv().await , Some( Event::Message( Change( "jobs".into() ) ) ) );
	}

	#[tokio::test]
	async fn a_bad_topic_is_dropped() {
		let changes = Changes::new();
		let mut page = changes.subscribe( "one" , topics( &[ "ok" ] ) ).unwrap();
		changes.publish( "one" , "Not A Topic" );
		changes.publish( "one" , "ok" );
		assert_eq!( page.recv().await , Some( Event::Message( Change( "ok".into() ) ) ) );
	}

	#[test]
	fn each_scope_has_its_own_limit() {
		let changes = Changes::with_limit( 1 );
		let _one = changes.subscribe( "a" , topics( &[ "x" ] ) ).unwrap();
		assert_eq!( changes.subscribe( "a" , topics( &[ "x" ] ) ).err() , Some( Refused::Full ) );
		assert!( changes.subscribe( "b" , topics( &[ "x" ] ) ).is_ok() );
	}

	#[tokio::test]
	async fn closing_ends_streams_and_refuses_new_ones() {
		let changes = Changes::new();
		let mut page = changes.subscribe( "a" , topics( &[ "x" ] ) ).unwrap();
		changes.close();
		assert_eq!( page.recv().await , None );
		assert_eq!( changes.subscribe( "a" , topics( &[ "x" ] ) ).err() , Some( Refused::Closed ) );
	}
}
