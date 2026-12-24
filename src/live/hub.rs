//! Event-stream hub (LIVE-2 to LIVE-5). A stream carries "something changed",
//! not data: a client whose queue is full loses the nudge and is told to
//! look again once its queue has emptied.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::atomic::{ AtomicBool , AtomicU64 , Ordering };
use std::sync::{ Arc , Mutex };
use std::time::Duration;

use bytes::Bytes;
use futures_util::Stream;
use tokio::sync::{ Notify , mpsc };

/// Messages a client may have waiting (LIVE-2).
pub const CLIENT_QUEUE: usize = 16;
/// The log stream's hub serves this many clients.
pub const LOG_CLIENTS: usize = 8;
/// The change stream's hub serves this many per scope.
pub const SCOPE_CLIENTS: usize = 256;
/// A heartbeat comment follows every 15 seconds (LIVE-3).
pub const HEARTBEAT: Duration = Duration::from_secs( 15 );
/// Every write to a stream has this long (LIVE-4); the response body that
/// sends the frames applies it.
pub const WRITE_DEADLINE: Duration = Duration::from_secs( 30 );

/// The body of the 503 for a hub that cannot take another client.
pub const TOO_MANY_BODY: &str = r#"{"error":"too many live streams"}"#;

/// Why a client was not taken: the answer is 503 [`TOO_MANY_BODY`] either way.
#[derive( Debug , Clone , Copy , PartialEq , Eq , thiserror::Error )]
pub enum Refused {
	#[error( "too many live streams" )]
	Full,
	#[error( "the hub is closed" )]
	Closed,
}

/// What a client reads next.
#[derive( Debug , Clone , PartialEq , Eq )]
pub enum Event<T> {
	Message( T ),
	/// One or more messages were dropped: look at everything again.
	Lost,
}

struct Client<T> {
	sender: mpsc::Sender<T>,
	lost: Arc<AtomicBool>,
	wake: Arc<Notify>,
	wants: Box<dyn Fn( &T ) -> bool + Send + Sync>,
}

struct Shared<T> {
	limit: usize,
	closed: AtomicBool,
	next_id: AtomicU64,
	clients: Mutex<HashMap<u64 , Client<T>>>,
}

/// A set of open streams. Clones share one set.
pub struct Hub<T> {
	shared: Arc<Shared<T>>,
}

impl<T> Clone for Hub<T> {
	fn clone( &self ) -> Hub<T> {
		Hub { shared: self.shared.clone() }
	}
}

impl<T: Clone + Send + 'static> Hub<T> {
	pub fn new( limit: usize ) -> Hub<T> {
		Hub {
			shared: Arc::new( Shared {
				limit,
				closed: AtomicBool::new( false ),
				next_id: AtomicU64::new( 0 ),
				clients: Mutex::new( HashMap::new() ),
			} ),
		}
	}

	/// Takes a client that wants every message.
	pub fn subscribe( &self ) -> Result<Subscription<T> , Refused> {
		self.subscribe_where( |_| true )
	}

	/// Takes a client that wants only the messages `wants` says yes to.
	pub fn subscribe_where(
		&self,
		wants: impl Fn( &T ) -> bool + Send + Sync + 'static,
	) -> Result<Subscription<T> , Refused> {
		let mut clients = lock( &self.shared.clients );
		if self.shared.closed.load( Ordering::Acquire ) {
			return Err( Refused::Closed );
		}
		if clients.len() >= self.shared.limit {
			return Err( Refused::Full );
		}
		let id = self.shared.next_id.fetch_add( 1 , Ordering::Relaxed );
		let ( sender , receiver ) = mpsc::channel( CLIENT_QUEUE );
		let lost = Arc::new( AtomicBool::new( false ) );
		let wake = Arc::new( Notify::new() );
		clients.insert(
			id,
			Client { sender , lost: lost.clone() , wake: wake.clone() , wants: Box::new( wants ) },
		);
		Ok( Subscription { id , receiver , lost , wake , hub: self.clone() } )
	}

	/// Tells every client that wants it. Never waits: a client with a full
	/// queue is marked as having lost one.
	pub fn publish( &self , message: T ) {
		let clients = lock( &self.shared.clients );
		for client in clients.values().filter( |client| ( client.wants )( &message ) ) {
			if client.sender.try_send( message.clone() ).is_err() {
				client.lost.store( true , Ordering::Release );
				client.wake.notify_one();
			}
		}
	}

	/// Ends every open stream and refuses new ones (LIVE-5).
	pub fn close( &self ) {
		let mut clients = lock( &self.shared.clients );
		self.shared.closed.store( true , Ordering::Release );
		// Dropping the senders ends each client's wait.
		for client in clients.values() {
			client.wake.notify_one();
		}
		clients.clear();
	}

	pub fn is_closed( &self ) -> bool {
		self.shared.closed.load( Ordering::Acquire )
	}
}

fn lock<T>( mutex: &Mutex<T> ) -> std::sync::MutexGuard<'_ , T> {
	mutex.lock().unwrap_or_else( |poisoned| poisoned.into_inner() )
}

/// One client's place in a hub. Dropping it frees the place.
pub struct Subscription<T> {
	id: u64,
	receiver: mpsc::Receiver<T>,
	lost: Arc<AtomicBool>,
	wake: Arc<Notify>,
	hub: Hub<T>,
}

impl<T> Drop for Subscription<T> {
	fn drop( &mut self ) {
		lock( &self.hub.shared.clients ).remove( &self.id );
	}
}

impl<T: Clone + Send + 'static> Subscription<T> {
	/// The next message, or [`Event::Lost`] once the queue is empty after a
	/// drop. `None` when the hub has closed.
	pub async fn recv( &mut self ) -> Option<Event<T>> {
		loop {
			if self.hub.is_closed() {
				return None;
			}
			match self.receiver.try_recv() {
				Ok( message ) => return Some( Event::Message( message ) ),
				Err( mpsc::error::TryRecvError::Disconnected ) => return None,
				Err( mpsc::error::TryRecvError::Empty ) => {}
			}
			if self.lost.swap( false , Ordering::AcqRel ) {
				return Some( Event::Lost );
			}
			tokio::select! {
				message = self.receiver.recv() => return message.map( Event::Message ),
				_ = self.wake.notified() => {}
			}
		}
	}
}

// ---- The log stream's nudge (LIVE-6) ----

/// Turns "log entries were flushed" into at most one `changed` a second.
///
/// [`Nudge::nudge`] can be called from any thread and never waits. A nudge
/// that arrives within a second of the last is held and sent when the second
/// is up, so the page always ends up looking again.
#[derive( Clone )]
pub struct Nudge {
	wake: Arc<Notify>,
}

impl Nudge {
	/// Starts the task that publishes to `hub`. Call it inside the runtime.
	/// The task ends when the hub closes.
	pub fn start( hub: Hub<()> , every: Duration ) -> Nudge {
		let wake = Arc::new( Notify::new() );
		let waiting = wake.clone();
		tokio::spawn( async move {
			while !hub.is_closed() {
				// Looks at the hub now and then so a closed hub ends the task.
				let woken = tokio::time::timeout( Duration::from_secs( 1 ) , waiting.notified() ).await;
				if woken.is_ok() && !hub.is_closed() {
					hub.publish( () );
					tokio::time::sleep( every ).await;
				}
			}
		} );
		Nudge { wake }
	}

	pub fn nudge( &self ) {
		self.wake.notify_one();
	}
}

// ---- Frames (LIVE-3) ----

/// The start of every stream: the retry hint, then one `changed` so the
/// client reads once at connect.
pub fn opening() -> Bytes {
	Bytes::from_static( b"retry: 5000\n\nevent: changed\ndata: 1\n\n" )
}

pub fn changed_frame() -> Bytes {
	Bytes::from_static( b"event: changed\ndata: 1\n\n" )
}

pub fn ping_frame() -> Bytes {
	Bytes::from_static( b": ping\n\n" )
}

/// A named event with one line of data. `data` must not hold a newline.
pub fn event_frame( event: &str , data: &str ) -> Bytes {
	Bytes::from( format!( "event: {event}\ndata: {data}\n\n" ) )
}

/// The frames of a stream, ready to be the body of a response.
///
/// `frame` turns a message into its frame. `still_allowed` is asked on every
/// heartbeat (LIVE-4) and the stream ends when it says no. The caller sends
/// each item under [`WRITE_DEADLINE`]; a failed write drops the stream, which
/// frees its place.
pub fn frames<T: Clone + Send + 'static>(
	subscription: Subscription<T>,
	frame: impl Fn( &T ) -> Bytes + Send + 'static,
	still_allowed: impl FnMut() -> bool + Send + 'static,
) -> impl Stream<Item = Result<Bytes , Infallible>> + Send {
	frames_every( subscription , frame , still_allowed , HEARTBEAT )
}

pub( crate ) fn frames_every<T: Clone + Send + 'static>(
	subscription: Subscription<T>,
	frame: impl Fn( &T ) -> Bytes + Send + 'static,
	still_allowed: impl FnMut() -> bool + Send + 'static,
	heartbeat: Duration,
) -> impl Stream<Item = Result<Bytes , Infallible>> + Send {
	struct State<T , F , A> {
		subscription: Subscription<T>,
		frame: F,
		still_allowed: A,
		started: bool,
		heartbeat: Duration,
		next_check: tokio::time::Instant,
	}
	let next_check = tokio::time::Instant::now() + heartbeat;
	let state = State { subscription , frame , still_allowed , started: false , heartbeat , next_check };
	futures_util::stream::unfold( state , |mut state| async move {
		if !state.started {
			state.started = true;
			return Some( ( Ok( opening() ) , state ) );
		}
		// A message does not restart the heartbeat clock: the check must run
		// at least every interval even on a busy stream.
		{
			let wait = tokio::time::sleep_until( state.next_check );
			tokio::pin!( wait );
			tokio::select! {
				next = state.subscription.recv() => match next {
					Some( Event::Message( message ) ) => {
						let bytes = ( state.frame )( &message );
						return Some( ( Ok( bytes ) , state ) );
					}
					Some( Event::Lost ) => return Some( ( Ok( changed_frame() ) , state ) ),
					None => return None,
				},
				_ = &mut wait => {
					if !( state.still_allowed )() {
						return None;
					}
					state.next_check = tokio::time::Instant::now() + state.heartbeat;
					return Some( ( Ok( ping_frame() ) , state ) );
				}
			}
		}
	} )
}

#[cfg( test )]
mod tests {
	use futures_util::StreamExt;

	use super::*;

	#[tokio::test]
	async fn a_published_message_reaches_every_client() {
		let hub = Hub::<u32>::new( 4 );
		let mut first = hub.subscribe().unwrap();
		let mut second = hub.subscribe().unwrap();
		hub.publish( 7 );
		assert_eq!( first.recv().await , Some( Event::Message( 7 ) ) );
		assert_eq!( second.recv().await , Some( Event::Message( 7 ) ) );
	}

	#[tokio::test]
	async fn a_client_gets_only_what_it_wants() {
		let hub = Hub::<u32>::new( 4 );
		let mut evens = hub.subscribe_where( |n| n % 2 == 0 ).unwrap();
		hub.publish( 1 );
		hub.publish( 2 );
		assert_eq!( evens.recv().await , Some( Event::Message( 2 ) ) );
	}

	#[tokio::test]
	async fn one_more_than_the_limit_is_refused_until_a_place_is_freed() {
		let hub = Hub::<u32>::new( 2 );
		let first = hub.subscribe().unwrap();
		let _second = hub.subscribe().unwrap();
		assert_eq!( hub.subscribe().err() , Some( Refused::Full ) );
		drop( first );
		assert!( hub.subscribe().is_ok() );
	}

	#[tokio::test]
	async fn a_full_queue_drops_the_nudge_and_tells_the_client_once_it_is_empty() {
		let hub = Hub::<u32>::new( 1 );
		let mut client = hub.subscribe().unwrap();
		for number in 0..CLIENT_QUEUE as u32 + 5 {
			hub.publish( number );
		}
		for number in 0..CLIENT_QUEUE as u32 {
			assert_eq!( client.recv().await , Some( Event::Message( number ) ) );
		}
		assert_eq!( client.recv().await , Some( Event::Lost ) );
		// Told once, not again.
		hub.publish( 99 );
		assert_eq!( client.recv().await , Some( Event::Message( 99 ) ) );
	}

	#[tokio::test]
	async fn publishing_never_waits_for_a_stalled_client() {
		let hub = Hub::<u32>::new( 1 );
		let _stalled = hub.subscribe().unwrap();
		let started = std::time::Instant::now();
		for number in 0..10_000 {
			hub.publish( number );
		}
		assert!( started.elapsed() < Duration::from_secs( 2 ) );
	}

	#[tokio::test]
	async fn closing_ends_waiting_clients_and_refuses_new_ones() {
		let hub = Hub::<u32>::new( 2 );
		let mut client = hub.subscribe().unwrap();
		let waiting = tokio::spawn( async move { client.recv().await } );
		tokio::task::yield_now().await;
		hub.close();
		assert_eq!( waiting.await.unwrap() , None );
		assert_eq!( hub.subscribe().err() , Some( Refused::Closed ) );
	}

	#[tokio::test]
	async fn a_stream_opens_with_retry_and_a_changed_frame() {
		let hub = Hub::<u32>::new( 1 );
		let client = hub.subscribe().unwrap();
		let stream = frames( client , |n| event_frame( "change" , &n.to_string() ) , || true );
		tokio::pin!( stream );
		let first = stream.next().await.unwrap().unwrap();
		assert_eq!( &first[ .. ] , b"retry: 5000\n\nevent: changed\ndata: 1\n\n" );
		hub.publish( 5 );
		let second = stream.next().await.unwrap().unwrap();
		assert_eq!( &second[ .. ] , b"event: change\ndata: 5\n\n" );
	}

	#[tokio::test]
	async fn a_heartbeat_checks_access_and_the_stream_ends_when_it_says_no() {
		let hub = Hub::<u32>::new( 1 );
		let client = hub.subscribe().unwrap();
		let checks = Arc::new( AtomicU64::new( 0 ) );
		let counted = checks.clone();
		let stream = frames_every(
			client,
			|_| changed_frame(),
			move || counted.fetch_add( 1 , Ordering::Relaxed ) < 1,
			Duration::from_millis( 20 ),
		);
		tokio::pin!( stream );
		stream.next().await;
		assert_eq!( &stream.next().await.unwrap().unwrap()[ .. ] , b": ping\n\n" );
		assert!( stream.next().await.is_none() );
		assert_eq!( checks.load( Ordering::Relaxed ) , 2 );
	}

	#[tokio::test]
	async fn nudges_are_sent_at_most_once_per_interval_and_the_last_one_is_not_lost() {
		let hub = Hub::<()>::new( 1 );
		let mut client = hub.subscribe().unwrap();
		let nudge = Nudge::start( hub.clone() , Duration::from_millis( 200 ) );
		let wait = Duration::from_secs( 5 );
		nudge.nudge();
		let sent = tokio::time::timeout( wait , client.recv() ).await.unwrap();
		assert_eq!( sent , Some( Event::Message( () ) ) );
		// Three more inside the interval make one more, after it.
		let started = std::time::Instant::now();
		for _ in 0..3 {
			nudge.nudge();
		}
		let sent = tokio::time::timeout( wait , client.recv() ).await.unwrap();
		assert_eq!( sent , Some( Event::Message( () ) ) );
		assert!( started.elapsed() >= Duration::from_millis( 150 ) );
		let quiet = tokio::time::timeout( Duration::from_millis( 500 ) , client.recv() ).await;
		assert!( quiet.is_err() , "an idle log sends nothing" );
		hub.close();
	}

	#[tokio::test]
	async fn closing_the_hub_ends_the_stream() {
		let hub = Hub::<u32>::new( 1 );
		let client = hub.subscribe().unwrap();
		let stream = frames( client , |_| changed_frame() , || true );
		tokio::pin!( stream );
		stream.next().await;
		hub.close();
		assert!( stream.next().await.is_none() );
	}
}
