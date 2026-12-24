//! Signed outbound webhooks (HOOK-1 to HOOK-17): endpoints, an outbox written
//! in the caller's transaction, and the sender one job run calls.

use std::net::{ IpAddr , Ipv4Addr , Ipv6Addr , SocketAddr };
use std::sync::Arc;
use std::sync::atomic::{ AtomicBool , Ordering };
use std::time::Duration;

use macros::schema;
use serde_json::{ Map , Value , json };
use tokio::sync::Notify;

use super::soft_delete::{ self , SoftDelete };
use super::{ ApiKey , By , User , owner };
use crate::db::{ API_KEYS , SealedField , Store , Tx , USERS , WEBHOOK_DELIVERIES , WEBHOOKS };
use crate::encryption;
use crate::errors::{ Result , conflict , invalid , not_found };
use crate::time::{ self , Time };

/// The events (HOOK-3). To add one, append it here and emit it where it
/// happens.
pub mod event {
	pub const USER_CREATED: &str = "user.created";
	pub const USER_DISABLED: &str = "user.disabled";
	pub const USER_DELETED: &str = "user.deleted";
	pub const USER_DATA_COPIED: &str = "user.data_copied";
	pub const USER_EXPORTED: &str = "user.exported";
	pub const USER_IMPORTED: &str = "user.imported";
	pub const MIRROR_CREATED: &str = "mirror.created";
	pub const MIRROR_DELETED: &str = "mirror.deleted";
	pub const API_KEY_CREATED: &str = "api_key.created";
	pub const API_KEY_REVOKED: &str = "api_key.revoked";
	pub const INVITE_LINK_CREATED: &str = "invite_link.created";
	pub const INVITE_LINK_REVOKED: &str = "invite_link.revoked";
	pub const JOB_FAILED: &str = "job.failed";
	pub const FILE_UPLOADED: &str = "file.uploaded";
	pub const FILE_DELETED: &str = "file.deleted";
	/// Only for a test send; never subscribable.
	pub const WEBHOOK_TEST: &str = "webhook.test";

	/// Every subscribable event, in the order the spec lists them.
	pub const ALL: &[ &str ] = &[
		USER_CREATED,
		USER_DISABLED,
		USER_DELETED,
		USER_DATA_COPIED,
		USER_EXPORTED,
		USER_IMPORTED,
		MIRROR_CREATED,
		MIRROR_DELETED,
		API_KEY_CREATED,
		API_KEY_REVOKED,
		INVITE_LINK_CREATED,
		INVITE_LINK_REVOKED,
		JOB_FAILED,
		FILE_UPLOADED,
		FILE_DELETED,
	];
}

/// Subscribes to every event but the test one.
pub const ALL_EVENTS: &str = "*";

const NAME_MAX: usize = 80;
const URL_MAX: usize = 2000;
const SENDS_PER_RUN: usize = 50;
const DELIVERY_KEEP_SECONDS: i64 = 7 * 24 * 3600;
/// The wait after failed attempt 1 to 5; a sixth failure is the last (HOOK-11).
const BACKOFF_SECONDS: [ i64; 5 ] = [ 60 , 5 * 60 , 30 * 60 , 2 * 3600 , 12 * 3600 ];

/// The field rotation re-seals (DATA-29).
pub const SEALED_FIELD: SealedField =
	SealedField { bucket: WEBHOOKS , field: "secret" , purpose: "webhooks" };

/// `webhooks:` in the config.
#[derive( Debug , Clone , Copy )]
pub struct Settings {
	pub timeout_seconds: u64,
	pub allow_private_targets: bool,
}

impl Default for Settings {
	fn default() -> Settings {
		Settings { timeout_seconds: 10 , allow_private_targets: false }
	}
}

static ENABLED: AtomicBool = AtomicBool::new( true );
static WAKE: Notify = Notify::const_new();

/// Tells `emit` whether the feature is on. The config's live reload calls it
/// with `webhooks.enabled` (HOOK-1): off, no event is queued.
pub fn set_enabled( enabled: bool ) {
	ENABLED.store( enabled , Ordering::Relaxed );
}

/// Resolves when an event has been queued: the job's loop waits on it as well
/// as on its interval, so a delivery goes out within moments (HOOK-6).
pub async fn queued() {
	WAKE.notified().await;
}

fn wake() {
	WAKE.notify_one();
}

// ---------------------------------------------------------------------------
// Records

/// One endpoint, as it is stored (`webhooks` bucket).
#[derive( Debug , Clone , Default , serde::Serialize , serde::Deserialize )]
#[serde( default )]
pub struct Webhook {
	pub id: String,
	pub name: String,
	pub url: String,
	pub events: Vec<String>,
	/// The signing secret, sealed with the `webhooks` subkey.
	pub secret: String,
	pub enabled: bool,
	pub created_by: u64,
	pub created_at: Option<Time>,
	#[serde( deserialize_with = "time::never" )]
	pub deleted_at: Option<Time>,
	pub deleted_by: u64,
}

impl soft_delete::SoftDelete for Webhook {
	fn deleted_at( &self ) -> Option<Time> {
		self.deleted_at
	}

	fn deleted_by( &self ) -> u64 {
		self.deleted_by
	}

	fn set_deleted( &mut self , at: Option<Time> , by: u64 ) {
		self.deleted_at = at;
		self.deleted_by = by;
	}
}

impl Webhook {
	/// Whether an event goes to this endpoint (HOOK-3).
	pub fn wants( &self , event: &str ) -> bool {
		if !self.enabled || self.is_deleted() {
			return false;
		}
		self.events
			.iter()
			.any( |wanted| wanted == event || ( wanted == ALL_EVENTS && event != event::WEBHOOK_TEST ) )
	}

	pub fn view( &self ) -> WebhookView {
		WebhookView {
			id: self.id.clone(),
			name: self.name.clone(),
			url: self.url.clone(),
			events: self.events.clone(),
			enabled: self.enabled,
			created_at: self.created_at.unwrap_or( Time::ZERO ),
		}
	}
}

/// An endpoint as the API shows it: never the secret.
#[schema( name = "Webhook" )]
pub struct WebhookView {
	pub id: String,
	pub name: String,
	pub url: String,
	pub events: Vec<String>,
	pub enabled: bool,
	pub created_at: Time,
}

/// The reply to creating an endpoint or rotating its secret: the only time the
/// secret is shown (HOOK-9).
#[schema( name = "NewWebhook" )]
pub struct NewWebhook {
	#[field( flatten )]
	pub webhook: WebhookView,
	/// `whsec_` and 24 random bytes. Shown once.
	pub secret: String,
}

#[derive( Debug , Clone , Copy , PartialEq , Eq , Default , serde::Serialize , serde::Deserialize )]
#[serde( rename_all = "snake_case" )]
pub enum Status {
	#[default]
	Pending,
	Delivered,
	Failed,
}

/// One event on its way to one endpoint: the outbox row. `body` is exactly the
/// bytes sent, so every attempt signs the same ones (HOOK-5).
#[derive( Debug , Clone , Default , serde::Serialize , serde::Deserialize )]
#[serde( default )]
pub struct Delivery {
	pub id: String,
	pub webhook_id: String,
	pub event: String,
	pub body: String,
	pub status: Status,
	pub attempts: u32,
	pub next_attempt_at: Option<Time>,
	pub last_status: Option<u16>,
	pub last_error: String,
	pub created_at: Option<Time>,
	pub finished_at: Option<Time>,
}

impl Delivery {
	pub fn view( &self ) -> DeliveryView {
		DeliveryView {
			id: self.id.clone(),
			event: self.event.clone(),
			status: self.status.as_str().to_string(),
			attempts: self.attempts,
			next_attempt_at: self.next_attempt_at.unwrap_or( Time::ZERO ),
			last_status: self.last_status,
			last_error: Some( self.last_error.clone() ).filter( |text| !text.is_empty() ),
			created_at: self.created_at.unwrap_or( Time::ZERO ),
			finished_at: self.finished_at,
		}
	}
}

impl Status {
	pub fn as_str( self ) -> &'static str {
		match self {
			Status::Pending => "pending",
			Status::Delivered => "delivered",
			Status::Failed => "failed",
		}
	}
}

/// A delivery as the API lists it: without its body.
#[schema( name = "WebhookDelivery" )]
pub struct DeliveryView {
	pub id: String,
	pub event: String,
	#[field( one_of = [ "pending" , "delivered" , "failed" ] )]
	pub status: String,
	pub attempts: u32,
	pub next_attempt_at: Time,
	#[field( omit )]
	pub last_status: Option<u16>,
	#[field( omit )]
	pub last_error: Option<String>,
	pub created_at: Time,
	#[field( omit )]
	pub finished_at: Option<Time>,
}

// ---------------------------------------------------------------------------
// Targets (HOOK-12, HOOK-13)

const BLOCKED_V4: &[ ( Ipv4Addr , u32 ) ] = &[
	( Ipv4Addr::new( 0 , 0 , 0 , 0 ) , 8 ),
	( Ipv4Addr::new( 10 , 0 , 0 , 0 ) , 8 ),
	( Ipv4Addr::new( 100 , 64 , 0 , 0 ) , 10 ),
	( Ipv4Addr::new( 127 , 0 , 0 , 0 ) , 8 ),
	( Ipv4Addr::new( 169 , 254 , 0 , 0 ) , 16 ),
	( Ipv4Addr::new( 172 , 16 , 0 , 0 ) , 12 ),
	( Ipv4Addr::new( 192 , 0 , 0 , 0 ) , 24 ),
	( Ipv4Addr::new( 192 , 0 , 2 , 0 ) , 24 ),
	( Ipv4Addr::new( 192 , 168 , 0 , 0 ) , 16 ),
	( Ipv4Addr::new( 198 , 18 , 0 , 0 ) , 15 ),
	( Ipv4Addr::new( 198 , 51 , 100 , 0 ) , 24 ),
	( Ipv4Addr::new( 203 , 0 , 113 , 0 ) , 24 ),
	( Ipv4Addr::new( 224 , 0 , 0 , 0 ) , 4 ),
	( Ipv4Addr::new( 240 , 0 , 0 , 0 ) , 4 ),
];

const BLOCKED_V6: &[ ( Ipv6Addr , u32 ) ] = &[
	( Ipv6Addr::UNSPECIFIED , 128 ),
	( Ipv6Addr::LOCALHOST , 128 ),
	( Ipv6Addr::new( 0x64 , 0xff9b , 0 , 0 , 0 , 0 , 0 , 0 ) , 96 ),
	( Ipv6Addr::new( 0x100 , 0 , 0 , 0 , 0 , 0 , 0 , 0 ) , 64 ),
	( Ipv6Addr::new( 0x2001 , 0xdb8 , 0 , 0 , 0 , 0 , 0 , 0 ) , 32 ),
	( Ipv6Addr::new( 0x2002 , 0 , 0 , 0 , 0 , 0 , 0 , 0 ) , 16 ),
	( Ipv6Addr::new( 0xfc00 , 0 , 0 , 0 , 0 , 0 , 0 , 0 ) , 7 ),
	( Ipv6Addr::new( 0xfe80 , 0 , 0 , 0 , 0 , 0 , 0 , 0 ) , 10 ),
	( Ipv6Addr::new( 0xff00 , 0 , 0 , 0 , 0 , 0 , 0 , 0 ) , 8 ),
];

/// Whether an address is off limits. An IPv4 address written as IPv6 is judged
/// as the IPv4 address it is.
pub fn blocked( address: IpAddr ) -> bool {
	match address {
		IpAddr::V4( v4 ) => blocked_v4( v4 ),
		IpAddr::V6( v6 ) => match v6.to_ipv4_mapped() {
			Some( v4 ) => blocked_v4( v4 ),
			None => {
				let bits = u128::from( v6 );
				BLOCKED_V6.iter().any( |( base , length )| {
					let mask = u128::MAX << ( 128 - length );
					bits & mask == u128::from( *base ) & mask
				} )
			}
		},
	}
}

fn blocked_v4( address: Ipv4Addr ) -> bool {
	let bits = u32::from( address );
	BLOCKED_V4.iter().any( |( base , length )| {
		let mask = u32::MAX << ( 32 - length );
		bits & mask == u32::from( *base ) & mask
	} )
}

fn bad_url() -> crate::errors::Refusal {
	invalid( "the url must be a full https address with no username or password" )
}

fn private_target() -> crate::errors::Refusal {
	invalid( "that address is private, and webhooks.allow_private_targets is off" )
}

/// Says whether an address can be used. It runs on save and again before each
/// send, since `allow_private_targets` can change. A host name passes here: what
/// it resolves to is the dialler's check (HOOK-13).
pub( crate ) fn check_url(
	raw: &str,
	allow_private: bool,
) -> std::result::Result<() , crate::errors::Refusal> {
	let parsed = url::Url::parse( raw ).map_err( |_| bad_url() )?;
	// The scheme's own double slash must be followed by a host, not more slashes.
	let after = raw.split_once( "://" ).map_or( "" , |( _ , rest )| rest );
	let authority = after.split( [ '/' , '?' , '#' ] ).next().unwrap_or( "" );
	let has_host = !after.starts_with( [ '/' , '\\' ] ) && !authority.is_empty();
	if !has_host
		|| authority.contains( '@' )
		|| !parsed.username().is_empty()
		|| parsed.password().is_some()
	{
		return Err( bad_url() );
	}
	let scheme_ok = parsed.scheme() == "https" || ( allow_private && parsed.scheme() == "http" );
	let Some( host ) = parsed.host() else { return Err( bad_url() ) };
	if !scheme_ok {
		return Err( bad_url() );
	}
	if allow_private {
		return Ok( () );
	}
	let refused = match host {
		url::Host::Domain( name ) => {
			let name = name.to_lowercase();
			name == "localhost" || name.ends_with( ".localhost" )
		}
		url::Host::Ipv4( address ) => blocked( IpAddr::V4( address ) ),
		url::Host::Ipv6( address ) => blocked( IpAddr::V6( address ) ),
	};
	if refused { Err( private_target() ) } else { Ok( () ) }
}

/// Resolves a name and keeps only the addresses that may be dialled, so the
/// address checked is the address connected to (HOOK-13).
pub( crate ) struct PublicOnly {
	pub( crate ) allow_private: bool,
}

impl reqwest::dns::Resolve for PublicOnly {
	fn resolve( &self , name: reqwest::dns::Name ) -> reqwest::dns::Resolving {
		let allow_private = self.allow_private;
		let host = name.as_str().to_string();
		Box::pin( async move {
			// Not every system knows that these are this machine (RFC 6761).
			if allow_private && host.ends_with( ".localhost" ) {
				let own: reqwest::dns::Addrs =
					Box::new( std::iter::once( SocketAddr::from( ( [ 127 , 0 , 0 , 1 ] , 0 ) ) ) );
				return Ok( own );
			}
			let found = tokio::net::lookup_host( ( host.as_str() , 0 ) ).await?;
			let allowed: Vec<SocketAddr> =
				found.filter( |found| allow_private || !blocked( found.ip() ) ).collect();
			if allowed.is_empty() {
				return Err( private_target().into() );
			}
			let addresses: reqwest::dns::Addrs = Box::new( allowed.into_iter() );
			Ok( addresses )
		} )
	}
}

/// A client with no proxy, no redirects and the checking resolver.
fn client( settings: &Settings ) -> Result<reqwest::Client> {
	let wait = Duration::from_secs( settings.timeout_seconds.clamp( 1 , 60 ) );
	Ok( reqwest::Client::builder()
		.no_proxy()
		.redirect( reqwest::redirect::Policy::none() )
		.timeout( wait )
		.pool_max_idle_per_host( 0 )
		.dns_resolver( Arc::new( PublicOnly { allow_private: settings.allow_private_targets } ) )
		.build()? )
}

// ---------------------------------------------------------------------------
// Signing

/// The `X-Webhook-Signature` value (HOOK-8).
pub fn sign( secret: &str , unix_seconds: i64 , body: &str ) -> String {
	encryption::sign_webhook( secret , unix_seconds , body.as_bytes() )
}

// ---------------------------------------------------------------------------
// Emitting (HOOK-5, HOOK-6)

/// Who caused an event, for the payload's `actor`.
fn actor_of( tx: &Tx , by: &By ) -> Option<Value> {
	let By::Account { id , key } = by else { return None };
	let mut actor = Map::new();
	if *id != 0 {
		actor.insert( "actor_user_id".into() , json!( id ) );
		if let Ok( Some( user ) ) = tx.get::<User>( USERS , *id ) {
			actor.insert( "actor_name".into() , json!( user.display_name ) );
		}
	}
	if !key.is_empty() {
		actor.insert( "actor_key_id".into() , json!( key ) );
		if let Ok( Some( found ) ) = tx.get::<ApiKey>( API_KEYS , key.as_str() ) {
			actor.insert( "actor_key_name".into() , json!( found.name ) );
		}
	}
	( !actor.is_empty() ).then( || Value::Object( actor ) )
}

fn new_delivery( webhook_id: &str , event: &str , data: &Value , actor: Option<&Value> ) -> Delivery {
	let id = encryption::random_token::<12>();
	let now = Time::now();
	let mut payload = Map::new();
	payload.insert( "id".into() , json!( id ) );
	payload.insert( "event".into() , json!( event ) );
	payload.insert( "created_at".into() , json!( now ) );
	payload.insert( "data".into() , data.clone() );
	if let Some( actor ) = actor {
		payload.insert( "actor".into() , actor.clone() );
	}
	Delivery {
		id,
		webhook_id: webhook_id.to_string(),
		event: event.to_string(),
		body: Value::Object( payload ).to_string(),
		status: Status::Pending,
		attempts: 0,
		next_attempt_at: Some( now ),
		last_status: None,
		last_error: String::new(),
		created_at: Some( now ),
		finished_at: None,
	}
}

/// Queues `event` for every endpoint that wants it, in the caller's
/// transaction, then wakes the sender once it is kept. `data` holds ids and
/// labels only. A failure to queue never fails the caller (HOOK-6).
pub fn emit( tx: &Tx , by: &By , event: &str , data: Value ) {
	if !ENABLED.load( Ordering::Relaxed ) {
		return;
	}
	match enqueue( tx , by , event , &data ) {
		Ok( 0 ) => {}
		Ok( _ ) => tx.after_commit( wake ),
		Err( err ) => eprintln!( "[webhooks] could not queue {event}: {err:#}" ),
	}
}

fn enqueue( tx: &Tx , by: &By , event: &str , data: &Value ) -> Result<usize> {
	let actor = actor_of( tx , by );
	let mut queued = 0;
	for hook in tx.list::<Webhook>( WEBHOOKS )? {
		if hook.wants( event ) {
			let delivery = new_delivery( &hook.id , event , data , actor.as_ref() );
			tx.put( WEBHOOK_DELIVERIES , &delivery.id , &delivery )?;
			queued += 1;
		}
	}
	Ok( queued )
}

// ---------------------------------------------------------------------------
// The owner's routes (HOOK-15 to HOOK-17)

fn no_such_webhook() -> crate::errors::Refusal {
	not_found( "no such webhook" )
}

fn load( tx: &Tx , id: &str ) -> Result<Webhook> {
	tx.get::<Webhook>( WEBHOOKS , id )?
		.filter( |hook| !hook.is_deleted() )
		.ok_or_else( || no_such_webhook().into() )
}

/// The events without repeats, in the order given.
fn clean_events( events: &[ String ] ) -> Vec<String> {
	let mut kept: Vec<String> = Vec::new();
	for name in events {
		if !kept.contains( name ) {
			kept.push( name.clone() );
		}
	}
	kept
}

fn name_fits( name: &str ) -> bool {
	( 1..=NAME_MAX ).contains( &name.trim().chars().count() )
}

fn target_fits( url: &str , events: &[ String ] ) -> bool {
	( 1..=URL_MAX ).contains( &url.chars().count() )
		&& !events.is_empty()
		&& events.iter().all( |name| name == ALL_EVENTS || event::ALL.contains( &name.as_str() ) )
}

/// Every endpoint not deleted, in key order.
pub fn list( tx: &Tx ) -> Result<Vec<Webhook>> {
	Ok( tx.list::<Webhook>( WEBHOOKS )?.into_iter().filter( |hook| !hook.is_deleted() ).collect() )
}

pub fn get( tx: &Tx , id: &str ) -> Result<Webhook> {
	load( tx , id )
}

fn new_secret() -> String {
	format!( "whsec_{}" , encryption::random_token::<24>() )
}

/// Makes an endpoint and answers it with its secret, which is shown once.
pub fn create(
	tx: &Tx,
	settings: &Settings,
	by: &By,
	name: &str,
	url: &str,
	events: &[ String ],
) -> Result<NewWebhook> {
	owner::require_owner( tx , by )?;
	let events = clean_events( events );
	if !name_fits( name ) || !target_fits( url , &events ) {
		return Err( invalid(
			"name must be 1-80 characters, the url at most 2000, and at least one known event picked",
		)
		.into() );
	}
	check_url( url , settings.allow_private_targets )?;
	let secret = new_secret();
	let hook = Webhook {
		id: encryption::random_token::<12>(),
		name: name.trim().to_string(),
		url: url.to_string(),
		events,
		secret: tx.key( "webhooks" ).seal_text( &secret ),
		enabled: true,
		created_by: by.id(),
		created_at: Some( Time::now() ),
		deleted_at: None,
		deleted_by: 0,
	};
	tx.put( WEBHOOKS , &hook.id , &hook )?;
	Ok( NewWebhook { webhook: hook.view() , secret } )
}

pub fn set_enabled_for( tx: &Tx , by: &By , id: &str , enabled: bool ) -> Result<Webhook> {
	owner::require_owner( tx , by )?;
	let hook = update( tx , id , |hook| {
		hook.enabled = enabled;
		Ok( () )
	} )?;
	Ok( hook )
}

/// `expect`, when given, is the name the caller thinks it has: a different one
/// is a 409.
pub fn rename( tx: &Tx , by: &By , id: &str , name: &str , expect: Option<&str> ) -> Result<Webhook> {
	owner::require_owner( tx , by )?;
	if !name_fits( name ) {
		return Err( invalid( "name must be 1-80 characters" ).into() );
	}
	let hook = update( tx , id , |hook| {
		if let Some( expected ) = expect
			&& hook.name != expected
		{
			return Err( changed_elsewhere().into() );
		}
		hook.name = name.trim().to_string();
		Ok( () )
	} )?;
	Ok( hook )
}

/// Changes the address and the events. `expect` is the address the caller
/// thinks it has. Deliveries still waiting go to the new address.
pub fn set_target(
	tx: &Tx,
	settings: &Settings,
	by: &By,
	id: &str,
	url: &str,
	events: &[ String ],
	expect: Option<&str>,
) -> Result<Webhook> {
	owner::require_owner( tx , by )?;
	let kept = clean_events( events );
	if !target_fits( url , &kept ) {
		return Err( invalid(
			"the url must be at most 2000 characters, with at least one known event picked",
		)
		.into() );
	}
	check_url( url , settings.allow_private_targets )?;
	let hook = update( tx , id , |hook| {
		if let Some( expected ) = expect
			&& hook.url != expected
		{
			return Err( changed_elsewhere().into() );
		}
		hook.url = url.to_string();
		hook.events = kept.clone();
		Ok( () )
	} )?;
	Ok( hook )
}

/// A new secret replaces the old at once, with no overlap (HOOK-9).
pub fn rotate_secret( tx: &Tx , by: &By , id: &str ) -> Result<NewWebhook> {
	owner::require_owner( tx , by )?;
	let secret = new_secret();
	let sealed = tx.key( "webhooks" ).seal_text( &secret );
	let hook = update( tx , id , |hook| {
		hook.secret = sealed.clone();
		Ok( () )
	} )?;
	Ok( NewWebhook { webhook: hook.view() , secret } )
}

pub fn delete( tx: &Tx , by: &By , id: &str ) -> Result<()> {
	owner::require_owner( tx , by )?;
	update( tx , id , |hook| {
		soft_delete::mark_deleted( hook , by.id() );
		Ok( () )
	} )?;
	Ok( () )
}

/// Puts a deleted endpoint back within the window (DATA-16). Only the owner
/// reaches these routes, so the actor is always an admin.
pub fn restore( tx: &Tx , by: &By , id: &str ) -> Result<Webhook> {
	owner::require_owner( tx , by )?;
	let gone = || not_found( "it is not there to restore" );
	let hook = tx.get::<Webhook>( WEBHOOKS , id )?.ok_or_else( gone )?;
	soft_delete::check_restore( tx , &hook , by )?;
	let hook = tx
		.update::<Webhook>( WEBHOOKS , id , |hook| {
			soft_delete::unmark_deleted( hook );
			Ok( () )
		} )?
		.ok_or_else( gone )?;
	Ok( hook )
}

fn changed_elsewhere() -> crate::errors::Refusal {
	conflict( "the webhook was changed somewhere else in the meantime" )
}

fn update( tx: &Tx , id: &str , change: impl FnOnce( &mut Webhook ) -> Result<()> ) -> Result<Webhook> {
	tx.update::<Webhook>( WEBHOOKS , id , |hook| {
		if hook.is_deleted() {
			return Err( no_such_webhook().into() );
		}
		change( hook )
	} )?
	.ok_or_else( || no_such_webhook().into() )
}

/// Queues a `webhook.test` delivery to one endpoint, whatever it subscribes to
/// and whether or not it is on (HOOK-15).
pub fn send_test( tx: &Tx , by: &By , id: &str ) -> Result<()> {
	owner::require_owner( tx , by )?;
	let hook = load( tx , id )?;
	let delivery =
		new_delivery( &hook.id , event::WEBHOOK_TEST , &json!( { "webhook_id": hook.id } ) , None );
	tx.put( WEBHOOK_DELIVERIES , &delivery.id , &delivery )?;
	tx.after_commit( wake );
	Ok( () )
}

/// An endpoint's deliveries, newest first, without bodies, one page.
pub fn deliveries(
	tx: &Tx,
	id: &str,
	limit: usize,
	offset: usize,
) -> Result<super::page::Page<DeliveryView>> {
	load( tx , id )?;
	let mut rows: Vec<Delivery> = tx
		.list::<Delivery>( WEBHOOK_DELIVERIES )?
		.into_iter()
		.filter( |row| row.webhook_id == id )
		.collect();
	rows.sort_by( |a , b| b.created_at.cmp( &a.created_at ).then_with( || b.id.cmp( &a.id ) ) );
	Ok( super::page::cut( rows.iter().map( Delivery::view ).collect() , limit , offset ) )
}

/// Queues a failed delivery again as a new record with the same body
/// (HOOK-15). The body keeps its payload id, so a receiver can tell it is the
/// same event.
pub fn resend( tx: &Tx , by: &By , id: &str , delivery_id: &str ) -> Result<()> {
	owner::require_owner( tx , by )?;
	load( tx , id )?;
	let original = tx
		.get::<Delivery>( WEBHOOK_DELIVERIES , delivery_id )?
		.filter( |row| row.webhook_id == id )
		.ok_or_else( || not_found( "no such delivery" ) )?;
	if original.status != Status::Failed {
		return Err( conflict( "delivery_not_failed" ).into() );
	}
	let now = Time::now();
	let again = Delivery {
		id: encryption::random_token::<12>(),
		status: Status::Pending,
		attempts: 0,
		next_attempt_at: Some( now ),
		last_status: None,
		last_error: String::new(),
		created_at: Some( now ),
		finished_at: None,
		..original
	};
	tx.put( WEBHOOK_DELIVERIES , &again.id , &again )?;
	tx.after_commit( wake );
	Ok( () )
}

/// What `purge` does for this feature (DATA-20): endpoints deleted past the
/// undo window, deliveries finished more than 7 days ago.
pub fn purge( tx: &Tx ) -> Result<usize> {
	let hooks = tx.delete_where::<Webhook>( WEBHOOKS , |hook| soft_delete::deleted_long_ago( hook ) )?;
	let cutoff = Time::now().plus_seconds( -DELIVERY_KEEP_SECONDS );
	let rows = tx.delete_where::<Delivery>( WEBHOOK_DELIVERIES , |row| {
		row.status != Status::Pending && row.finished_at.is_some_and( |at| at < cutoff )
	} )?;
	Ok( hooks + rows )
}

// ---------------------------------------------------------------------------
// Sending (HOOK-7, HOOK-10, HOOK-11, HOOK-14)

/// How one run went.
#[derive( Debug , Clone , Copy , Default , PartialEq , Eq )]
pub struct Outcome {
	pub sent: usize,
	pub failed: usize,
}

impl Outcome {
	pub fn add( &mut self , other: Outcome ) {
		self.sent += other.sent;
		self.failed += other.failed;
	}

	/// The job's note.
	pub fn note( self ) -> String {
		if self.sent == 0 && self.failed == 0 {
			"nothing to send".to_string()
		} else {
			format!( "sent {}, failed {}" , self.sent , self.failed )
		}
	}
}

/// The note of a run while the feature is off.
pub const SWITCHED_OFF: &str = "switched off";

/// One run of the `webhooks` job on one database: sends at most 50 due
/// deliveries, oldest first. Only trouble with the database is an error; a
/// receiver being down shows on the delivery.
pub async fn send_due( store: &Store , settings: &Settings ) -> Result<Outcome> {
	let now = Time::now();
	let due = store.read( |tx| {
		let mut due: Vec<Delivery> = tx
			.list::<Delivery>( WEBHOOK_DELIVERIES )?
			.into_iter()
			.filter( |row| {
				row.status == Status::Pending && row.next_attempt_at.unwrap_or( Time::ZERO ) <= now
			} )
			.collect();
		due.sort_by( |a , b| a.created_at.cmp( &b.created_at ) );
		due.truncate( SENDS_PER_RUN );
		Ok( due )
	} )?;
	let mut outcome = Outcome::default();
	if due.is_empty() {
		return Ok( outcome );
	}
	let http = client( settings )?;
	for delivery in due {
		let hook =
			store.read( |tx| Ok( tx.get::<Webhook>( WEBHOOKS , delivery.webhook_id.as_str() )? ) )?;
		let secret =
			hook.as_ref().and_then( |hook| store.key( "webhooks" ).open_text( &hook.secret ).ok() );
		let result = attempt( &http , settings , hook.as_ref() , secret.as_deref() , &delivery ).await;
		if result.failure.is_empty() {
			outcome.sent += 1;
		} else {
			outcome.failed += 1;
		}
		store.write( |tx| record_attempt( tx , &delivery.id , &result ) )?;
	}
	Ok( outcome )
}

struct Attempt {
	status: Option<u16>,
	/// Empty when it went through.
	failure: String,
	/// False for a failure waiting will not fix.
	retry: bool,
}

fn gave_up( failure: &str ) -> Attempt {
	Attempt { status: None , failure: failure.to_string() , retry: false }
}

async fn attempt(
	http: &reqwest::Client,
	settings: &Settings,
	hook: Option<&Webhook>,
	secret: Option<&str>,
	delivery: &Delivery,
) -> Attempt {
	let Some( hook ) = hook.filter( |hook| !hook.is_deleted() && hook.enabled ) else {
		return gave_up( "the endpoint is off" );
	};
	if let Err( refusal ) = check_url( &hook.url , settings.allow_private_targets ) {
		return gave_up( &refusal.message );
	}
	let Some( secret ) = secret else {
		return gave_up( "the signing secret could not be read" );
	};
	send( http , hook , secret , delivery ).await
}

/// One POST. A reqwest error quotes the address, which may hold a token, so
/// only the cause is kept (HOOK-17).
async fn send(
	http: &reqwest::Client,
	hook: &Webhook,
	secret: &str,
	delivery: &Delivery,
) -> Attempt {
	let signature = sign( secret , Time::now().unix() , &delivery.body );
	let request = http
		.post( &hook.url )
		.header( "Content-Type" , "application/json" )
		.header( "User-Agent" , "webhooks" )
		.header( "X-Webhook-Event" , &delivery.event )
		.header( "X-Webhook-Delivery" , &delivery.id )
		.header( "X-Webhook-Signature" , signature )
		.body( delivery.body.clone() );
	match request.send().await {
		Ok( response ) => {
			let status = response.status().as_u16();
			let failure = if response.status().is_success() {
				String::new()
			} else {
				format!( "status {status}" )
			};
			Attempt { status: Some( status ) , failure , retry: true }
		}
		Err( err ) => Attempt { status: None , failure: cause_of( err ) , retry: true },
	}
}

pub( crate ) fn cause_of( err: reqwest::Error ) -> String {
	if err.is_timeout() {
		return "timed out".to_string();
	}
	let mut text = String::new();
	let mut source: Option<&( dyn std::error::Error + 'static )> = std::error::Error::source( &err );
	while let Some( inner ) = source {
		text = inner.to_string();
		source = inner.source();
	}
	if text.is_empty() { "the request failed".to_string() } else { text }
}

fn record_attempt( tx: &Tx , delivery_id: &str , result: &Attempt ) -> Result<()> {
	tx.update::<Delivery>( WEBHOOK_DELIVERIES , delivery_id , |delivery| {
		let now = Time::now();
		delivery.attempts += 1;
		delivery.last_status = result.status;
		delivery.last_error = result.failure.clone();
		if result.failure.is_empty() {
			delivery.status = Status::Delivered;
			delivery.finished_at = Some( now );
		} else if let Some( wait ) =
			BACKOFF_SECONDS.get( delivery.attempts as usize - 1 ).filter( |_| result.retry )
		{
			delivery.next_attempt_at = Some( now.plus_seconds( *wait ) );
		} else {
			delivery.status = Status::Failed;
			delivery.finished_at = Some( now );
		}
		Ok( () )
	} )?;
	Ok( () )
}
