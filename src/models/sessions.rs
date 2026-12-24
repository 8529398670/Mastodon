//! Browser sessions and the one way into them (AUTH-6 to AUTH-13).

use serde::{ Deserialize , Serialize };

use super::credentials::{ self , Marks };
use super::owner::{ self , Act };
use super::{ By , Kind , Role , User , api_keys , users , view_links };
use crate::db::{ SESSIONS , Tx };
use crate::encryption;
use crate::errors::{ Result , code , forbidden , invalid , not_found };
use crate::time::Time;

/// How often a session in use is written to (AUTH-9).
const RENEW_EVERY_SECONDS: i64 = 15 * 60;

/// The longest label for a device (AUTH-13).
pub const LABEL_MAX_CHARS: usize = 80;

/// The longest User-Agent kept (AUTH-13).
const USER_AGENT_MAX_CHARS: usize = 256;

/// One signed-in browser, as it is stored under its id.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Session {
	pub id: String,
	pub user_id: u64,
	pub secret_hash: String,
	pub csrf_token: String,
	pub created_at: Option<Time>,
	pub expires_at: Option<Time>,
	pub last_seen_at: Option<Time>,
	pub ip: String,
	pub user_agent: String,
	pub label: String,
	/// The API key whose login link opened it.
	pub minted_by_key: String,
	/// The admin who reissued that link.
	pub issued_by: u64,
	/// The view link that opened it: a read-only visit (AUTH-66).
	pub view_link_id: String,
}

/// The settings a sign-in and a renewal read from `auth.*`.
#[derive( Debug , Clone , Copy )]
pub struct Policy {
	pub session_ttl_seconds: i64,
	pub session_max_age_seconds: i64,
	/// `auth.two_factor`: whether an account with two-factor on is asked.
	pub two_factor: bool,
	/// `auth.passwords`: whether a password counts as a way in.
	pub passwords: bool,
}

/// A session just made. The credential is shown once, to be sealed into the
/// cookie.
#[derive( Debug , Clone )]
pub struct Created {
	pub session: Session,
	pub credential: String,
}

/// What the first factor led to (AUTH-12).
#[derive( Debug , Clone )]
pub enum SignIn {
	Session( Created ),
	/// Two-factor is on: the code is asked for, and no session exists yet.
	Challenge( super::two_factor::Issued ),
}

/// A live session with the account behind it.
#[derive( Debug , Clone )]
pub struct Found {
	pub session: Session,
	pub user: User,
	/// The role the request acts with: viewer for a view link (AUTH-66).
	pub role: Role,
}

/// What a lookup of a cookie's credential found.
#[derive( Debug , Clone )]
pub enum Lookup {
	Live( Box<Found> ),
	/// Past its end: delete it when a write is at hand (AUTH-8).
	Expired( String ),
	/// Anything else: all answer alike (AUTH-5).
	Dead,
}

/// The one function every way of signing in ends in, inside the transaction
/// that spent the first factor (AUTH-12). It refuses a service account, and for
/// an account with two-factor on stores a challenge instead of a session.
/// `replacing` is the session the browser held, which is deleted (AUTH-10) once
/// a session is made.
pub fn sign_in(
	tx: &Tx,
	policy: &Policy,
	user: &User,
	marks: &Marks,
	replacing: Option<&str>,
) -> Result<SignIn> {
	if user.kind == Kind::Service {
		return Err( forbidden(
			code::SERVICE_ACCOUNT,
			"a service account has API keys only, and is never signed into",
		)
		.into() );
	}
	if policy.two_factor && !user.totp_secret.is_empty() {
		return Ok( SignIn::Challenge( super::two_factor::start_challenge( tx , user , marks )? ) );
	}
	Ok( SignIn::Session( open( tx , policy , user , marks , replacing )? ) )
}

/// Makes the session after two-factor, or when none is asked. Private to the
/// models: a way in is [`sign_in`].
pub( super ) fn open(
	tx: &Tx,
	policy: &Policy,
	user: &User,
	marks: &Marks,
	replacing: Option<&str>,
) -> Result<Created> {
	if let Some( old ) = replacing {
		delete( tx , old )?;
	}
	create( tx , policy , user.id , marks , "" , None )
}

/// Makes a session. `end_cap` is a time it may not outlast: a view link's end.
pub( super ) fn create(
	tx: &Tx,
	policy: &Policy,
	user_id: u64,
	marks: &Marks,
	view_link_id: &str,
	end_cap: Option<Time>,
) -> Result<Created> {
	let now = Time::now();
	let secret = encryption::random_token::<32>();
	let id = encryption::random_token::<16>();
	let mut expires_at = next_end( policy , now , now );
	if let Some( cap ) = end_cap {
		expires_at = expires_at.min( cap );
	}
	let session = Session {
		id: id.clone(),
		user_id,
		secret_hash: encryption::hash_token( &secret ),
		csrf_token: encryption::random_token::<24>(),
		created_at: Some( now ),
		expires_at: Some( expires_at ),
		last_seen_at: Some( now ),
		minted_by_key: marks.minted_by_key.clone(),
		issued_by: marks.issued_by,
		view_link_id: view_link_id.to_string(),
		..Session::default()
	};
	tx.put( SESSIONS , &id , &session )?;
	Ok( Created { credential: credentials::join( &id , &secret ) , session } )
}

/// `min(now + ttl, created + max age)` (AUTH-9).
fn next_end( policy: &Policy , now: Time , created: Time ) -> Time {
	now.plus_seconds( policy.session_ttl_seconds )
		.min( created.plus_seconds( policy.session_max_age_seconds ) )
}

/// Finds the session a credential names, if it is live (AUTH-8): the secret
/// matches, it has not ended, its account is enabled, and a key-born session's
/// key still works.
pub fn lookup( tx: &Tx , credential: &str ) -> Result<Lookup> {
	let Some( parts ) = credentials::parse( credential ) else { return Ok( Lookup::Dead ) };
	let Some( session ) = tx.get::<Session>( SESSIONS , parts.id )? else { return Ok( Lookup::Dead ) };
	if !encryption::token_matches( parts.secret , &session.secret_hash ) {
		return Ok( Lookup::Dead );
	}
	if session.expires_at.is_none_or( |end| end < Time::now() ) {
		return Ok( Lookup::Expired( session.id ) );
	}
	let Some( user ) = users::get( tx , session.user_id )? else { return Ok( Lookup::Dead ) };
	if !user.is_live() {
		return Ok( Lookup::Dead );
	}
	if !session.minted_by_key.is_empty() {
		let live = match api_keys::get( tx , &session.minted_by_key )? {
			Some( key ) => api_keys::is_live( tx , &key )?,
			None => false,
		};
		if !live {
			return Ok( Lookup::Dead );
		}
	}
	let role = if session.view_link_id.is_empty() { user.role } else { Role::Viewer };
	Ok( Lookup::Live( Box::new( Found { session , user , role } ) ) )
}

/// Whether a session is due a write: last seen unset, or 15 minutes ago or
/// more (AUTH-9).
pub fn needs_renewal( session: &Session ) -> bool {
	session.last_seen_at.is_none_or( |seen| Time::now().seconds_since( seen ) >= RENEW_EVERY_SECONDS )
}

/// Writes last seen and slides the end, at most once every 15 minutes
/// (AUTH-9). Answers the new end when it moved, so the cookie is sent again.
/// A reply a shared cache may keep must not call this.
pub fn renew( tx: &Tx , policy: &Policy , session_id: &str ) -> Result<Option<Time>> {
	let now = Time::now();
	let Some( session ) = tx.get::<Session>( SESSIONS , session_id )? else { return Ok( None ) };
	if !needs_renewal( &session ) {
		return Ok( None );
	}
	let created = session.created_at.unwrap_or( now );
	let mut end = next_end( policy , now , created );
	if !session.view_link_id.is_empty() {
		// A view never outlasts its link.
		if let Some( link ) = view_links::get( tx , &session.view_link_id )?
			&& let Some( link_end ) = link.expires_at
		{
			end = end.min( link_end );
		}
	}
	let mut moved = None;
	tx.update::<Session>( SESSIONS , session_id , |session| {
		session.last_seen_at = Some( now );
		if session.expires_at.is_none_or( |old| end > old ) {
			session.expires_at = Some( end );
			moved = Some( end );
		}
		Ok( () )
	} )?;
	Ok( moved )
}

pub fn get( tx: &Tx , id: &str ) -> Result<Option<Session>> {
	tx.get( SESSIONS , id )
}

/// Deletes a session record (sign out, AUTH-11). Answers whether it was there.
pub fn delete( tx: &Tx , id: &str ) -> Result<bool> {
	tx.delete( SESSIONS , id )
}

/// Records the client of a session right after sign-in. An update, never an
/// insert, so it cannot bring back a session ended meanwhile (AUTH-13).
pub fn record_client( tx: &Tx , id: &str , ip: &str , user_agent: &str ) -> Result<()> {
	let user_agent: String = user_agent.chars().take( USER_AGENT_MAX_CHARS ).collect();
	tx.update::<Session>( SESSIONS , id , |session| {
		session.ip = ip.to_string();
		session.user_agent = user_agent;
		Ok( () )
	} )?;
	Ok( () )
}

/// The account's live sessions, newest first.
pub fn list( tx: &Tx , user_id: u64 ) -> Result<Vec<Session>> {
	let now = Time::now();
	let mut found: Vec<Session> = tx
		.list::<Session>( SESSIONS )?
		.into_iter()
		.filter( |session| {
			session.user_id == user_id && session.expires_at.is_some_and( |end| end >= now )
		} )
		.collect();
	found.sort_by( |a , b| b.created_at.cmp( &a.created_at ) );
	Ok( found )
}

fn clean_label( label: &str ) -> Result<String> {
	let label = label.trim();
	if label.chars().count() > LABEL_MAX_CHARS {
		return Err( invalid( format!( "a label is at most {LABEL_MAX_CHARS} characters" ) ).into() );
	}
	Ok( label.to_string() )
}

/// Names one of the account's own devices; an empty label clears it. A session
/// that is not the account's answers like one that does not exist (AUTH-13).
/// `expect`, when given, is the label the caller believes is stored.
pub fn set_label( tx: &Tx , user_id: u64 , session_id: &str , label: &str ) -> Result<Session> {
	let label = clean_label( label )?;
	let own = get( tx , session_id )?.is_some_and( |session| session.user_id == user_id );
	if !own {
		return Err( not_found( "not found" ).into() );
	}
	let updated = tx.update::<Session>( SESSIONS , session_id , |session| {
		session.label = label;
		Ok( () )
	} )?;
	updated.ok_or_else( || not_found( "not found" ).into() )
}

/// Ends one of the account's own sessions. The one the request came with is
/// refused: signing out does that properly (AUTH-13).
pub fn revoke_own( tx: &Tx , user_id: u64 , session_id: &str , current: Option<&str> ) -> Result<()> {
	if current == Some( session_id ) {
		return Err( invalid( "use sign out for this device" ).into() );
	}
	end_of_user( tx , user_id , session_id )
}

/// An admin ending one device of another account (AUTH-26).
pub fn revoke_for( tx: &Tx , by: &By , user_id: u64 , session_id: &str ) -> Result<()> {
	owner::guard_id( tx , by , user_id , Act::Other )?;
	end_of_user( tx , user_id , session_id )
}

fn end_of_user( tx: &Tx , user_id: u64 , session_id: &str ) -> Result<()> {
	let own = get( tx , session_id )?.is_some_and( |session| session.user_id == user_id );
	if !own {
		return Err( not_found( "not found" ).into() );
	}
	delete( tx , session_id )?;
	Ok( () )
}

/// Ends all the account's sessions but `keep` (the current one; none for a key).
pub fn revoke_others( tx: &Tx , user_id: u64 , keep: Option<&str> ) -> Result<usize> {
	Ok( tx.delete_where::<Session>( SESSIONS , |session| {
		session.user_id == user_id && Some( session.id.as_str() ) != keep
	} )? )
}

/// Ends every session of the account.
pub fn end_all_for_user( tx: &Tx , user_id: u64 ) -> Result<usize> {
	Ok( tx.delete_where::<Session>( SESSIONS , |session| session.user_id == user_id )? )
}

/// Ends the sessions opened by a key's login links (KEY-22).
pub fn end_made_by_key( tx: &Tx , key_id: &str ) -> Result<usize> {
	Ok( tx.delete_where::<Session>( SESSIONS , |session| session.minted_by_key == key_id )? )
}

/// Ends the sessions a view link opened (AUTH-67).
pub fn end_of_view_link( tx: &Tx , link_id: &str ) -> Result<usize> {
	Ok( tx.delete_where::<Session>( SESSIONS , |session| session.view_link_id == link_id )? )
}

/// Drops sessions past their end (DATA-20).
pub fn purge( tx: &Tx ) -> Result<usize> {
	let now = Time::now();
	Ok( tx.delete_where::<Session>( SESSIONS , |session| {
		session.expires_at.is_none_or( |end| end < now )
	} )? )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::credentials::test_support::{ account , by , policy , store };

	fn sign_in_session( store: &crate::db::Store , user: &User ) -> Created {
		store
			.write( |tx| match sign_in( tx , &policy() , user , &Marks::default() , None )? {
				SignIn::Session( created ) => Ok( created ),
				#[allow( unreachable_patterns )]
				_ => panic!( "a challenge" ),
			} )
			.unwrap()
	}

	#[test]
	fn a_session_is_found_by_its_credential() {
		let ( _folder , store ) = store();
		let user = account( &store , "Ann" , Role::User );
		let created = sign_in_session( &store , &user );
		let found = store.read( |tx| lookup( tx , &created.credential ) ).unwrap();
		match found {
			Lookup::Live( found ) => {
				assert_eq!( found.user.id , user.id );
				assert_eq!( found.role , Role::User );
			}
			other => panic!( "not live: {other:?}" ),
		}
	}

	#[test]
	fn a_wrong_secret_or_shape_is_dead() {
		let ( _folder , store ) = store();
		let user = account( &store , "Ann" , Role::User );
		let created = sign_in_session( &store , &user );
		let id = created.session.id.clone();
		for text in [ format!( "{id}.wrong" ) , id.clone() , "nonsense".into() , String::new() ] {
			let found = store.read( |tx| lookup( tx , &text ) ).unwrap();
			assert!( matches!( found , Lookup::Dead ) , "{text}" );
		}
	}

	#[test]
	fn an_ended_session_is_reported_expired_for_deletion() {
		let ( _folder , store ) = store();
		let user = account( &store , "Ann" , Role::User );
		let created = sign_in_session( &store , &user );
		store
			.write( |tx| {
				tx.update::<Session>( SESSIONS , &created.session.id , |s| {
					s.expires_at = Some( Time::now().plus_seconds( -5 ) );
					Ok( () )
				} )
			} )
			.unwrap();
		let found = store.read( |tx| lookup( tx , &created.credential ) ).unwrap();
		assert!( matches!( found , Lookup::Expired( _ ) ) );
	}

	#[test]
	fn a_disabled_account_has_no_live_session() {
		let ( _folder , store ) = store();
		let user = account( &store , "Ann" , Role::User );
		let created = sign_in_session( &store , &user );
		store
			.write( |tx| {
				tx.update::<User>( crate::db::USERS , user.id , |u| {
					u.disabled_at = Some( Time::now() );
					Ok( () )
				} )
			} )
			.unwrap();
		assert!( matches!( store.read( |tx| lookup( tx , &created.credential ) ).unwrap() , Lookup::Dead ) );
	}

	#[test]
	fn the_end_never_passes_the_maximum_age() {
		let ( _folder , store ) = store();
		let user = account( &store , "Ann" , Role::User );
		let created = sign_in_session( &store , &user );
		let end = created.session.expires_at.unwrap();
		let created_at = created.session.created_at.unwrap();
		assert!( end.seconds_since( created_at ) <= 3600 );
		// Use it 20 minutes into a 2 hour life: the end slides, to the cap.
		store
			.write( |tx| {
				tx.update::<Session>( SESSIONS , &created.session.id , |s| {
					s.created_at = Some( created_at.plus_seconds( -6000 ) );
					s.last_seen_at = Some( created_at.plus_seconds( -1200 ) );
					s.expires_at = Some( created_at.plus_seconds( 60 ) );
					Ok( () )
				} )
			} )
			.unwrap();
		let moved = store.write( |tx| renew( tx , &policy() , &created.session.id ) ).unwrap();
		let moved = moved.expect( "the end moved" );
		assert_eq!( moved.unix() , created_at.plus_seconds( -6000 ).plus_seconds( 7200 ).unix() );
	}

	#[test]
	fn renewal_is_written_at_most_every_fifteen_minutes() {
		let ( _folder , store ) = store();
		let user = account( &store , "Ann" , Role::User );
		let created = sign_in_session( &store , &user );
		let moved = store.write( |tx| renew( tx , &policy() , &created.session.id ) ).unwrap();
		assert!( moved.is_none() );
	}

	#[test]
	fn signing_in_again_deletes_the_old_session() {
		let ( _folder , store ) = store();
		let user = account( &store , "Ann" , Role::User );
		let first = sign_in_session( &store , &user );
		store
			.write( |tx| sign_in( tx , &policy() , &user , &Marks::default() , Some( &first.session.id ) ) )
			.unwrap();
		assert!( store.read( |tx| get( tx , &first.session.id ) ).unwrap().is_none() );
	}

	#[test]
	fn a_service_account_is_never_signed_in() {
		let ( _folder , store ) = store();
		let user = User { id: 9 , kind: Kind::Service , role: Role::Admin , ..User::default() };
		let err = store
			.write( |tx| sign_in( tx , &policy() , &user , &Marks::default() , None ).map( |_| () ) )
			.unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().sent_code() , Some( "service_account" ) );
	}

	#[test]
	fn a_session_that_is_not_yours_answers_like_one_that_is_not_there() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let bob = account( &store , "Bob" , Role::User );
		let created = sign_in_session( &store , &ann );
		let id = created.session.id.clone();
		let other = store.write( |tx| set_label( tx , bob.id , &id , "x" ) ).unwrap_err();
		let missing = store.write( |tx| set_label( tx , bob.id , "nope" , "x" ) ).unwrap_err();
		let ( a , b ) = (
			crate::errors::as_refusal( &other ).unwrap().clone(),
			crate::errors::as_refusal( &missing ).unwrap().clone(),
		);
		assert_eq!( ( a.status , a.message ) , ( b.status , b.message ) );
	}

	#[test]
	fn a_label_is_trimmed_and_limited() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let created = sign_in_session( &store , &ann );
		let id = created.session.id.clone();
		let labelled = store.write( |tx| set_label( tx , ann.id , &id , "  phone " ) ).unwrap();
		assert_eq!( labelled.label , "phone" );
		let long = "x".repeat( 81 );
		assert!( store.write( |tx| set_label( tx , ann.id , &id , &long ) ).is_err() );
	}

	#[test]
	fn the_current_device_cannot_be_ended_from_the_list() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let created = sign_in_session( &store , &ann );
		let id = created.session.id.clone();
		let err = store.write( |tx| revoke_own( tx , ann.id , &id , Some( &id ) ) ).unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().status , 400 );
	}

	#[test]
	fn sessions_list_newest_first_and_others_can_be_ended() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let first = sign_in_session( &store , &ann );
		store
			.write( |tx| {
				tx.update::<Session>( SESSIONS , &first.session.id , |s| {
					s.created_at = Some( Time::now().plus_seconds( -100 ) );
					Ok( () )
				} )
			} )
			.unwrap();
		let second = sign_in_session( &store , &ann );
		let listed = store.read( |tx| list( tx , ann.id ) ).unwrap();
		assert_eq!( listed[ 0 ].id , second.session.id );
		let ended = store.write( |tx| revoke_others( tx , ann.id , Some( &second.session.id ) ) ).unwrap();
		assert_eq!( ended , 1 );
		let _ = by( &ann );
	}
}
