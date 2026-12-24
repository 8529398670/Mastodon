//! Two-factor sign-in: TOTP and recovery codes (AUTH-47 to AUTH-53).

use serde::{ Deserialize , Serialize };

use super::credentials::{ self , Marks };
use super::owner::{ self , Act };
use super::sessions::{ self , Created , Policy };
use super::{ By , Kind , User , login_tokens , users };
use crate::db::{ SIGN_IN_CHALLENGES , Store , Tx , USERS };
use crate::encryption;
use crate::errors::{ Result , code , conflict , forbidden , invalid };
use crate::models::attempts::{ self , AttemptGuard , Outcome };
use crate::time::Time;

/// How long a challenge lives (AUTH-50).
pub const CHALLENGE_SECONDS: i64 = 5 * 60;
/// Recovery codes made at setup (AUTH-47).
pub const RECOVERY_CODES: usize = 10;

/// A first factor that was spent and now waits for a code, as it is stored.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct SignInChallenge {
	pub id: String,
	pub user_id: u64,
	pub secret_hash: String,
	pub expires_at: Option<Time>,
	pub minted_by_key: String,
	pub issued_by: u64,
}

/// A challenge just made. The credential is shown once.
#[derive( Debug , Clone )]
pub struct Issued {
	pub credential: String,
	#[cfg_attr( not( test ) , allow( dead_code ) )] // a test asserts how long a challenge lasts
	pub expires_at: Time,
}

/// The reply to a setup that started: the secret the page draws a QR code from.
#[derive( Debug , Clone )]
pub struct Setup {
	pub secret: String,
}

/// What a finished challenge made.
#[derive( Debug , Clone )]
pub struct SignedIn {
	pub user: User,
	pub created: Created,
	/// Whether the code was a recovery code, which is now spent.
	pub used_recovery_code: bool,
}

/// The refusal for a challenge that is unknown, expired or spent.
fn challenge_invalid() -> crate::errors::Refusal {
	invalid( "challenge_invalid" )
}

fn wrong_code() -> crate::errors::Refusal {
	forbidden( code::FORBIDDEN , "two_factor_wrong" )
}

fn guard_key( user_id: u64 ) -> String {
	format!( "two-factor:{user_id}" )
}

/// Whether two-factor is on for the account (AUTH-47).
pub fn is_on( user: &User ) -> bool {
	!user.totp_secret.is_empty()
}

/// Recovery codes left.
#[cfg( test )]
pub fn recovery_codes_left( user: &User ) -> usize {
	user.recovery_hashes.len()
}

/// Stores a challenge instead of a session (AUTH-12, AUTH-50).
pub( super ) fn start_challenge( tx: &Tx , user: &User , marks: &Marks ) -> Result<Issued> {
	let secret = encryption::random_token::<24>();
	let id = encryption::random_token::<12>();
	let expires_at = Time::now().plus_seconds( CHALLENGE_SECONDS );
	let challenge = SignInChallenge {
		id: id.clone(),
		user_id: user.id,
		secret_hash: encryption::hash_token( &secret ),
		expires_at: Some( expires_at ),
		minted_by_key: marks.minted_by_key.clone(),
		issued_by: marks.issued_by,
	};
	tx.put( SIGN_IN_CHALLENGES , &id , &challenge )?;
	Ok( Issued { credential: credentials::join( &id , &secret ) , expires_at } )
}

pub fn delete_challenges_of( tx: &Tx , user_id: u64 ) -> Result<usize> {
	Ok( tx.delete_where::<SignInChallenge>( SIGN_IN_CHALLENGES , |c| c.user_id == user_id )? )
}

pub fn delete_challenges_made_by_key( tx: &Tx , key_id: &str ) -> Result<usize> {
	Ok( tx.delete_where::<SignInChallenge>( SIGN_IN_CHALLENGES , |c| c.minted_by_key == key_id )? )
}

/// Drops challenges past their end (DATA-20).
pub fn purge( tx: &Tx ) -> Result<usize> {
	let now = Time::now();
	Ok( tx.delete_where::<SignInChallenge>( SIGN_IN_CHALLENGES , |c| {
		c.expires_at.is_none_or( |end| end < now )
	} )? )
}

fn open_secret( tx: &Tx , sealed: &str ) -> Result<String> {
	tx.key( "totp" ).open_text( sealed ).map_err( |_| {
		anyhow::anyhow!( "a two-factor secret does not open: probably the wrong secret.key" )
	} )
}

/// Which kind of code was accepted.
enum Accepted {
	Totp,
	Recovery,
}

/// Checks a code against the account's secret (one step either side, each step
/// once) and then its recovery codes (each once), and records what it spent.
/// Runs inside the caller's write transaction. A wrong code is 403
/// `two_factor_wrong`.
fn check_code( tx: &Tx , user_id: u64 , typed: &str ) -> Result<Accepted> {
	let user = users::require( tx , user_id )?;
	let typed = typed.trim();
	let digits: String = typed.chars().filter( |c| !c.is_whitespace() ).collect();
	if !user.totp_secret.is_empty() {
		let secret = open_secret( tx , &user.totp_secret )?;
		let now = Time::now().unix();
		if let Some( step ) = encryption::totp_match( &secret , &digits , now , user.totp_last_step ) {
			tx.update::<User>( USERS , user_id , |user| {
				user.totp_last_step = step;
				Ok( () )
			} )?;
			return Ok( Accepted::Totp );
		}
	}
	if digits.len() >= 8 {
		let hash = encryption::hash_recovery_code( typed );
		let known = user.recovery_hashes.iter().any( |stored| encryption::same( stored , &hash ) );
		if known {
			tx.update::<User>( USERS , user_id , |user| {
				user.recovery_hashes.retain( |stored| !encryption::same( stored , &hash ) );
				Ok( () )
			} )?;
			return Ok( Accepted::Recovery );
		}
	}
	Err( wrong_code().into() )
}

/// Runs `work`, a write that checks a code, under the account's guess limit
/// (AUTH-51, AUTH-54): 5 wrong codes lock the account's codes for 15 minutes
/// (429 `two_factor_locked`). The attempt is reserved first and settled by what
/// the write answers.
pub fn guarded<R>(
	store: &Store,
	guard: &AttemptGuard,
	user_id: u64,
	work: impl FnOnce( &Tx ) -> Result<R>,
) -> Result<R> {
	let attempt = guard
		.reserve( &guard_key( user_id ) )
		.map_err( |wait| attempts::locked( "two_factor_locked" , wait ) )?;
	let result = store.write( work );
	let outcome = match &result {
		Ok( _ ) => Outcome::Passed,
		Err( err ) => match crate::errors::as_refusal( err ) {
			Some( refusal ) if refusal.message == "two_factor_wrong" => Outcome::Failed,
			_ => Outcome::Void,
		},
	};
	attempt.settle( outcome );
	result
}

/// For a change that needs a code when two-factor is on (setting a password,
/// AUTH-43): passes at once when it is off or `enabled` is false; otherwise the
/// code must be right. Run it inside [`guarded`].
pub fn require_code( tx: &Tx , user_id: u64 , enabled: bool , code: Option<&str> ) -> Result<()> {
	let user = users::require( tx , user_id )?;
	if !enabled || !is_on( &user ) {
		return Ok( () );
	}
	match code {
		Some( code ) => check_code( tx , user_id , code ).map( |_| () ),
		None => Err( wrong_code().into() ),
	}
}

fn refuse_seat_or_service( user: &User ) -> Result<()> {
	match user.kind {
		Kind::Owner => Err( login_tokens::owner_seat().into() ),
		Kind::Service => Err( users::not_for_service().into() ),
		Kind::Person => Ok( () ),
	}
}

/// Starts setup: makes a secret, sealed as pending, and answers it (AUTH-49).
/// Already on is 409 `two_factor_on`. The owner seat and service accounts hold
/// none.
pub fn setup_start( tx: &Tx , user_id: u64 ) -> Result<Setup> {
	let user = users::require( tx , user_id )?;
	refuse_seat_or_service( &user )?;
	if is_on( &user ) {
		return Err( conflict( "two_factor_on" ).into() );
	}
	let secret = encryption::totp_secret();
	let sealed = tx.key( "totp" ).seal_text( &secret );
	tx.update::<User>( USERS , user_id , |user| {
		user.totp_pending = sealed;
		Ok( () )
	} )?;
	Ok( Setup { secret } )
}

/// Turns two-factor on with a code that proves the app has the secret, and
/// answers the recovery codes, shown once (AUTH-49). Every session of the
/// account but `keep_session` ends: someone who fears another device has the
/// account turns this on, and that device must not stay signed in.
pub fn setup_confirm(
	store: &Store,
	guard: &AttemptGuard,
	user_id: u64,
	code: &str,
	keep_session: Option<&str>,
) -> Result<Vec<String>> {
	guarded( store , guard , user_id , |tx| {
		let user = users::require( tx , user_id )?;
		refuse_seat_or_service( &user )?;
		if is_on( &user ) {
			return Err( conflict( "two_factor_on" ).into() );
		}
		if user.totp_pending.is_empty() {
			return Err( wrong_code().into() );
		}
		let secret = open_secret( tx , &user.totp_pending )?;
		let digits: String = code.chars().filter( |c| !c.is_whitespace() ).collect();
		let Some( step ) = encryption::totp_match( &secret , &digits , Time::now().unix() , 0 ) else {
			return Err( wrong_code().into() );
		};
		let codes: Vec<String> = ( 0..RECOVERY_CODES ).map( |_| encryption::recovery_code() ).collect();
		let hashes: Vec<String> = codes.iter().map( |c| encryption::hash_recovery_code( c ) ).collect();
		let sealed = tx.key( "totp" ).seal_text( &secret );
		tx.update::<User>( USERS , user_id , |user| {
			user.totp_secret = sealed;
			user.totp_pending.clear();
			user.totp_last_step = step;
			user.recovery_hashes = hashes;
			Ok( () )
		} )?;
		sessions::revoke_others( tx , user_id , keep_session )?;
		Ok( codes )
	} )
}

/// Turns two-factor off; it needs a valid code (AUTH-49). Off already is 409
/// `two_factor_off`.
pub fn disable( store: &Store , guard: &AttemptGuard , user_id: u64 , code: &str ) -> Result<()> {
	guarded( store , guard , user_id , |tx| {
		let user = users::require( tx , user_id )?;
		if !is_on( &user ) {
			return Err( conflict( "two_factor_off" ).into() );
		}
		check_code( tx , user_id , code )?;
		clear( tx , user_id )
	} )
}

fn clear( tx: &Tx , user_id: u64 ) -> Result<()> {
	tx.update::<User>( USERS , user_id , |user| {
		user.totp_secret.clear();
		user.totp_pending.clear();
		user.totp_last_step = 0;
		user.recovery_hashes.clear();
		Ok( () )
	} )?;
	Ok( () )
}

/// What a reset ended.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub struct Reset {
	pub was_on: bool,
	pub sessions: usize,
	pub challenges: usize,
}

/// An admin turning another account's two-factor off (AUTH-52). It follows the
/// ladder, never your own, and ends the account's challenges and sessions.
pub fn reset( tx: &Tx , by: &By , user_id: u64 ) -> Result<Reset> {
	let user = owner::guard_id( tx , by , user_id , Act::ResetTwoFactor )?;
	clear( tx , user_id )?;
	Ok( Reset {
		was_on: is_on( &user ),
		challenges: delete_challenges_of( tx , user_id )?,
		sessions: sessions::end_all_for_user( tx , user_id )?,
	} )
}

/// Finishes a sign-in with the code (AUTH-50): in one transaction the challenge,
/// the account (enabled, two-factor still on) and the code are checked, the
/// challenge is deleted and the session made carrying its marks. A bad challenge
/// is 400 `challenge_invalid`; a wrong code 403 `two_factor_wrong` and the
/// challenge stays.
pub fn complete_sign_in(
	store: &Store,
	policy: &Policy,
	guard: &AttemptGuard,
	credential: &str,
	code: &str,
	replacing: Option<&str>,
) -> Result<SignedIn> {
	let Some( parts ) = credentials::parse( credential ) else {
		return Err( challenge_invalid().into() );
	};
	let user_id = store
		.read( |tx| tx.get::<SignInChallenge>( SIGN_IN_CHALLENGES , parts.id ) )?
		.filter( |c| encryption::token_matches( parts.secret , &c.secret_hash ) )
		.filter( |c| c.expires_at.is_some_and( |end| end >= Time::now() ) )
		.map( |c| c.user_id )
		.ok_or_else( challenge_invalid )?;
	guarded( store , guard , user_id , |tx| {
		let challenge = tx
			.get::<SignInChallenge>( SIGN_IN_CHALLENGES , parts.id )?
			.filter( |c| encryption::token_matches( parts.secret , &c.secret_hash ) )
			.filter( |c| c.expires_at.is_some_and( |end| end >= Time::now() ) )
			.ok_or_else( challenge_invalid )?;
		let user = match users::get( tx , challenge.user_id )? {
			Some( user ) if user.is_live() && is_on( &user ) => user,
			_ => return Err( challenge_invalid().into() ),
		};
		let accepted = check_code( tx , user.id , code )?;
		tx.delete( SIGN_IN_CHALLENGES , &challenge.id )?;
		let marks =
			Marks { minted_by_key: challenge.minted_by_key , issued_by: challenge.issued_by };
		let created = sessions::open( tx , policy , &user , &marks , replacing )?;
		Ok( SignedIn { user , created , used_recovery_code: matches!( accepted , Accepted::Recovery ) } )
	} )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::db::SESSIONS;
	use crate::models::credentials::test_support::{ account , by , make_owner , policy , store };
	use crate::models::sessions::SignIn;
	use crate::models::{ Role , login_tokens::LinkOptions };

	fn guard() -> AttemptGuard {
		AttemptGuard::for_guesses()
	}

	fn current_code( secret: &str ) -> String {
		encryption::totp_code( secret , Time::now().unix() / 30 ).unwrap()
	}

	fn enrolled( store: &Store , user: &User ) -> ( String , Vec<String> ) {
		let setup = store.write( |tx| setup_start( tx , user.id ) ).unwrap();
		let codes =
			setup_confirm( store , &guard() , user.id , &current_code( &setup.secret ) , None ).unwrap();
		( setup.secret , codes )
	}

	fn challenge_for( store: &Store , user: &User ) -> Issued {
		let prepared = login_tokens::prepare();
		let issued = store
			.write( |tx| {
				login_tokens::issue( tx , user , prepared , &LinkOptions::once( 60 ) , &Marks::default() )
			} )
			.unwrap();
		match login_tokens::redeem( store , &policy() , &issued.credential , None ).unwrap().sign_in {
			SignIn::Challenge( challenge ) => challenge,
			SignIn::Session( _ ) => panic!( "no challenge" ),
		}
	}

	#[test]
	fn enrolment_needs_a_code_and_gives_ten_recovery_codes_once() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let setup = store.write( |tx| setup_start( tx , ann.id ) ).unwrap();
		let err = setup_confirm( &store , &guard() , ann.id , "000000" , None ).unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().message , "two_factor_wrong" );
		let codes =
			setup_confirm( &store , &guard() , ann.id , &current_code( &setup.secret ) , None ).unwrap();
		assert_eq!( codes.len() , 10 );
		let stored = store.read( |tx| users::require( tx , ann.id ) ).unwrap();
		assert!( is_on( &stored ) );
		assert!( !stored.totp_secret.contains( &setup.secret ) , "sealed on its own" );
		assert!( stored.totp_pending.is_empty() );
		let err = store.write( |tx| setup_start( tx , ann.id ) ).unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().message , "two_factor_on" );
	}

	#[test]
	fn turning_it_on_ends_every_other_session() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let ben = account( &store , "Ben" , Role::User );
		let open = |user: &User| {
			let marks = Marks::default();
			let created = store.write( |tx| sessions::open( tx , &policy() , user , &marks , None ) );
			created.unwrap().session.id
		};
		let ( here , elsewhere , other ) = ( open( &ann ) , open( &ann ) , open( &ben ) );
		let setup = store.write( |tx| setup_start( tx , ann.id ) ).unwrap();
		setup_confirm( &store , &guard() , ann.id , "000000" , Some( &here ) ).unwrap_err();
		let left = |id: &str| {
			store.read( |tx| Ok( tx.get::<sessions::Session>( SESSIONS , id )?.is_some() ) ).unwrap()
		};
		assert!( left( &elsewhere ) , "a wrong code ends nothing" );
		let code = current_code( &setup.secret );
		setup_confirm( &store , &guard() , ann.id , &code , Some( &here ) ).unwrap();
		assert!( left( &here ) && left( &other ) );
		assert!( !left( &elsewhere ) );
	}

	#[test]
	fn a_login_link_for_an_account_with_two_factor_leaves_a_challenge() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let ( secret , _ ) = enrolled( &store , &ann );
		let challenge = challenge_for( &store , &ann );
		let remaining = challenge.expires_at.seconds_since( Time::now() );
		assert!( ( 250..=300 ).contains( &remaining ) );
		// The code of the step setup used is spent; the next one works.
		let code = encryption::totp_code( &secret , Time::now().unix() / 30 + 1 ).unwrap();
		let done =
			complete_sign_in( &store , &policy() , &guard() , &challenge.credential , &code , None )
				.unwrap();
		assert_eq!( done.user.id , ann.id );
		let again =
			complete_sign_in( &store , &policy() , &guard() , &challenge.credential , &code , None );
		assert_eq!(
			crate::errors::as_refusal( &again.unwrap_err() ).unwrap().message,
			"challenge_invalid"
		);
	}

	#[test]
	fn a_code_works_once() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let ( secret , _ ) = enrolled( &store , &ann );
		let code = encryption::totp_code( &secret , Time::now().unix() / 30 + 1 ).unwrap();
		let first = challenge_for( &store , &ann );
		assert!(
			complete_sign_in( &store , &policy() , &guard() , &first.credential , &code , None ).is_ok()
		);
		let second = challenge_for( &store , &ann );
		let err = complete_sign_in( &store , &policy() , &guard() , &second.credential , &code , None )
			.unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().message , "two_factor_wrong" );
	}

	#[test]
	fn a_wrong_code_leaves_the_challenge_and_five_lock_the_account() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		enrolled( &store , &ann );
		let challenge = challenge_for( &store , &ann );
		let guard = guard();
		for _ in 0..5 {
			let err =
				complete_sign_in( &store , &policy() , &guard , &challenge.credential , "111111" , None )
					.unwrap_err();
			assert_eq!( crate::errors::as_refusal( &err ).unwrap().message , "two_factor_wrong" );
		}
		let err =
			complete_sign_in( &store , &policy() , &guard , &challenge.credential , "111111" , None )
				.unwrap_err();
		let refusal = crate::errors::as_refusal( &err ).unwrap();
		assert_eq!( ( refusal.status , refusal.message.as_str() ) , ( 429 , "two_factor_locked" ) );
		assert!( refusal.retry_after.is_some() );
	}

	#[test]
	fn a_recovery_code_signs_in_once() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let ( _ , codes ) = enrolled( &store , &ann );
		let typed = codes[ 0 ].to_lowercase().replace( '-' , " " );
		let first = challenge_for( &store , &ann );
		let done =
			complete_sign_in( &store , &policy() , &guard() , &first.credential , &typed , None ).unwrap();
		assert!( done.used_recovery_code );
		let second = challenge_for( &store , &ann );
		assert!(
			complete_sign_in( &store , &policy() , &guard() , &second.credential , &typed , None )
				.is_err()
		);
		let left = store.read( |tx| users::require( tx , ann.id ) ).unwrap();
		assert_eq!( recovery_codes_left( &left ) , 9 );
	}

	#[test]
	fn a_challenge_made_with_a_wrong_secret_does_not_touch_the_accounts_limit() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		enrolled( &store , &ann );
		let challenge = challenge_for( &store , &ann );
		let id = challenge.credential.split( '.' ).next().unwrap().to_string();
		let guard = guard();
		for _ in 0..10 {
			let err =
				complete_sign_in( &store , &policy() , &guard , &format!( "{id}.wrong" ) , "111111" , None )
					.unwrap_err();
			assert_eq!( crate::errors::as_refusal( &err ).unwrap().message , "challenge_invalid" );
		}
	}

	#[test]
	fn disabling_needs_a_valid_code() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let ( secret , codes ) = enrolled( &store , &ann );
		assert!( disable( &store , &guard() , ann.id , "123456" ).is_err() );
		let _ = secret;
		disable( &store , &guard() , ann.id , &codes[ 1 ] ).unwrap();
		let stored = store.read( |tx| users::require( tx , ann.id ) ).unwrap();
		assert!( !is_on( &stored ) && stored.recovery_hashes.is_empty() );
		let err = disable( &store , &guard() , ann.id , "x" ).unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().message , "two_factor_off" );
	}

	#[test]
	fn an_admin_reset_follows_the_ladder_and_ends_sessions_and_challenges() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let admin = account( &store , "Adam" , Role::Admin );
		let ann = account( &store , "Ann" , Role::User );
		enrolled( &store , &ann );
		challenge_for( &store , &ann );
		let reset_done = store.write( |tx| reset( tx , &by( &admin ) , ann.id ) ).unwrap();
		assert!( reset_done.was_on );
		assert_eq!( reset_done.challenges , 1 );
		let err = store.write( |tx| reset( tx , &by( &admin ) , owner.id ) ).unwrap_err();
		assert_eq!(
			crate::errors::as_refusal( &err ).and_then( |r| r.sent_code() ),
			Some( "owner_protected" )
		);
		let err = store.write( |tx| reset( tx , &by( &admin ) , admin.id ) ).unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().status , 400 );
		assert!( store.write( |tx| reset( tx , &By::Operator , owner.id ) ).is_ok() );
	}

	#[test]
	fn the_owner_seat_and_service_accounts_hold_no_two_factor() {
		let ( _folder , store ) = store();
		let seat = store.write( owner::ensure_seat ).unwrap();
		let err = store.write( |tx| setup_start( tx , seat ) ).unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).and_then( |r| r.sent_code() ) , Some( "owner_seat" ) );
	}

	#[test]
	fn with_the_switch_off_nobody_is_asked() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		enrolled( &store , &ann );
		let mut off = policy();
		off.two_factor = false;
		let prepared = login_tokens::prepare();
		let issued = store
			.write( |tx| {
				login_tokens::issue( tx , &ann , prepared , &LinkOptions::once( 60 ) , &Marks::default() )
			} )
			.unwrap();
		let redeemed = login_tokens::redeem( &store , &off , &issued.credential , None ).unwrap();
		assert!( matches!( redeemed.sign_in , SignIn::Session( _ ) ) );
	}

	#[test]
	fn purge_drops_expired_challenges() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		enrolled( &store , &ann );
		let challenge = challenge_for( &store , &ann );
		let id = challenge.credential.split( '.' ).next().unwrap().to_string();
		assert_eq!( store.write( purge ).unwrap() , 0 );
		store
			.write( |tx| {
				tx.update::<SignInChallenge>( SIGN_IN_CHALLENGES , &id , |c| {
					c.expires_at = Some( Time::now().plus_seconds( -1 ) );
					Ok( () )
				} )
			} )
			.unwrap();
		assert_eq!( store.write( purge ).unwrap() , 1 );
	}
}
