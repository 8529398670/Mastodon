//! Password sign-in (AUTH-40 to AUTH-45). The browser derives a digest; the
//! server bcrypts it and checks only its shape.

use super::credentials::Marks;
use super::owner::{ self , Act };
use super::sessions::{ self , Policy , SignIn };
use super::{ By , Kind , User , users };
use crate::db::{ META , Store , Tx , USERS };
use crate::encryption;
use crate::errors::{ Result , code , conflict , forbidden , invalid , not_found };
use crate::models::attempts::{ self , AttemptGuard , Outcome };

/// The `meta` key of the install salt (DATA-22).
const SALT_KEY: &str = "password_salt";

/// A digest is 32 bytes in base64url without padding (AUTH-40).
const DIGEST_CHARS: usize = 43;

/// The two limits on wrong guesses: per typed name and per address (AUTH-44).
#[derive( Debug )]
pub struct PasswordGuards {
	pub by_name: AttemptGuard,
	pub by_address: AttemptGuard,
}

impl PasswordGuards {
	pub fn new() -> PasswordGuards {
		PasswordGuards {
			by_name: AttemptGuard::for_guesses(),
			by_address: AttemptGuard::for_addresses(),
		}
	}
}

impl Default for PasswordGuards {
	fn default() -> PasswordGuards {
		PasswordGuards::new()
	}
}

/// The install salt, made on first need and never changed (AUTH-40). Needs a
/// write: use it where the server starts, and [`salt`] to read.
pub fn ensure_salt( tx: &Tx ) -> Result<String> {
	if let Some( salt ) = tx.get::<String>( META , SALT_KEY )?.filter( |salt| !salt.is_empty() ) {
		return Ok( salt );
	}
	let salt = encryption::random_token::<16>();
	tx.put( META , SALT_KEY , &salt )?;
	Ok( salt )
}

/// The install salt, or `None` before it is made.
pub fn salt( tx: &Tx ) -> Result<Option<String>> {
	Ok( tx.get::<String>( META , SALT_KEY )?.filter( |salt| !salt.is_empty() ) )
}

/// A username: lowercased, 3 to 32 of `a-z0-9._-` (AUTH-42).
pub fn normalize_username( text: &str ) -> Result<String> {
	let name = text.trim().to_lowercase();
	let fits = ( 3..=32 ).contains( &name.len() )
		&& name
			.bytes()
			.all( |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains( &b ) );
	if !fits {
		return Err( invalid( "bad_username" ).into() );
	}
	Ok( name )
}

fn digest_shape_ok( digest: &str ) -> bool {
	digest.len() == DIGEST_CHARS
		&& digest.bytes().all( |b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' )
}

/// Checks a digest's shape and bcrypts it. Slow: do it before the write.
pub fn hash_digest( digest: &str ) -> Result<String> {
	if !digest_shape_ok( digest ) {
		return Err( invalid( "bad_digest" ).into() );
	}
	Ok( encryption::bcrypt_hash( digest ) )
}

/// Whether a password works as a way in for this account: it has one, the owner
/// has not blocked it, and passwords are switched on.
pub fn usable( user: &User , enabled: bool ) -> bool {
	enabled && !user.password_hash.is_empty() && !user.password_blocked
}

/// The account with this username, if any.
pub fn find_by_username( tx: &Tx , username: &str ) -> Result<Option<User>> {
	Ok( tx.find::<User>( USERS , |user| !user.username.is_empty() && user.username == username )? )
}

/// Sets the account's username and password digest hash (AUTH-42, AUTH-43). It
/// does not ask for the old one and ends the account's other sessions, all but
/// `keep_session`. The username is unique, checked here in the write. The owner
/// seat and service accounts hold none. `hash` comes from [`hash_digest`].
pub fn set(
	tx: &Tx,
	user_id: u64,
	username: &str,
	hash: String,
	keep_session: Option<&str>,
) -> Result<()> {
	let username = normalize_username( username )?;
	let existing = users::require( tx , user_id )?;
	match existing.kind {
		Kind::Owner => return Err( super::login_tokens::owner_seat().into() ),
		Kind::Service => return Err( users::not_for_service().into() ),
		Kind::Person => {}
	}
	if let Some( holder ) = find_by_username( tx , &username )?
		&& holder.id != user_id
	{
		return Err( conflict( "username_taken" ).into() );
	}
	if existing.password_blocked {
		return Err( forbidden( code::FORBIDDEN , "password_blocked" ).into() );
	}
	tx.update::<User>( USERS , user_id , |user| {
		user.username = username;
		user.password_hash = hash;
		Ok( () )
	} )?
	.ok_or_else( || not_found( "no such user" ) )?;
	sessions::revoke_others( tx , user_id , keep_session )?;
	Ok( () )
}

/// Removes the password from a record, for revoke access (AUTH-21). Answers 1
/// when there was one.
pub fn remove_from( user: &mut User ) -> usize {
	let had = !user.password_hash.is_empty();
	user.password_hash.clear();
	user.username.clear();
	usize::from( had )
}

/// The owner (or an instance admin, INST-29) blocking or unblocking one
/// account's password. The hash and sessions stay (AUTH-45).
pub fn set_blocked( tx: &Tx , by: &By , user_id: u64 , blocked: bool ) -> Result<User> {
	owner::require_owner_or_instance_admin( tx , by )?;
	owner::guard_id( tx , by , user_id , Act::Other )?;
	let user = tx.update::<User>( USERS , user_id , |user| {
		user.password_blocked = blocked;
		Ok( () )
	} )?;
	user.ok_or_else( || not_found( "no such user" ).into() )
}

/// What a password sign-in is asked with.
#[derive( Debug , Clone )]
pub struct Login<'a> {
	pub username: &'a str,
	pub digest: &'a str,
	/// The client address, for the per-address limit.
	pub address: &'a str,
	/// The session the browser already holds (AUTH-10).
	pub replacing: Option<&'a str>,
	/// `auth.passwords`: off, every password fails like a wrong one.
	pub enabled: bool,
}

fn invalid_login() -> crate::errors::Refusal {
	invalid( "invalid_login" )
}

/// Signs in with a password (AUTH-44). Unknown name, wrong password, a blocked
/// or disabled account and a switched-off feature all give one answer, after
/// exactly one bcrypt (a dummy when no account matches). Wrong guesses are
/// limited per typed name (5) and per address (30), each for 15 minutes; login
/// links keep working during a lockout.
pub fn login(
	store: &Store,
	policy: &Policy,
	guards: &PasswordGuards,
	login: &Login<'_>,
) -> Result<SignIn> {
	let typed: String = login.username.trim().to_lowercase().chars().take( 64 ).collect();
	let locked = |wait| attempts::locked( "login_locked" , wait );
	let by_name = guards.by_name.reserve( &format!( "name:{typed}" ) ).map_err( locked )?;
	let by_address =
		guards.by_address.reserve( &format!( "address:{}" , login.address ) ).map_err( locked )?;
	let outcome = try_login( store , policy , login , &typed );
	let ( name_outcome , address_outcome ) = match &outcome {
		Ok( _ ) => ( Outcome::Passed , Outcome::Passed ),
		Err( _ ) => ( Outcome::Failed , Outcome::Failed ),
	};
	by_name.settle( name_outcome );
	by_address.settle( address_outcome );
	outcome
}

fn try_login( store: &Store , policy: &Policy , login: &Login<'_> , typed: &str ) -> Result<SignIn> {
	let candidate = match normalize_username( typed ) {
		Ok( name ) if login.enabled => store.read( |tx| find_by_username( tx , &name ) )?,
		_ => None,
	};
	let verified = match &candidate {
		Some( user ) if digest_shape_ok( login.digest ) => {
			encryption::bcrypt_matches( login.digest , &user.password_hash )
		}
		_ => {
			encryption::bcrypt_dummy( login.digest );
			false
		}
	};
	let ( true , Some( candidate ) ) = ( verified , candidate ) else {
		return Err( invalid_login().into() );
	};
	store.write( |tx| {
		let user = match users::get( tx , candidate.id )? {
			Some( user )
				if user.is_live()
					&& usable( &user , true )
					&& encryption::same( &user.password_hash , &candidate.password_hash ) =>
			{
				user
			}
			_ => return Err( invalid_login().into() ),
		};
		sessions::sign_in( tx , policy , &user , &Marks::default() , login.replacing )
	} )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::credentials::test_support::{ account , by , make_owner , policy , store };
	use crate::models::{ Role , sessions };

	const DIGEST: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";

	fn with_password( store: &Store , user: &User , name: &str ) {
		let hash = hash_digest( DIGEST ).unwrap();
		store.write( |tx| set( tx , user.id , name , hash , None ) ).unwrap();
	}

	fn attempt( store: &Store , guards: &PasswordGuards , name: &str , digest: &str ) -> Result<SignIn> {
		login(
			store,
			&policy(),
			guards,
			&Login { username: name , digest , address: "1.2.3.4" , replacing: None , enabled: true },
		)
	}

	fn message( err: crate::errors::Error ) -> ( u16 , String ) {
		let refusal = crate::errors::as_refusal( &err ).unwrap();
		( refusal.status , refusal.message.clone() )
	}

	#[test]
	fn usernames_are_lowercased_and_checked() {
		assert_eq!( normalize_username( " Ann.B_1-x " ).unwrap() , "ann.b_1-x" );
		for bad in [ "ab" , "a b c" , "Ünï" , &"x".repeat( 33 ) , "" ] {
			assert_eq!( message( normalize_username( bad ).unwrap_err() ) , ( 400 , "bad_username".into() ) );
		}
	}

	#[test]
	fn a_digest_must_have_the_right_shape() {
		assert!( hash_digest( DIGEST ).is_ok() );
		assert!( hash_digest( "short" ).is_err() );
		assert!( hash_digest( &"!".repeat( 43 ) ).is_err() );
	}

	#[test]
	fn the_salt_is_made_once_and_kept() {
		let ( _folder , store ) = store();
		assert!( store.read( salt ).unwrap().is_none() );
		let first = store.write( ensure_salt ).unwrap();
		assert_eq!( store.write( ensure_salt ).unwrap() , first );
		assert_eq!( first.len() , 22 );
		assert_eq!( store.read( salt ).unwrap() , Some( first ) );
	}

	#[test]
	fn a_password_signs_in_and_a_wrong_one_does_not() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		with_password( &store , &ann , "Ann" );
		let guards = PasswordGuards::new();
		assert!( matches!( attempt( &store , &guards , "ann" , DIGEST ).unwrap() , SignIn::Session( _ ) ) );
		let wrong = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";
		let a = message( attempt( &store , &guards , "ann" , wrong ).err().unwrap() );
		let b = message( attempt( &store , &guards , "nobody" , wrong ).err().unwrap() );
		assert_eq!( a , b );
		assert_eq!( a , ( 400 , "invalid_login".into() ) );
	}

	#[test]
	fn a_blocked_or_disabled_account_answers_like_a_wrong_password() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let ann = account( &store , "Ann" , Role::User );
		with_password( &store , &ann , "ann" );
		let guards = PasswordGuards::new();
		store.write( |tx| set_blocked( tx , &by( &owner ) , ann.id , true ) ).unwrap();
		assert_eq!(
			message( attempt( &store , &guards , "ann" , DIGEST ).err().unwrap() ).1,
			"invalid_login"
		);
		store.write( |tx| set_blocked( tx , &by( &owner ) , ann.id , false ) ).unwrap();
		assert!( attempt( &store , &guards , "ann" , DIGEST ).is_ok() );
		store.write( |tx| users::set_disabled( tx , &by( &owner ) , ann.id , true ) ).unwrap();
		assert_eq!(
			message( attempt( &store , &guards , "ann" , DIGEST ).err().unwrap() ).1,
			"invalid_login"
		);
	}

	#[test]
	fn five_wrong_guesses_at_one_name_lock_it_for_the_right_password_too() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		with_password( &store , &ann , "ann" );
		let guards = PasswordGuards::new();
		let wrong = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";
		for _ in 0..5 {
			assert!( attempt( &store , &guards , "ann" , wrong ).is_err() );
		}
		let err = attempt( &store , &guards , "ann" , DIGEST ).err().unwrap();
		assert_eq!( message( err ) , ( 429 , "login_locked".into() ) );
		// Another name is not locked.
		assert!( attempt( &store , &guards , "bob" , wrong ).is_err() );
	}

	#[test]
	fn a_username_is_unique_and_the_password_is_replaced_without_the_old_one() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let bob = account( &store , "Bob" , Role::User );
		with_password( &store , &ann , "ann" );
		let hash = hash_digest( DIGEST ).unwrap();
		let err = store.write( |tx| set( tx , bob.id , "ANN" , hash.clone() , None ) ).unwrap_err();
		assert_eq!( message( err ) , ( 409 , "username_taken".into() ) );
		assert!( store.write( |tx| set( tx , ann.id , "ann2" , hash , None ) ).is_ok() );
	}

	#[test]
	fn setting_a_password_ends_the_other_sessions_but_not_this_one() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let open = |store: &Store| {
			store.write( |tx| sessions::open( tx , &policy() , &ann , &Marks::default() , None ) ).unwrap()
		};
		let keep = open( &store );
		let other = open( &store );
		let hash = hash_digest( DIGEST ).unwrap();
		store.write( |tx| set( tx , ann.id , "ann" , hash , Some( &keep.session.id ) ) ).unwrap();
		assert!( store.read( |tx| sessions::get( tx , &other.session.id ) ).unwrap().is_none() );
		assert!( store.read( |tx| sessions::get( tx , &keep.session.id ) ).unwrap().is_some() );
	}

	#[test]
	fn two_factor_is_asked_for_when_setting_a_password() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let setup = store.write( |tx| super::super::two_factor::setup_start( tx , ann.id ) ).unwrap();
		let code =
			encryption::totp_code( &setup.secret , crate::time::Time::now().unix() / 30 ).unwrap();
		let guard = AttemptGuard::for_guesses();
		super::super::two_factor::setup_confirm( &store , &guard , ann.id , &code , None ).unwrap();
		let hash = hash_digest( DIGEST ).unwrap();
		let change = |code: Option<&str> , hash: String| {
			super::super::two_factor::guarded( &store , &guard , ann.id , |tx| {
				super::super::two_factor::require_code( tx , ann.id , true , code )?;
				set( tx , ann.id , "ann" , hash , None )
			} )
		};
		let err = change( None , hash.clone() ).unwrap_err();
		assert_eq!( message( err ) , ( 403 , "two_factor_wrong".into() ) );
		let next =
			encryption::totp_code( &setup.secret , crate::time::Time::now().unix() / 30 + 1 ).unwrap();
		assert!( change( Some( &next ) , hash ).is_ok() );
	}

	#[test]
	fn the_owner_seat_has_no_password() {
		let ( _folder , store ) = store();
		let seat = store.write( owner::ensure_seat ).unwrap();
		let hash = hash_digest( DIGEST ).unwrap();
		let err = store.write( |tx| set( tx , seat , "owner" , hash , None ) ).unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).and_then( |r| r.sent_code() ) , Some( "owner_seat" ) );
	}

	#[test]
	fn switching_passwords_off_makes_every_password_fail() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		with_password( &store , &ann , "ann" );
		let guards = PasswordGuards::new();
		let result = login(
			&store,
			&policy(),
			&guards,
			&Login {
				username: "ann",
				digest: DIGEST,
				address: "a",
				replacing: None,
				enabled: false,
			},
		);
		assert_eq!( message( result.err().unwrap() ).1 , "invalid_login" );
	}
}
