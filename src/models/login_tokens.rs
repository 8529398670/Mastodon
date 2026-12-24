//! Login links: one account, one live link, redeemed for a session
//! (AUTH-14 to AUTH-19, KEY-18, KEY-29).

use serde::{ Deserialize , Serialize };

use super::credentials::{ self , Marks };
use super::owner::{ self , Act };
use super::sessions::{ Policy , SignIn };
use super::{ By , Kind , Role , User , api_keys , sessions , users };
use crate::db::{ LOGIN_TOKENS , Store , Tx };
use crate::encryption;
use crate::errors::{ Result , code , conflict , forbidden , invalid , not_found };
use crate::time::{ self , Time };

/// The most uses a link may be given (AUTH-15).
pub const MAX_USES: i64 = 1000;
/// The longest a link may last: 365 days, in minutes (AUTH-15).
pub const MAX_MINUTES: i64 = 365 * 24 * 60;
/// The longest a link a key makes lasts (KEY-18).
pub const KEY_LINK_SECONDS: i64 = 15 * 60;
/// How long a used-up link that never expires is kept after its last use.
const USED_UP_KEPT_DAYS: i64 = 30;

/// The refusal for every failed redeem (AUTH-5, AUTH-17).
const INVALID_LINK: &str = "invalid login link";

/// One link, as it is stored under its id.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct LoginToken {
	pub id: String,
	pub user_id: u64,
	/// bcrypt of the secret.
	pub secret_hash: String,
	pub created_at: Option<Time>,
	/// Absent, `null` and the zero time all mean it never expires (DATA-10).
	#[serde( deserialize_with = "time::never" )]
	pub expires_at: Option<Time>,
	/// The latest sign-in.
	pub used_at: Option<Time>,
	pub max_uses: u32,
	pub unlimited: bool,
	pub uses: u32,
	pub minted_by_key: String,
	pub issued_by: u64,
}

impl LoginToken {
	/// Uses allowed: `None` for unlimited. An old record without a count is 1
	/// (DATA-12).
	pub fn allowed_uses( &self ) -> Option<u32> {
		if self.unlimited { None } else { Some( self.max_uses.max( 1 ) ) }
	}

	/// Uses so far: an old record that was used once but kept no count is 1.
	pub fn used( &self ) -> u32 {
		if self.uses == 0 && self.used_at.is_some() { 1 } else { self.uses }
	}

	pub fn is_expired( &self ) -> bool {
		self.expires_at.is_some_and( Time::is_past )
	}

	pub fn is_used_up( &self ) -> bool {
		self.allowed_uses().is_some_and( |allowed| self.used() >= allowed )
	}

	/// Would still let someone in (AUTH-21): unexpired, with a use left.
	pub fn is_live( &self ) -> bool {
		!self.is_expired() && !self.is_used_up()
	}
}

/// The lifetimes of links nobody gave one (`auth.*_login_token_ttl_seconds`).
#[derive( Debug , Clone , Copy )]
pub struct LinkTtl {
	pub once_seconds: i64,
	pub multi_seconds: i64,
}

/// What a link may do, once the request is read.
#[derive( Debug , Clone , PartialEq , Eq )]
pub struct LinkOptions {
	/// `None`: any number of times.
	pub max_uses: Option<u32>,
	/// `None`: never expires.
	pub lifetime_seconds: Option<i64>,
}

impl LinkOptions {
	/// One use, lasting `seconds`.
	pub fn once( seconds: i64 ) -> LinkOptions {
		LinkOptions { max_uses: Some( 1 ) , lifetime_seconds: Some( seconds ) }
	}

	/// Reads the request's two fields the same way at every door (AUTH-15):
	/// `max_uses` absent is once, 0 unlimited, else 1 to 1000;
	/// `expires_in_minutes` absent is the default for that kind of link, 0
	/// never, else up to 365 days.
	pub fn from_request(
		max_uses: Option<i64>,
		expires_in_minutes: Option<i64>,
		ttl: &LinkTtl,
	) -> Result<LinkOptions> {
		let bad = || {
			invalid(
				"max_uses must be 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600",
			)
		};
		let uses = match max_uses {
			None => Some( 1 ),
			Some( 0 ) => None,
			Some( n ) if ( 1..=MAX_USES ).contains( &n ) => Some( n as u32 ),
			Some( _ ) => return Err( bad().into() ),
		};
		let lifetime_seconds = match expires_in_minutes {
			None => Some( if uses == Some( 1 ) { ttl.once_seconds } else { ttl.multi_seconds } ),
			Some( 0 ) => None,
			Some( n ) if ( 1..=MAX_MINUTES ).contains( &n ) => Some( n * 60 ),
			Some( _ ) => return Err( bad().into() ),
		};
		Ok( LinkOptions { max_uses: uses , lifetime_seconds } )
	}

	/// What a key's link is cut to: once, at most 15 minutes (KEY-18).
	pub fn cut_for_key( &self ) -> LinkOptions {
		let asked = self.lifetime_seconds.unwrap_or( KEY_LINK_SECONDS );
		LinkOptions { max_uses: Some( 1 ) , lifetime_seconds: Some( asked.min( KEY_LINK_SECONDS ) ) }
	}
}

/// A link's id and secret, with the secret's bcrypt made: slow, so it is done
/// before the write transaction opens (DATA-33).
#[derive( Debug , Clone )]
pub struct Prepared {
	id: String,
	secret: String,
	hash: String,
}

pub fn prepare() -> Prepared {
	let secret = encryption::random_token::<24>();
	Prepared {
		id: encryption::random_token::<12>(),
		hash: encryption::bcrypt_hash( &secret ),
		secret,
	}
}

/// A link just made. The credential is shown once.
#[derive( Debug , Clone )]
pub struct Issued {
	pub link: LoginToken,
	pub credential: String,
}

/// Makes the account's link, deleting the one it had (AUTH-14). Private to the
/// models' callers that already checked who may ask: [`reissue`],
/// [`issue_own`], [`issue_for_portal`], the first run, the hand-off into an
/// instance.
pub fn issue(
	tx: &Tx,
	user: &User,
	prepared: Prepared,
	options: &LinkOptions,
	marks: &Marks,
) -> Result<Issued> {
	if user.kind == Kind::Service {
		return Err( forbidden(
			code::SERVICE_ACCOUNT,
			"a service account has API keys only, and is never signed into",
		)
		.into() );
	}
	delete_all_of( tx , user.id )?;
	let now = Time::now();
	let link = LoginToken {
		id: prepared.id.clone(),
		user_id: user.id,
		secret_hash: prepared.hash,
		created_at: Some( now ),
		expires_at: options.lifetime_seconds.map( |seconds| now.plus_seconds( seconds ) ),
		used_at: None,
		max_uses: options.max_uses.unwrap_or( 0 ),
		unlimited: options.max_uses.is_none(),
		uses: 0,
		minted_by_key: marks.minted_by_key.clone(),
		issued_by: marks.issued_by,
	};
	tx.put( LOGIN_TOKENS , &link.id , &link )?;
	Ok( Issued { credential: credentials::join( &prepared.id , &prepared.secret ) , link } )
}

/// An admin reissuing another account's link (AUTH-26): it carries the admin's
/// id so the account's log can say who let the person in.
pub fn reissue(
	tx: &Tx,
	by: &By,
	user_id: u64,
	prepared: Prepared,
	options: &LinkOptions,
) -> Result<Issued> {
	let user = owner::guard_id( tx , by , user_id , Act::ReissueLogin )?;
	let marks = if by.id() == user.id { Marks::lineage( by ) } else { Marks::issued_by( by ) };
	issue( tx , &user , prepared , options , &marks )
}

/// A link for yourself (AUTH-19). `calling_key` is the key making the request,
/// none for a browser session: a key needs `may_sign_in`, and its link works
/// once for at most 15 minutes whatever was asked (KEY-18). The owner seat has
/// none of its own (INST-21).
pub fn issue_own(
	tx: &Tx,
	by: &By,
	calling_key: Option<&str>,
	prepared: Prepared,
	options: &LinkOptions,
) -> Result<Issued> {
	let user = users::require( tx , by.id() )?;
	if user.kind == Kind::Owner {
		return Err( owner_seat().into() );
	}
	let mut options = options.clone();
	if let Some( key_id ) = calling_key {
		let allowed = match api_keys::get( tx , key_id )? {
			Some( key ) => key.user_id == user.id && key.may_sign_in && api_keys::is_live( tx , &key )?,
			None => false,
		};
		if !allowed {
			return Err( forbidden( code::FORBIDDEN , "this key may not make sign-in links" ).into() );
		}
		options = options.cut_for_key();
	}
	issue( tx , &user , prepared , &options , &Marks::lineage( by ) )
}

/// The link the portal's service account asks for to sign in the owner, once,
/// for at most 15 minutes, made through that key (KEY-29).
pub fn issue_for_portal( tx: &Tx , key: &api_keys::ApiKey , prepared: Prepared ) -> Result<Issued> {
	let account = users::require( tx , key.user_id )?;
	let allowed = account.is_service()
		&& account.signs_in_owner
		&& key.role >= Role::Admin
		&& api_keys::is_live( tx , key )?;
	if !allowed {
		return Err( forbidden( code::FORBIDDEN , "this key may not sign in the owner" ).into() );
	}
	let owner_id = owner::owner_id( tx )?.ok_or_else( || not_found( "there is no owner" ) )?;
	let owner_user = users::require( tx , owner_id )?;
	let marks = Marks { minted_by_key: key.id.clone() , issued_by: account.id };
	issue( tx , &owner_user , prepared , &LinkOptions::once( KEY_LINK_SECONDS ) , &marks )
}

/// The refusal for what the owner's seat may not hold (INST-21).
pub fn owner_seat() -> crate::errors::Refusal {
	conflict(
		"the owner's account in an instance has no password, PIN, two-factor or login link of its own; the owner signs in on the Instances screen",
	)
	.code( code::OWNER_SEAT )
}

/// The account's live link, if it has one.
pub fn live_for_user( tx: &Tx , user_id: u64 ) -> Result<Option<LoginToken>> {
	Ok( tx
		.list::<LoginToken>( LOGIN_TOKENS )?
		.into_iter()
		.find( |link| link.user_id == user_id && link.is_live() ) )
}

/// Deletes every link of an account and answers how many were live.
fn delete_all_of( tx: &Tx , user_id: u64 ) -> Result<usize> {
	let mut live = 0;
	tx.delete_where::<LoginToken>( LOGIN_TOKENS , |link| {
		let doomed = link.user_id == user_id;
		if doomed && link.is_live() {
			live += 1;
		}
		doomed
	} )?;
	Ok( live )
}

/// Cancels an account's link (an admin, AUTH-26). Answers how many live links
/// were deleted.
pub fn cancel( tx: &Tx , by: &By , user_id: u64 ) -> Result<usize> {
	owner::guard_id( tx , by , user_id , Act::Other )?;
	delete_all_of( tx , user_id )
}

/// Cancels your own link (AUTH-19).
pub fn cancel_own( tx: &Tx , user_id: u64 ) -> Result<usize> {
	delete_all_of( tx , user_id )
}

/// Deletes the account's links, for disable, revoke, delete and becoming admin.
pub fn delete_for_user( tx: &Tx , user_id: u64 ) -> Result<usize> {
	delete_all_of( tx , user_id )
}

/// Deletes the unused links a key made (KEY-22), and when the key's
/// `may_sign_in` is switched off (KEY-18).
pub fn delete_unused_made_by_key( tx: &Tx , key_id: &str ) -> Result<usize> {
	Ok( tx.delete_where::<LoginToken>( LOGIN_TOKENS , |link| {
		link.minted_by_key == key_id && link.used() == 0
	} )? )
}

/// What a redeem made.
#[derive( Debug , Clone )]
pub struct Redeemed {
	pub user: User,
	pub sign_in: SignIn,
}

fn refused() -> crate::errors::Refusal {
	invalid( INVALID_LINK )
}

/// Spends one use of a link and signs its account in (AUTH-17). The bcrypt
/// comparison runs first, outside any write; the transaction then checks again
/// that a use is left and counts it, so two requests racing for the last use
/// cannot both succeed. Every failure is the same 400.
pub fn redeem(
	store: &Store,
	policy: &Policy,
	credential: &str,
	replacing: Option<&str>,
) -> Result<Redeemed> {
	let Some( parts ) = credentials::parse( credential ) else {
		encryption::bcrypt_dummy( credential );
		return Err( refused().into() );
	};
	let link = store.read( |tx| tx.get::<LoginToken>( LOGIN_TOKENS , parts.id ) )?;
	let Some( link ) = link else {
		encryption::bcrypt_dummy( parts.secret );
		return Err( refused().into() );
	};
	if !encryption::bcrypt_matches( parts.secret , &link.secret_hash ) {
		return Err( refused().into() );
	}
	let verified_hash = link.secret_hash;
	store.write( |tx| {
		let Some( mut link ) = tx.get::<LoginToken>( LOGIN_TOKENS , parts.id )? else {
			return Err( refused().into() );
		};
		if !link.is_live() {
			return Err( refused().into() );
		}
		// The row may have been replaced between the two reads.
		if !encryption::same( &link.secret_hash , &verified_hash ) {
			return Err( refused().into() );
		}
		let user = match users::get( tx , link.user_id )? {
			Some( user ) if user.is_live() => user,
			_ => return Err( refused().into() ),
		};
		link.uses = link.used() + 1;
		link.used_at = Some( Time::now() );
		tx.put( LOGIN_TOKENS , &link.id , &link )?;
		let marks = Marks { minted_by_key: link.minted_by_key.clone() , issued_by: link.issued_by };
		let sign_in = sessions::sign_in( tx , policy , &user , &marks , replacing )?;
		Ok( Redeemed { user , sign_in } )
	} )
}

/// Drops expired links, and used-up links that never expire 30 days after
/// their last use (AUTH-18).
pub fn purge( tx: &Tx ) -> Result<usize> {
	let cutoff = Time::now().plus_days( -USED_UP_KEPT_DAYS );
	Ok( tx.delete_where::<LoginToken>( LOGIN_TOKENS , |link| {
		link.is_expired()
			|| ( link.expires_at.is_none()
				&& link.is_used_up()
				&& link.used_at.is_some_and( |at| at < cutoff ) )
	} )? )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::credentials::test_support::{ account , by , make_owner , policy , store };
	use crate::models::sessions::Lookup;

	const TTL: LinkTtl = LinkTtl { once_seconds: 1800 , multi_seconds: 604_800 };

	fn issue_for( store: &Store , user: &User , options: &LinkOptions ) -> Issued {
		let prepared = prepare();
		store.write( |tx| issue( tx , user , prepared , options , &Marks::default() ) ).unwrap()
	}

	fn options( uses: Option<i64> , minutes: Option<i64> ) -> Result<LinkOptions> {
		LinkOptions::from_request( uses , minutes , &TTL )
	}

	#[test]
	fn options_default_by_kind_of_link() {
		assert_eq!( options( None , None ).unwrap() , LinkOptions::once( 1800 ) );
		let many = options( Some( 5 ) , None ).unwrap();
		assert_eq!( ( many.max_uses , many.lifetime_seconds ) , ( Some( 5 ) , Some( 604_800 ) ) );
		let unlimited = options( Some( 0 ) , Some( 0 ) ).unwrap();
		assert_eq!( ( unlimited.max_uses , unlimited.lifetime_seconds ) , ( None , None ) );
	}

	#[test]
	fn options_out_of_range_are_refused() {
		for ( uses , minutes ) in
			[ ( Some( -1 ) , None ) , ( Some( 1001 ) , None ) , ( None , Some( -1 ) ) , ( None , Some( 525_601 ) ) ]
		{
			assert!( options( uses , minutes ).is_err() , "{uses:?} {minutes:?}" );
		}
		assert!( options( Some( 1000 ) , Some( 525_600 ) ).is_ok() );
	}

	#[test]
	fn a_link_made_by_a_key_is_cut_to_once_and_fifteen_minutes() {
		let cut = options( Some( 0 ) , Some( 0 ) ).unwrap().cut_for_key();
		assert_eq!( cut , LinkOptions::once( 900 ) );
		assert_eq!( options( None , Some( 5 ) ).unwrap().cut_for_key().lifetime_seconds , Some( 300 ) );
	}

	#[test]
	fn a_one_time_link_signs_in_once() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let issued = issue_for( &store , &ann , &LinkOptions::once( 60 ) );
		let first = redeem( &store , &policy() , &issued.credential , None ).unwrap();
		assert_eq!( first.user.id , ann.id );
		let SignIn::Session( created ) = first.sign_in else { panic!( "challenge" ) };
		assert!( matches!(
			store.read( |tx| sessions::lookup( tx , &created.credential ) ).unwrap(),
			Lookup::Live( _ )
		) );
		let again = redeem( &store , &policy() , &issued.credential , None ).unwrap_err();
		let refusal = crate::errors::as_refusal( &again ).unwrap();
		assert_eq!( ( refusal.status , refusal.message.as_str() ) , ( 400 , "invalid login link" ) );
	}

	#[test]
	fn a_reusable_link_counts_its_uses() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let issued = issue_for( &store , &ann , &options( Some( 2 ) , Some( 60 ) ).unwrap() );
		assert!( redeem( &store , &policy() , &issued.credential , None ).is_ok() );
		assert!( redeem( &store , &policy() , &issued.credential , None ).is_ok() );
		assert!( redeem( &store , &policy() , &issued.credential , None ).is_err() );
	}

	#[test]
	fn an_unlimited_link_without_expiry_keeps_working() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let issued = issue_for( &store , &ann , &options( Some( 0 ) , Some( 0 ) ).unwrap() );
		for _ in 0..3 {
			assert!( redeem( &store , &policy() , &issued.credential , None ).is_ok() );
		}
		assert!( issued.link.expires_at.is_none() );
	}

	#[test]
	fn an_expired_link_and_a_wrong_secret_answer_alike() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let issued = issue_for( &store , &ann , &LinkOptions::once( 60 ) );
		store
			.write( |tx| {
				tx.update::<LoginToken>( LOGIN_TOKENS , &issued.link.id , |link| {
					link.expires_at = Some( Time::now().plus_seconds( -1 ) );
					Ok( () )
				} )
			} )
			.unwrap();
		let wrong = format!( "{}.nope" , issued.link.id );
		for text in [ issued.credential.clone() , wrong , "junk".into() ] {
			let err = redeem( &store , &policy() , &text , None ).unwrap_err();
			assert_eq!( crate::errors::as_refusal( &err ).unwrap().message , "invalid login link" );
		}
	}

	#[test]
	fn a_disabled_account_cannot_redeem() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let issued = issue_for( &store , &ann , &LinkOptions::once( 60 ) );
		store
			.write( |tx| {
				tx.update::<User>( crate::db::USERS , ann.id , |user| {
					user.disabled_at = Some( Time::now() );
					Ok( () )
				} )
			} )
			.unwrap();
		assert!( redeem( &store , &policy() , &issued.credential , None ).is_err() );
	}

	#[test]
	fn issuing_deletes_the_old_link() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let first = issue_for( &store , &ann , &LinkOptions::once( 60 ) );
		let second = issue_for( &store , &ann , &LinkOptions::once( 60 ) );
		assert!( redeem( &store , &policy() , &first.credential , None ).is_err() );
		assert!( redeem( &store , &policy() , &second.credential , None ).is_ok() );
	}

	#[test]
	fn a_service_account_gets_no_link() {
		let ( _folder , store ) = store();
		let service = User { id: 5 , kind: Kind::Service , role: Role::Admin , ..User::default() };
		let prepared = prepare();
		let err = store
			.write( |tx| issue( tx , &service , prepared , &LinkOptions::once( 60 ) , &Marks::default() ) )
			.unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().sent_code() , Some( "service_account" ) );
	}

	#[test]
	fn an_admin_cannot_reissue_the_owners_link_but_the_owner_can_reissue_an_admins() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let admin = account( &store , "Adam" , Role::Admin );
		let user = account( &store , "Ann" , Role::User );
		let attempt = |actor: &User , target: &User| {
			let prepared = prepare();
			store.write( |tx| {
				reissue( tx , &by( actor ) , target.id , prepared , &LinkOptions::once( 60 ) ).map( |_| () )
			} )
		};
		let err = attempt( &admin , &owner ).unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().sent_code() , Some( "owner_protected" ) );
		let err = attempt( &admin , &admin.clone() );
		assert!( err.is_ok() , "your own link is yours" );
		let other = account( &store , "Bea" , Role::Admin );
		let err = attempt( &admin , &other ).unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().sent_code() , Some( "owner_required" ) );
		assert!( attempt( &owner , &admin ).is_ok() );
		assert!( attempt( &admin , &user ).is_ok() );
	}

	#[test]
	fn a_reissued_link_records_the_admin() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let user = account( &store , "Ann" , Role::User );
		let prepared = prepare();
		let issued = store
			.write( |tx| reissue( tx , &by( &owner ) , user.id , prepared , &LinkOptions::once( 60 ) ) )
			.unwrap();
		assert_eq!( issued.link.issued_by , owner.id );
		let redeemed = redeem( &store , &policy() , &issued.credential , None ).unwrap();
		let SignIn::Session( created ) = redeemed.sign_in else { panic!( "challenge" ) };
		assert_eq!( created.session.issued_by , owner.id );
	}

	#[test]
	fn purge_drops_expired_and_long_used_up_links() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let issued = issue_for( &store , &ann , &options( Some( 1 ) , Some( 0 ) ).unwrap() );
		assert_eq!( store.write( purge ).unwrap() , 0 );
		store
			.write( |tx| {
				tx.update::<LoginToken>( LOGIN_TOKENS , &issued.link.id , |link| {
					link.uses = 1;
					link.used_at = Some( Time::now().plus_days( -31 ) );
					Ok( () )
				} )
			} )
			.unwrap();
		assert_eq!( store.write( purge ).unwrap() , 1 );
	}

	#[test]
	fn old_records_read_with_the_defaults_of_their_time() {
		let link: LoginToken = serde_json::from_str(
			r#"{"id":"a","user_id":1,"secret_hash":"x","expires_at":"0001-01-01T00:00:00Z","used_at":"2026-01-01T00:00:00Z"}"#,
		)
		.unwrap();
		assert!( link.expires_at.is_none() );
		assert_eq!( ( link.allowed_uses() , link.used() ) , ( Some( 1 ) , 1 ) );
		assert!( link.is_used_up() );
	}

	#[test]
	fn cancelling_deletes_the_live_link() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let issued = issue_for( &store , &ann , &LinkOptions::once( 60 ) );
		assert_eq!( store.write( |tx| cancel_own( tx , ann.id ) ).unwrap() , 1 );
		assert!( redeem( &store , &policy() , &issued.credential , None ).is_err() );
	}
}
