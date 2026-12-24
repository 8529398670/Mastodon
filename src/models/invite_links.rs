//! Invite links and the PIN that guards claiming an account (AUTH-31 to AUTH-39).

use serde::{ Deserialize , Serialize };

use super::credentials::{ self , Marks };
use super::sessions::{ self , Policy , SignIn };
use super::soft_delete::{ self , SoftDelete };
use super::{ By , Kind , Role , User , login_tokens , users };
use crate::db::{ INVITE_LINKS , Store , Tx , USERS };
use crate::encryption;
use crate::errors::{ Result , code , conflict , forbidden , invalid , not_found };
use crate::models::attempts::{ self , AttemptGuard , Outcome };
use crate::time::Time;

const NOT_ADMIN: &str = "an invite link must be made by an enabled admin";
const BAD_LINK: &str = "label must be 1-80 characters, uses 1-1000, days 1-365";
const KEPT_DAYS: i64 = 30;

/// One link, as it is stored under its id.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct InviteLink {
	pub id: String,
	pub secret_hash: String,
	pub label: String,
	/// Places: how many accounts it may make.
	pub max_uses: u32,
	/// The accounts that joined through it. Append only: a deleted account's
	/// place is not handed back.
	pub accounts: Vec<u64>,
	pub created_by: u64,
	pub created_at: Option<Time>,
	pub expires_at: Option<Time>,
	/// Switched off; different from deleted (DATA-19).
	pub revoked_at: Option<Time>,
	pub minted_by_key: String,
	/// `user` or `viewer`; empty in an old record is `user` (DATA-12).
	pub role: Role,
	pub deleted_at: Option<Time>,
	pub deleted_by: u64,
}

impl SoftDelete for InviteLink {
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

impl InviteLink {
	/// The role its accounts get.
	pub fn joining_role( &self ) -> Role {
		if self.role == Role::Viewer { Role::Viewer } else { Role::User }
	}

	pub fn places_left( &self ) -> usize {
		( self.max_uses as usize ).saturating_sub( self.accounts.len() )
	}

	pub fn is_expired( &self ) -> bool {
		self.expires_at.is_none_or( Time::is_past )
	}
}

/// What an admin asks for.
#[derive( Debug , Clone )]
pub struct NewInviteLink {
	pub label: String,
	pub places: i64,
	pub days: i64,
	pub role: Option<Role>,
}

/// A link just made. The credential is shown once.
#[derive( Debug , Clone )]
pub struct Created {
	pub link: InviteLink,
	pub credential: String,
}

fn invalid_link() -> crate::errors::Refusal {
	not_found( "invite_link_invalid" )
}

fn no_such_account() -> crate::errors::Refusal {
	not_found( "no_such_account" )
}

fn require_admin( tx: &Tx , by: &By ) -> Result<()> {
	if let By::Account { id , .. } = by {
		let admin =
			users::get( tx , *id )?.is_some_and( |user| user.is_live() && user.role >= Role::Admin );
		if !admin {
			return Err( forbidden( code::NOT_ADMIN , NOT_ADMIN ).into() );
		}
	}
	Ok( () )
}

/// Makes a link (AUTH-31): a label of 1 to 80 characters, 1 to 1000 places, 1
/// to 365 days; its accounts are users, or viewers when asked.
pub fn create( tx: &Tx , by: &By , new: NewInviteLink ) -> Result<Created> {
	require_admin( tx , by )?;
	let label = new.label.trim();
	let label_ok = !label.is_empty() && label.chars().count() <= 80;
	if !label_ok || !( 1..=1000 ).contains( &new.places ) || !( 1..=365 ).contains( &new.days ) {
		return Err( invalid( BAD_LINK ).into() );
	}
	let role = match new.role {
		None | Some( Role::User ) => Role::User,
		Some( Role::Viewer ) => Role::Viewer,
		Some( _ ) => return Err( invalid( "role must be user or viewer" ).into() ),
	};
	let secret = encryption::random_token::<24>();
	let now = Time::now();
	let link = InviteLink {
		id: encryption::random_token::<12>(),
		secret_hash: encryption::hash_token( &secret ),
		label: label.to_string(),
		max_uses: new.places as u32,
		created_by: by.id(),
		created_at: Some( now ),
		expires_at: Some( now.plus_days( new.days ) ),
		minted_by_key: by.key().to_string(),
		role,
		..InviteLink::default()
	};
	tx.put( INVITE_LINKS , &link.id , &link )?;
	Ok( Created { credential: credentials::join( &link.id , &secret ) , link } )
}

/// The link, unless it is gone or deleted.
pub fn get( tx: &Tx , id: &str ) -> Result<Option<InviteLink>> {
	Ok( tx.get::<InviteLink>( INVITE_LINKS , id )?.filter( |link| !link.is_deleted() ) )
}

/// Every link not deleted, newest first.
pub fn list( tx: &Tx ) -> Result<Vec<InviteLink>> {
	let mut links: Vec<InviteLink> =
		tx.list::<InviteLink>( INVITE_LINKS )?.into_iter().filter( |l| !l.is_deleted() ).collect();
	links.sort_by( |a , b| b.created_at.cmp( &a.created_at ) );
	Ok( links )
}

/// Whether the link works now: not deleted, switched off or expired, and its
/// maker still an enabled admin (AUTH-38).
pub fn is_usable( tx: &Tx , link: &InviteLink ) -> Result<bool> {
	if link.is_deleted() || link.revoked_at.is_some() || link.is_expired() {
		return Ok( false );
	}
	Ok( users::get( tx , link.created_by )?
		.is_some_and( |maker| maker.is_live() && maker.role >= Role::Admin ) )
}

/// The usable link a credential names. Dead, unknown and malformed all answer
/// 404 `invite_link_invalid` (AUTH-39).
pub fn find_usable( tx: &Tx , credential: &str ) -> Result<InviteLink> {
	let parts = credentials::parse( credential ).ok_or_else( invalid_link )?;
	let link = get( tx , parts.id )?.ok_or_else( invalid_link )?;
	if !encryption::token_matches( parts.secret , &link.secret_hash ) || !is_usable( tx , &link )? {
		return Err( invalid_link().into() );
	}
	Ok( link )
}

/// The letters and digits of a name, lowercased (AUTH-34).
fn normalized( name: &str ) -> Vec<char> {
	name.chars().filter( |c| c.is_alphanumeric() ).flat_map( char::to_lowercase ).collect()
}

fn levenshtein( a: &[ char ] , b: &[ char ] ) -> usize {
	let mut row: Vec<usize> = ( 0..=b.len() ).collect();
	for ( i , &ca ) in a.iter().enumerate() {
		let mut diagonal = row[ 0 ];
		row[ 0 ] = i + 1;
		for ( j , &cb ) in b.iter().enumerate() {
			let above = row[ j + 1 ];
			row[ j + 1 ] = ( diagonal + usize::from( ca != cb ) ).min( row[ j ] + 1 ).min( above + 1 );
			diagonal = above;
		}
	}
	row[ b.len() ]
}

/// How close a typed name is to an existing one (AUTH-34): `Some(0)` equal,
/// `Some(1)` a prefix either way (typed name of 3 or more characters),
/// `Some(d + 1)` within the edit distance allowed, else `None`.
pub fn name_score( typed: &str , existing: &str ) -> Option<usize> {
	let ( typed , existing ) = ( normalized( typed ) , normalized( existing ) );
	if typed == existing {
		return Some( 0 );
	}
	if typed.len() >= 3 && ( existing.starts_with( &typed ) || typed.starts_with( &existing ) ) {
		return Some( 1 );
	}
	let allowed = if existing.len() >= 6 { 2 } else { 1 };
	let distance = levenshtein( &typed , &existing );
	( distance <= allowed ).then_some( distance + 1 )
}

/// An account the page may offer.
#[derive( Debug , Clone )]
pub struct Candidate {
	pub user: User,
	pub score: usize,
}

/// An account this link made, enabled and not an admin (AUTH-35).
fn claimable( tx: &Tx , link: &InviteLink , user_id: u64 ) -> Result<User> {
	if !link.accounts.contains( &user_id ) {
		return Err( no_such_account().into() );
	}
	match users::get( tx , user_id )? {
		Some( user ) if user.is_live() && user.role < Role::Admin && user.kind == Kind::Person => {
			Ok( user )
		}
		_ => Err( no_such_account().into() ),
	}
}

/// The accounts this link made whose name is close to the typed one, closest
/// first (AUTH-34).
pub fn match_names( tx: &Tx , credential: &str , typed: &str ) -> Result<Vec<Candidate>> {
	let link = find_usable( tx , credential )?;
	let mut found = Vec::new();
	for id in &link.accounts {
		let Ok( user ) = claimable( tx , &link , *id ) else { continue };
		if let Some( score ) = name_score( typed , &user.display_name ) {
			found.push( Candidate { user , score } );
		}
	}
	found.sort_by( |a , b| a.score.cmp( &b.score ).then( a.user.display_name.cmp( &b.user.display_name ) ) );
	Ok( found )
}

/// Takes a place, makes the account and signs it in, in one transaction
/// (AUTH-33). No place left is 409 `invite_link_full`.
pub fn create_account(
	tx: &Tx,
	policy: &Policy,
	credential: &str,
	display_name: &str,
	replacing: Option<&str>,
) -> Result<( User , SignIn )> {
	let link = find_usable( tx , credential )?;
	let name = display_name.trim();
	if name.is_empty() || name.chars().count() > users::NAME_MAX_CHARS {
		return Err( invalid( "display name must be 1-80 characters" ).into() );
	}
	if link.places_left() == 0 {
		return Err( conflict( "invite_link_full" ).into() );
	}
	let user = User {
		id: tx.next_id( USERS )?,
		display_name: name.to_string(),
		role: link.joining_role(),
		created_at: Some( Time::now() ),
		..User::default()
	};
	tx.put( USERS , user.id , &user )?;
	tx.update::<InviteLink>( INVITE_LINKS , &link.id , |link| {
		link.accounts.push( user.id );
		Ok( () )
	} )?;
	let sign_in = sessions::sign_in( tx , policy , &user , &Marks::default() , replacing )?;
	Ok( ( user , sign_in ) )
}

/// Signs in as an account the link made (AUTH-35 to AUTH-37). An account with
/// a PIN needs it: missing 403 `pin_needed`, wrong 403 `pin_wrong`, locked 429
/// `pin_locked`. An account with a usable password and no PIN is 403
/// `use_password`. The PIN's bcrypt runs outside any write.
pub fn claim(
	store: &Store,
	policy: &Policy,
	guard: &AttemptGuard,
	credential: &str,
	user_id: u64,
	pin: Option<&str>,
	replacing: Option<&str>,
) -> Result<( User , SignIn )> {
	let user = store.read( |tx| {
		let link = find_usable( tx , credential )?;
		claimable( tx , &link , user_id )
	} )?;
	if !user.pin_hash.is_empty() {
		let Some( pin ) = pin.filter( |pin| !pin.is_empty() ) else {
			return Err( forbidden( code::FORBIDDEN , "pin_needed" ).into() );
		};
		let attempt = guard
			.reserve( &format!( "pin:{user_id}" ) )
			.map_err( |wait| attempts::locked( "pin_locked" , wait ) )?;
		if !encryption::bcrypt_matches( pin , &user.pin_hash ) {
			attempt.settle( Outcome::Failed );
			return Err( forbidden( code::FORBIDDEN , "pin_wrong" ).into() );
		}
		attempt.settle( Outcome::Passed );
	}
	else if super::passwords::usable( &user , policy.passwords ) {
		return Err( forbidden( code::FORBIDDEN , "use_password" ).into() );
	}
	store.write( |tx| {
		let link = find_usable( tx , credential )?;
		let current = claimable( tx , &link , user_id )?;
		if !encryption::same( &current.pin_hash , &user.pin_hash ) {
			return Err( forbidden( code::FORBIDDEN , "pin_needed" ).into() );
		}
		let sign_in = sessions::sign_in( tx , policy , &current , &Marks::default() , replacing )?;
		Ok( ( current , sign_in ) )
	} )
}

/// A PIN is 4 to 8 digits (AUTH-36).
pub fn validate_pin( pin: &str ) -> Result<()> {
	if ( 4..=8 ).contains( &pin.len() ) && pin.bytes().all( |b| b.is_ascii_digit() ) {
		Ok( () )
	} else {
		Err( invalid( "a PIN is 4 to 8 digits" ).into() )
	}
}

/// Checks a PIN and bcrypts it. Slow: do it before the write.
pub fn hash_pin( pin: &str ) -> Result<String> {
	validate_pin( pin )?;
	Ok( encryption::bcrypt_hash( pin ) )
}

/// Sets the account's PIN. The owner seat and service accounts hold none.
pub fn set_pin( tx: &Tx , user_id: u64 , hash: String ) -> Result<()> {
	let user = users::require( tx , user_id )?;
	match user.kind {
		Kind::Owner => return Err( login_tokens::owner_seat().into() ),
		Kind::Service => return Err( users::not_for_service().into() ),
		Kind::Person => {}
	}
	tx.update::<User>( USERS , user_id , |user| {
		user.pin_hash = hash;
		Ok( () )
	} )?;
	Ok( () )
}

/// Removes the account's PIN.
pub fn clear_pin( tx: &Tx , user_id: u64 ) -> Result<()> {
	tx.update::<User>( USERS , user_id , |user| {
		user.pin_hash.clear();
		Ok( () )
	} )?;
	Ok( () )
}

fn load( tx: &Tx , id: &str ) -> Result<InviteLink> {
	get( tx , id )?.ok_or_else( || not_found( "no such invite link" ).into() )
}

/// Renames a link.
pub fn rename( tx: &Tx , by: &By , id: &str , label: &str ) -> Result<InviteLink> {
	require_admin( tx , by )?;
	let label = label.trim();
	if label.is_empty() || label.chars().count() > 80 {
		return Err( invalid( BAD_LINK ).into() );
	}
	load( tx , id )?;
	let updated = tx.update::<InviteLink>( INVITE_LINKS , id , |link| {
		link.label = label.to_string();
		Ok( () )
	} )?;
	updated.ok_or_else( || not_found( "no such invite link" ).into() )
}

/// Changes a link's places and expiry, never below the accounts already in
/// (AUTH-38). The link becomes the editing key's, if a key edited it.
pub fn set_limits(
	tx: &Tx,
	by: &By,
	id: &str,
	places: Option<i64>,
	days: Option<i64>,
) -> Result<InviteLink> {
	require_admin( tx , by )?;
	let link = load( tx , id )?;
	if places.is_some_and( |n| !( 1..=1000 ).contains( &n ) )
		|| days.is_some_and( |n| !( 1..=365 ).contains( &n ) )
	{
		return Err( invalid( BAD_LINK ).into() );
	}
	if places.is_some_and( |n| ( n as usize ) < link.accounts.len() ) {
		return Err(
			invalid( "places cannot be fewer than the people who have already joined" ).into()
		);
	}
	let updated = tx.update::<InviteLink>( INVITE_LINKS , id , |link| {
		if let Some( places ) = places {
			link.max_uses = places as u32;
		}
		if let Some( days ) = days {
			link.expires_at = Some( Time::now().plus_days( days ) );
		}
		take_over( link , by );
		Ok( () )
	} )?;
	updated.ok_or_else( || not_found( "no such invite link" ).into() )
}

/// A link a key made, grew, switched on or restored is that key's (AUTH-38).
fn take_over( link: &mut InviteLink , by: &By ) {
	if !by.key().is_empty() {
		link.minted_by_key = by.key().to_string();
	}
}

/// Switches a link off. The row stays (AUTH-38).
pub fn revoke( tx: &Tx , by: &By , id: &str ) -> Result<InviteLink> {
	require_admin( tx , by )?;
	load( tx , id )?;
	let updated = tx.update::<InviteLink>( INVITE_LINKS , id , |link| {
		link.revoked_at.get_or_insert_with( Time::now );
		Ok( () )
	} )?;
	updated.ok_or_else( || not_found( "no such invite link" ).into() )
}

/// Switches a switched-off link back on.
pub fn switch_on( tx: &Tx , by: &By , id: &str ) -> Result<InviteLink> {
	require_admin( tx , by )?;
	load( tx , id )?;
	let updated = tx.update::<InviteLink>( INVITE_LINKS , id , |link| {
		link.revoked_at = None;
		take_over( link , by );
		Ok( () )
	} )?;
	updated.ok_or_else( || not_found( "no such invite link" ).into() )
}

/// Deletes a link, restorable for a while (DATA-14). Deleting one already
/// deleted is "not found".
pub fn delete( tx: &Tx , by: &By , id: &str ) -> Result<InviteLink> {
	require_admin( tx , by )?;
	load( tx , id )?;
	let updated = tx.update::<InviteLink>( INVITE_LINKS , id , |link| {
		soft_delete::mark_deleted( link , by.id() );
		Ok( () )
	} )?;
	updated.ok_or_else( || not_found( "no such invite link" ).into() )
}

/// Puts a deleted link back (DATA-16).
pub fn restore( tx: &Tx , by: &By , id: &str ) -> Result<InviteLink> {
	require_admin( tx , by )?;
	let link =
		tx.get::<InviteLink>( INVITE_LINKS , id )?.ok_or_else( || not_found( "no such invite link" ) )?;
	soft_delete::check_restore( tx , &link , by )?;
	let updated = tx.update::<InviteLink>( INVITE_LINKS , id , |link| {
		soft_delete::unmark_deleted( link );
		take_over( link , by );
		Ok( () )
	} )?;
	updated.ok_or_else( || not_found( "no such invite link" ).into() )
}

/// Switches off the links a key made, when it is revoked or deleted (KEY-22).
pub fn switch_off_made_by_key( tx: &Tx , key_id: &str ) -> Result<usize> {
	let mut count = 0;
	for link in tx.list::<InviteLink>( INVITE_LINKS )? {
		if link.minted_by_key == key_id && link.revoked_at.is_none() && !link.is_deleted() {
			tx.update::<InviteLink>( INVITE_LINKS , &link.id , |link| {
				link.revoked_at = Some( Time::now() );
				Ok( () )
			} )?;
			count += 1;
		}
	}
	Ok( count )
}

/// Drops links switched off or expired more than 30 days ago, and deleted ones
/// past the restore window (DATA-20).
pub fn purge( tx: &Tx ) -> Result<usize> {
	let cutoff = Time::now().plus_days( -KEPT_DAYS );
	Ok( tx.delete_where::<InviteLink>( INVITE_LINKS , |link| {
		link.revoked_at.is_some_and( |at| at < cutoff )
			|| link.expires_at.is_some_and( |at| at < cutoff )
			|| soft_delete::deleted_long_ago( link )
	} )? )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::credentials::test_support::{ account , by , make_owner , policy , store };

	fn new_link( places: i64 ) -> NewInviteLink {
		NewInviteLink { label: "Family".into() , places , days: 7 , role: None }
	}

	fn made( store: &Store , admin: &User , places: i64 ) -> Created {
		store.write( |tx| create( tx , &by( admin ) , new_link( places ) ) ).unwrap()
	}

	fn join( store: &Store , credential: &str , name: &str ) -> Result<( User , SignIn )> {
		store.write( |tx| create_account( tx , &policy() , credential , name , None ) )
	}

	fn message( err: crate::errors::Error ) -> ( u16 , String ) {
		let refusal = crate::errors::as_refusal( &err ).unwrap();
		( refusal.status , refusal.message.clone() )
	}

	#[test]
	fn names_score_as_the_spec_says() {
		assert_eq!( name_score( "Ann" , "ann" ) , Some( 0 ) );
		assert_eq!( name_score( "A.n-n" , "Ann" ) , Some( 0 ) );
		assert_eq!( name_score( "ann" , "Annabel" ) , Some( 1 ) );
		assert_eq!( name_score( "an" , "Annabel" ) , None );
		assert_eq!( name_score( "Anne" , "Ann" ) , Some( 1 ) );
		assert_eq!( name_score( "Anb" , "Ann" ) , Some( 2 ) );
		assert_eq!( name_score( "Bob" , "Ann" ) , None );
		// Two edits only for an existing name of 6 or more.
		assert_eq!( name_score( "Jonathon" , "Jonathan" ) , Some( 2 ) );
		assert_eq!( name_score( "Jxnxthan" , "Jonathan" ) , Some( 3 ) );
		assert_eq!( name_score( "Jxnxt" , "Jonat" ) , None );
	}

	#[test]
	fn a_link_is_made_with_bounds() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		for ( places , days ) in [ ( 0 , 7 ) , ( 1001 , 7 ) , ( 5 , 0 ) , ( 5 , 366 ) ] {
			let new = NewInviteLink { label: "x".into() , places , days , role: None };
			assert!( store.write( |tx| create( tx , &by( &admin ) , new ) ).is_err() );
		}
		let user = account( &store , "Ann" , Role::User );
		assert!( store.write( |tx| create( tx , &by( &user ) , new_link( 3 ) ) ).is_err() );
		let admin_role = NewInviteLink { role: Some( Role::Admin ) , ..new_link( 3 ) };
		assert!( store.write( |tx| create( tx , &by( &admin ) , admin_role ) ).is_err() );
	}

	#[test]
	fn joining_takes_a_place_and_the_last_place_goes_once() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &admin , 1 );
		let ( user , sign_in ) = join( &store , &link.credential , "  Ann " ).unwrap();
		assert_eq!( ( user.display_name.as_str() , user.role ) , ( "Ann" , Role::User ) );
		assert!( matches!( sign_in , SignIn::Session( _ ) ) );
		let err = join( &store , &link.credential , "Bob" ).unwrap_err();
		assert_eq!( message( err ) , ( 409 , "invite_link_full".into() ) );
		let stored = store.read( |tx| load( tx , &link.link.id ) ).unwrap();
		assert_eq!( stored.accounts , vec![ user.id ] );
	}

	#[test]
	fn a_viewer_link_makes_viewers_and_names_are_bounded() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = store
			.write( |tx| {
				create( tx , &by( &admin ) , NewInviteLink { role: Some( Role::Viewer ) , ..new_link( 3 ) } )
			} )
			.unwrap();
		assert_eq!( join( &store , &link.credential , "Vi" ).unwrap().0.role , Role::Viewer );
		assert_eq!( message( join( &store , &link.credential , " " ).unwrap_err() ).0 , 400 );
		assert_eq!( message( join( &store , &link.credential , &"x".repeat( 81 ) ).unwrap_err() ).0 , 400 );
	}

	#[test]
	fn a_dead_or_unknown_link_is_404_invite_link_invalid() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &admin , 2 );
		let wrong = format!( "{}.nope" , link.link.id );
		for text in [ wrong , "junk".to_string() ] {
			assert_eq!(
				message( join( &store , &text , "Ann" ).unwrap_err() ),
				( 404 , "invite_link_invalid".into() )
			);
		}
		store.write( |tx| revoke( tx , &by( &admin ) , &link.link.id ) ).unwrap();
		assert_eq!( message( join( &store , &link.credential , "Ann" ).unwrap_err() ).0 , 404 );
		store.write( |tx| switch_on( tx , &by( &admin ) , &link.link.id ) ).unwrap();
		assert!( join( &store , &link.credential , "Ann" ).is_ok() );
	}

	#[test]
	fn a_link_stops_when_its_maker_is_disabled_or_no_longer_admin() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &admin , 5 );
		store.write( |tx| users::set_role( tx , &by( &owner ) , admin.id , Role::User ) ).unwrap();
		assert_eq!( message( join( &store , &link.credential , "Ann" ).unwrap_err() ).0 , 404 );
		store.write( |tx| users::set_role( tx , &by( &owner ) , admin.id , Role::Admin ) ).unwrap();
		assert!( join( &store , &link.credential , "Ann" ).is_ok() );
		store.write( |tx| users::set_disabled( tx , &by( &owner ) , admin.id , true ) ).unwrap();
		assert_eq!( message( join( &store , &link.credential , "Bea" ).unwrap_err() ).0 , 404 );
	}

	#[test]
	fn matching_offers_only_accounts_this_link_made() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &admin , 5 );
		let other = made( &store , &admin , 5 );
		join( &store , &link.credential , "Annabel" ).unwrap();
		join( &store , &link.credential , "Ann" ).unwrap();
		join( &store , &other.credential , "Anne" ).unwrap();
		let found = store.read( |tx| match_names( tx , &link.credential , "ann" ) ).unwrap();
		let names: Vec<&str> = found.iter().map( |c| c.user.display_name.as_str() ).collect();
		assert_eq!( names , vec![ "Ann" , "Annabel" ] );
		assert!( store.read( |tx| match_names( tx , &link.credential , "zed" ) ).unwrap().is_empty() );
	}

	#[test]
	fn claiming_an_account_without_a_pin_signs_in() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &admin , 5 );
		let ( ann , _ ) = join( &store , &link.credential , "Ann" ).unwrap();
		let guard = AttemptGuard::for_guesses();
		let ( user , sign_in ) =
			claim( &store , &policy() , &guard , &link.credential , ann.id , None , None ).unwrap();
		assert_eq!( user.id , ann.id );
		assert!( matches!( sign_in , SignIn::Session( _ ) ) );
		let err = claim( &store , &policy() , &guard , &link.credential , 999 , None , None ).unwrap_err();
		assert_eq!( message( err ) , ( 404 , "no_such_account".into() ) );
		let err =
			claim( &store , &policy() , &guard , &link.credential , admin.id , None , None ).unwrap_err();
		assert_eq!( message( err ) , ( 404 , "no_such_account".into() ) );
	}

	#[test]
	fn a_pin_is_needed_checked_and_locks_after_five_misses() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &admin , 5 );
		let ( ann , _ ) = join( &store , &link.credential , "Ann" ).unwrap();
		let hash = hash_pin( "1234" ).unwrap();
		store.write( |tx| set_pin( tx , ann.id , hash ) ).unwrap();
		let guard = AttemptGuard::for_guesses();
		let try_pin = |pin: Option<&str>| {
			claim( &store , &policy() , &guard , &link.credential , ann.id , pin , None ).map( |_| () )
		};
		assert_eq!( message( try_pin( None ).unwrap_err() ) , ( 403 , "pin_needed".into() ) );
		for _ in 0..5 {
			assert_eq!( message( try_pin( Some( "0000" ) ).unwrap_err() ) , ( 403 , "pin_wrong".into() ) );
		}
		assert_eq!( message( try_pin( Some( "1234" ) ).unwrap_err() ) , ( 429 , "pin_locked".into() ) );
	}

	#[test]
	fn the_right_pin_signs_in() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &admin , 5 );
		let ( ann , _ ) = join( &store , &link.credential , "Ann" ).unwrap();
		let hash = hash_pin( "12345678" ).unwrap();
		store.write( |tx| set_pin( tx , ann.id , hash ) ).unwrap();
		let guard = AttemptGuard::for_guesses();
		assert!(
			claim( &store , &policy() , &guard , &link.credential , ann.id , Some( "12345678" ) , None )
				.is_ok()
		);
	}

	#[test]
	fn a_usable_password_without_a_pin_blocks_the_claim() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &admin , 5 );
		let ( ann , _ ) = join( &store , &link.credential , "Ann" ).unwrap();
		store
			.write( |tx| {
				tx.update::<User>( USERS , ann.id , |u| {
					u.password_hash = "x".into();
					Ok( () )
				} )
			} )
			.unwrap();
		let guard = AttemptGuard::for_guesses();
		let err =
			claim( &store , &policy() , &guard , &link.credential , ann.id , None , None ).unwrap_err();
		assert_eq!( message( err ) , ( 403 , "use_password".into() ) );
		let mut off = policy();
		off.passwords = false;
		assert!( claim( &store , &off , &guard , &link.credential , ann.id , None , None ).is_ok() );
	}

	#[test]
	fn a_pin_is_four_to_eight_digits() {
		for good in [ "1234" , "12345678" ] {
			assert!( validate_pin( good ).is_ok() );
		}
		for bad in [ "123" , "123456789" , "12a4" , "" ] {
			assert_eq!(
				message( validate_pin( bad ).unwrap_err() ),
				( 400 , "a PIN is 4 to 8 digits".into() )
			);
		}
	}

	#[test]
	fn places_never_go_below_the_people_already_in() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &admin , 5 );
		for name in [ "A1" , "B2" , "C3" ] {
			join( &store , &link.credential , name ).unwrap();
		}
		assert!(
			store.write( |tx| set_limits( tx , &by( &admin ) , &link.link.id , Some( 2 ) , None ) ).is_err()
		);
		let grown = store
			.write( |tx| set_limits( tx , &by( &admin ) , &link.link.id , Some( 3 ) , Some( 30 ) ) )
			.unwrap();
		assert_eq!( grown.max_uses , 3 );
	}

	#[test]
	fn a_link_a_key_grew_is_that_keys_and_dies_with_it() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &admin , 5 );
		let key = store
			.write( |tx| {
				crate::models::api_keys::create_own(
					tx,
					&by( &admin ),
					100,
					crate::models::api_keys::NewKey {
						name: "k".into(),
						role: Role::Admin,
						lifetime: crate::models::api_keys::Lifetime::Never,
					},
				)
			} )
			.unwrap();
		let as_key = By::Account { id: admin.id , key: key.key.id.clone() };
		store.write( |tx| set_limits( tx , &as_key , &link.link.id , Some( 9 ) , None ) ).unwrap();
		let ended = store
			.write( |tx| crate::models::api_keys::revoke( tx , &by( &admin ) , &key.key.id ) )
			.unwrap();
		assert_eq!( ended.ended.invite_links , 1 );
		assert_eq!( message( join( &store , &link.credential , "Ann" ).unwrap_err() ).0 , 404 );
	}

	#[test]
	fn delete_is_soft_and_restore_follows_the_rules() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &admin , 5 );
		store.write( |tx| delete( tx , &by( &admin ) , &link.link.id ) ).unwrap();
		assert!( store.read( |tx| list( tx ) ).unwrap().is_empty() );
		assert_eq!( message( join( &store , &link.credential , "Ann" ).unwrap_err() ).0 , 404 );
		assert!( store.write( |tx| delete( tx , &by( &admin ) , &link.link.id ) ).is_err() );
		store.write( |tx| restore( tx , &by( &admin ) , &link.link.id ) ).unwrap();
		assert!( join( &store , &link.credential , "Ann" ).is_ok() );
		let err = store.write( |tx| restore( tx , &by( &admin ) , &link.link.id ) ).unwrap_err();
		assert_eq!( message( err ) , ( 404 , "it is not there to restore".into() ) );
	}

	#[test]
	fn purge_keeps_live_links_and_drops_old_dead_ones() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let live = made( &store , &admin , 2 );
		let old = made( &store , &admin , 2 );
		store
			.write( |tx| {
				tx.update::<InviteLink>( INVITE_LINKS , &old.link.id , |l| {
					l.revoked_at = Some( Time::now().plus_days( -31 ) );
					Ok( () )
				} )
			} )
			.unwrap();
		assert_eq!( store.write( purge ).unwrap() , 1 );
		assert!( store.read( |tx| get( tx , &live.link.id ) ).unwrap().is_some() );
	}
}
