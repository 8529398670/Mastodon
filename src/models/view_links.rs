//! View links: one account opened read-only for whoever holds the link
//! (AUTH-62 to AUTH-68, AUTH-77, AUTH-78).

use serde::{ Deserialize , Serialize };

use super::credentials::{ self , Marks };
use super::owner::{ self , Act };
use super::sessions::{ self , Created , Policy };
use super::{ By , Kind , User , users };
use crate::db::{ Store , Tx , VIEW_LINKS };
use crate::encryption;
use crate::errors::{ Result , conflict , invalid , not_found };
use crate::time::{ self , Time };

/// The most uses a limited link may have (AUTH-63).
pub const MAX_USES: i64 = 1000;
/// The longest a link may last: 365 days, in minutes (AUTH-63).
pub const MAX_MINUTES: i64 = 365 * 24 * 60;
/// How long a link lasts when the request says nothing: 7 days (AUTH-63).
pub const DEFAULT_MINUTES: i64 = 7 * 24 * 60;
const LABEL_MAX_CHARS: usize = 80;
const KEPT_DAYS: i64 = 30;

/// One link, as it is stored under its id.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct ViewLink {
	pub id: String,
	pub user_id: u64,
	pub label: String,
	pub secret_hash: String,
	/// 0 is unlimited.
	pub max_uses: u32,
	pub uses: u32,
	pub show_banner: bool,
	pub auto_open: bool,
	pub created_by: u64,
	pub created_at: Option<Time>,
	/// Zero or absent: never.
	#[serde( deserialize_with = "time::never" )]
	pub expires_at: Option<Time>,
	pub last_used_at: Option<Time>,
	pub revoked_at: Option<Time>,
}

impl ViewLink {
	pub fn is_expired( &self ) -> bool {
		self.expires_at.is_some_and( Time::is_past )
	}

	pub fn is_used_up( &self ) -> bool {
		self.max_uses != 0 && self.uses >= self.max_uses
	}

	/// Opens a view now: not revoked, expired or used up.
	pub fn is_live( &self ) -> bool {
		self.revoked_at.is_none() && !self.is_expired() && !self.is_used_up()
	}
}

/// What a link is made with; fields are read the same way at every door.
#[derive( Debug , Clone , Default )]
pub struct NewViewLink {
	pub label: String,
	/// Absent or 0 unlimited, else 1 to 1000.
	pub max_uses: Option<i64>,
	/// Absent 7 days, 0 never, else up to 365 days.
	pub expires_in_minutes: Option<i64>,
	pub show_banner: bool,
	pub auto_open: bool,
}

/// A link just made. The credential is shown once, as `/view/<credential>`.
#[derive( Debug , Clone )]
pub struct Made {
	pub link: ViewLink,
	pub credential: String,
}

fn bad_link() -> crate::errors::Refusal {
	invalid(
		"label must be at most 80 characters, max_uses 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600",
	)
}

fn not_found_link() -> crate::errors::Refusal {
	not_found( "view link not found" )
}

/// The refusal for every failed redeem (AUTH-5, AUTH-65).
fn invalid_view() -> crate::errors::Refusal {
	invalid( "invalid view link" )
}

pub fn get( tx: &Tx , id: &str ) -> Result<Option<ViewLink>> {
	tx.get( VIEW_LINKS , id )
}

/// The account's links, newest first (AUTH-63).
pub fn list( tx: &Tx , user_id: u64 ) -> Result<Vec<ViewLink>> {
	let mut links: Vec<ViewLink> =
		tx.list::<ViewLink>( VIEW_LINKS )?.into_iter().filter( |l| l.user_id == user_id ).collect();
	links.sort_by( |a , b| b.created_at.cmp( &a.created_at ) );
	Ok( links )
}

/// Only a person's account is opened: not the owner seat, not a service account
/// (AUTH-62, AUTH-65).
fn viewable( user: &User ) -> bool {
	user.kind == Kind::Person
}

/// Makes a link for `user_id`: the person for themselves, or an admin by the
/// ladder (AUTH-26). The owner seat and service accounts get none (409).
pub fn create( tx: &Tx , by: &By , user_id: u64 , new: NewViewLink ) -> Result<Made> {
	let label = new.label.trim().to_string();
	if label.chars().count() > LABEL_MAX_CHARS {
		return Err( bad_link().into() );
	}
	let uses = match new.max_uses {
		None | Some( 0 ) => 0,
		Some( n ) if ( 1..=MAX_USES ).contains( &n ) => n,
		Some( _ ) => return Err( bad_link().into() ),
	};
	let minutes = match new.expires_in_minutes {
		None => Some( DEFAULT_MINUTES ),
		Some( 0 ) => None,
		Some( n ) if ( 1..=MAX_MINUTES ).contains( &n ) => Some( n ),
		Some( _ ) => return Err( bad_link().into() ),
	};
	if new.auto_open && uses != 0 {
		return Err( invalid( "auto_open needs unlimited uses: max_uses 0" ).into() );
	}
	let target = owner::guard_id( tx , by , user_id , Act::Other )?;
	if !viewable( &target ) {
		return Err( conflict( "this account has no view links" ).into() );
	}
	let secret = encryption::random_token::<24>();
	let now = Time::now();
	let link = ViewLink {
		id: encryption::random_token::<12>(),
		user_id,
		label,
		secret_hash: encryption::hash_token( &secret ),
		max_uses: uses as u32,
		show_banner: new.show_banner,
		auto_open: new.auto_open,
		created_by: by.id(),
		created_at: Some( now ),
		expires_at: minutes.map( |m| now.plus_minutes( m ) ),
		..ViewLink::default()
	};
	tx.put( VIEW_LINKS , &link.id , &link )?;
	Ok( Made { credential: credentials::join( &link.id , &secret ) , link } )
}

/// Switches a link off and ends every session it made, at once (AUTH-67).
/// Answers the link and how many sessions ended.
pub fn revoke( tx: &Tx , by: &By , user_id: u64 , link_id: &str ) -> Result<( ViewLink , usize )> {
	owner::guard_id( tx , by , user_id , Act::Other )?;
	let found = get( tx , link_id )?.filter( |link| link.user_id == user_id );
	if found.is_none() {
		return Err( not_found_link().into() );
	}
	let link = tx
		.update::<ViewLink>( VIEW_LINKS , link_id , |link| {
			link.revoked_at.get_or_insert_with( Time::now );
			Ok( () )
		} )?
		.ok_or_else( not_found_link )?;
	let ended = sessions::end_of_view_link( tx , link_id )?;
	Ok( ( link , ended ) )
}

/// Revokes all the account's links, for revoke access (AUTH-67). The sessions
/// they made end with the account's own. Answers how many were live.
pub( super ) fn revoke_all_of( tx: &Tx , user_id: u64 ) -> Result<usize> {
	let mut live = 0;
	for link in list( tx , user_id )? {
		if link.revoked_at.is_none() {
			tx.update::<ViewLink>( VIEW_LINKS , &link.id , |link| {
				link.revoked_at = Some( Time::now() );
				Ok( () )
			} )?;
			live += usize::from( link.is_live() );
		}
	}
	Ok( live )
}

/// Deletes the account's links, for delete (AUTH-67). Answers how many were live.
pub( super ) fn delete_all_of( tx: &Tx , user_id: u64 ) -> Result<usize> {
	let mut live = 0;
	tx.delete_where::<ViewLink>( VIEW_LINKS , |link| {
		let doomed = link.user_id == user_id;
		live += usize::from( doomed && link.is_live() );
		doomed
	} )?;
	Ok( live )
}

/// What a view made.
#[derive( Debug , Clone )]
pub struct Opened {
	pub user: User,
	pub link: ViewLink,
	pub created: Created,
}

/// Opens a view (AUTH-65), in one write transaction (no bcrypt: the secret is
/// random): the link exists, the secret matches, it is not revoked, expired or
/// used up, and the account is enabled and a person; then `uses++`,
/// `last_used_at`, and a session marked with the link, ending no later than it.
/// A view never asks for a code. With `auto` (AUTH-78) a link without
/// `auto_open` is 409 before anything is counted. Every other failure is 400
/// `invalid view link`.
pub fn redeem(
	store: &Store,
	policy: &Policy,
	credential: &str,
	auto: bool,
	replacing: Option<&str>,
) -> Result<Opened> {
	let parts = credentials::parse( credential ).ok_or_else( invalid_view )?;
	store.write( |tx| {
		let mut link = get( tx , parts.id )?.ok_or_else( invalid_view )?;
		if !encryption::token_matches( parts.secret , &link.secret_hash ) || !link.is_live() {
			return Err( invalid_view().into() );
		}
		let user = match users::get( tx , link.user_id )? {
			Some( user ) if user.is_live() && viewable( &user ) => user,
			_ => return Err( invalid_view().into() ),
		};
		if auto && !link.auto_open {
			return Err( conflict( "this view link opens only when the visitor confirms" ).into() );
		}
		link.uses += 1;
		link.last_used_at = Some( Time::now() );
		tx.put( VIEW_LINKS , &link.id , &link )?;
		if let Some( old ) = replacing {
			sessions::delete( tx , old )?;
		}
		let created =
			sessions::create( tx , policy , user.id , &Marks::default() , &link.id , link.expires_at )?;
		Ok( Opened { user , link , created } )
	} )
}

/// Drops links revoked or expired more than 30 days ago (DATA-20).
pub fn purge( tx: &Tx ) -> Result<usize> {
	let cutoff = Time::now().plus_days( -KEPT_DAYS );
	Ok( tx.delete_where::<ViewLink>( VIEW_LINKS , |link| {
		link.revoked_at.is_some_and( |at| at < cutoff )
			|| link.expires_at.is_some_and( |at| at < cutoff )
	} )? )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::credentials::test_support::{ account , by , make_owner , policy , store };
	use crate::models::{ Role , sessions::Lookup };

	fn made( store: &Store , by_whom: &By , user: &User , new: NewViewLink ) -> Made {
		store.write( |tx| create( tx , by_whom , user.id , new ) ).unwrap()
	}

	fn message( err: crate::errors::Error ) -> ( u16 , String ) {
		let refusal = crate::errors::as_refusal( &err ).unwrap();
		( refusal.status , refusal.message.clone() )
	}

	#[test]
	fn a_link_reads_its_options_the_same_everywhere() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let link = made( &store , &by( &ann ) , &ann , NewViewLink::default() );
		assert_eq!( link.link.max_uses , 0 );
		let days = link.link.expires_at.unwrap().seconds_since( Time::now() );
		assert!( ( 7 * 86_400 - 5..=7 * 86_400 ).contains( &days ) );
		let never = made(
			&store,
			&by( &ann ),
			&ann,
			NewViewLink { expires_in_minutes: Some( 0 ) , ..NewViewLink::default() },
		);
		assert!( never.link.expires_at.is_none() );
		for new in [
			NewViewLink { max_uses: Some( 1001 ) , ..NewViewLink::default() },
			NewViewLink { max_uses: Some( -1 ) , ..NewViewLink::default() },
			NewViewLink { expires_in_minutes: Some( MAX_MINUTES + 1 ) , ..NewViewLink::default() },
			NewViewLink { label: "x".repeat( 81 ) , ..NewViewLink::default() },
		] {
			assert_eq!(
				message( store.write( |tx| create( tx , &by( &ann ) , ann.id , new ) ).unwrap_err() ).0,
				400
			);
		}
	}

	#[test]
	fn auto_open_needs_unlimited_uses() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let new = NewViewLink { max_uses: Some( 3 ) , auto_open: true , ..NewViewLink::default() };
		let err = store.write( |tx| create( tx , &by( &ann ) , ann.id , new ) ).unwrap_err();
		assert_eq!( message( err ) , ( 400 , "auto_open needs unlimited uses: max_uses 0".into() ) );
	}

	#[test]
	fn a_view_is_a_read_only_session_marked_with_its_link() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let link = made( &store , &by( &admin ) , &admin , NewViewLink::default() );
		let opened = redeem( &store , &policy() , &link.credential , false , None ).unwrap();
		assert_eq!( opened.link.uses , 1 );
		assert_eq!( opened.created.session.view_link_id , link.link.id );
		let found = store.read( |tx| sessions::lookup( tx , &opened.created.credential ) ).unwrap();
		let Lookup::Live( found ) = found else { panic!( "not live" ) };
		assert_eq!( found.role , Role::Viewer , "an admin's view acts as viewer" );
		assert_eq!( found.user.role , Role::Admin );
	}

	#[test]
	fn a_view_never_outlasts_its_link() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let link = made(
			&store,
			&by( &ann ),
			&ann,
			NewViewLink { expires_in_minutes: Some( 10 ) , ..NewViewLink::default() },
		);
		let opened = redeem( &store , &policy() , &link.credential , false , None ).unwrap();
		assert!( opened.created.session.expires_at <= link.link.expires_at );
	}

	#[test]
	fn a_limited_link_runs_out_but_keeps_its_views() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let link = made(
			&store,
			&by( &ann ),
			&ann,
			NewViewLink { max_uses: Some( 1 ) , ..NewViewLink::default() },
		);
		let opened = redeem( &store , &policy() , &link.credential , false , None ).unwrap();
		assert_eq!(
			message( redeem( &store , &policy() , &link.credential , false , None ).unwrap_err() ),
			( 400 , "invalid view link".into() )
		);
		assert!( matches!(
			store.read( |tx| sessions::lookup( tx , &opened.created.credential ) ).unwrap(),
			Lookup::Live( _ )
		) );
	}

	#[test]
	fn every_failure_is_the_same_answer() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let link = made( &store , &by( &ann ) , &ann , NewViewLink::default() );
		let wrong = format!( "{}.nope" , link.link.id );
		for text in [ wrong , "junk".to_string() , String::new() ] {
			assert_eq!(
				message( redeem( &store , &policy() , &text , false , None ).unwrap_err() ),
				( 400 , "invalid view link".into() )
			);
		}
	}

	#[test]
	fn revoking_ends_every_session_the_link_made_at_once() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let link = made( &store , &by( &ann ) , &ann , NewViewLink::default() );
		let first = redeem( &store , &policy() , &link.credential , false , None ).unwrap();
		let second = redeem( &store , &policy() , &link.credential , false , None ).unwrap();
		let ( _ , ended ) = store.write( |tx| revoke( tx , &by( &ann ) , ann.id , &link.link.id ) ).unwrap();
		assert_eq!( ended , 2 );
		for opened in [ first , second ] {
			assert!( matches!(
				store.read( |tx| sessions::lookup( tx , &opened.created.credential ) ).unwrap(),
				Lookup::Dead
			) );
		}
		assert!( redeem( &store , &policy() , &link.credential , false , None ).is_err() );
	}

	#[test]
	fn a_link_that_asks_for_confirmation_spends_nothing_when_opened_automatically() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let link = made( &store , &by( &ann ) , &ann , NewViewLink::default() );
		let err = redeem( &store , &policy() , &link.credential , true , None ).unwrap_err();
		assert_eq!( crate::errors::as_refusal( &err ).unwrap().status , 409 );
		let stored = store.read( |tx| get( tx , &link.link.id ) ).unwrap().unwrap();
		assert_eq!( stored.uses , 0 );
		let auto = made(
			&store,
			&by( &ann ),
			&ann,
			NewViewLink { auto_open: true , ..NewViewLink::default() },
		);
		assert!( redeem( &store , &policy() , &auto.credential , true , None ).is_ok() );
	}

	#[test]
	fn disabling_the_account_stops_every_view() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let ann = account( &store , "Ann" , Role::User );
		let link = made( &store , &by( &ann ) , &ann , NewViewLink::default() );
		let opened = redeem( &store , &policy() , &link.credential , false , None ).unwrap();
		store.write( |tx| users::set_disabled( tx , &by( &admin ) , ann.id , true ) ).unwrap();
		assert!( redeem( &store , &policy() , &link.credential , false , None ).is_err() );
		assert!( matches!(
			store.read( |tx| sessions::lookup( tx , &opened.created.credential ) ).unwrap(),
			Lookup::Dead
		) );
	}

	#[test]
	fn revoking_access_revokes_the_links_and_deleting_deletes_them() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let ann = account( &store , "Ann" , Role::User );
		let link = made( &store , &by( &ann ) , &ann , NewViewLink::default() );
		let change = store.write( |tx| users::revoke_access( tx , &by( &admin ) , ann.id ) ).unwrap();
		assert_eq!( change.ended.view_links , 1 );
		assert!( redeem( &store , &policy() , &link.credential , false , None ).is_err() );
		store.write( |tx| users::delete( tx , &by( &admin ) , ann.id ) ).unwrap();
		assert!( store.read( |tx| get( tx , &link.link.id ) ).unwrap().is_none() );
	}

	#[test]
	fn an_admin_follows_the_ladder_and_seats_and_services_get_none() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		make_owner( &store , &owner );
		let admin = account( &store , "Adam" , Role::Admin );
		let other = account( &store , "Bea" , Role::Admin );
		let attempt = |actor: &User , target: u64| {
			store.write( |tx| create( tx , &by( actor ) , target , NewViewLink::default() ) ).map( |_| () )
		};
		assert!( attempt( &owner , admin.id ).is_ok() );
		assert_eq!(
			crate::errors::as_refusal( &attempt( &admin , other.id ).unwrap_err() )
				.and_then( |r| r.sent_code() ),
			Some( "owner_required" )
		);
		let service =
			store.write( |tx| users::create_service( tx , &by( &owner ) , "Portal" , false ) ).unwrap();
		assert_eq!(
			crate::errors::as_refusal( &attempt( &owner , service.id ).unwrap_err() ).unwrap().status,
			409
		);
	}

	#[test]
	fn purge_drops_old_revoked_links() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let link = made( &store , &by( &ann ) , &ann , NewViewLink::default() );
		store
			.write( |tx| {
				tx.update::<ViewLink>( VIEW_LINKS , &link.link.id , |l| {
					l.revoked_at = Some( Time::now().plus_days( -31 ) );
					Ok( () )
				} )
			} )
			.unwrap();
		assert_eq!( store.write( purge ).unwrap() , 1 );
	}
}
