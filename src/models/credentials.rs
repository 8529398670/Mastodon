//! The shape every random credential shares (AUTH-1), the marks a sign-in
//! carries, and what ending access ends (AUTH-21, KEY-22).

use std::collections::BTreeSet;
use std::ops::AddAssign;

use super::{ By , api_keys , login_tokens , sessions };
use crate::db::{ API_KEYS , Tx };
use crate::errors::Result;

/// The longest credential text read at all: anything longer is not one.
const MAX_CREDENTIAL_CHARS: usize = 256;

/// A credential split into its id (the record's key) and its secret.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub struct Credential<'text> {
	pub id: &'text str,
	pub secret: &'text str,
}

/// Reads `<id>.<secret>` after trimming whitespace and `/`. `None` for anything
/// else; the caller answers the same whatever was wrong (AUTH-5).
pub fn parse( text: &str ) -> Option<Credential<'_>> {
	let text = text.trim_matches( |c: char| c.is_whitespace() || c == '/' );
	if text.len() > MAX_CREDENTIAL_CHARS {
		return None;
	}
	let ( id , secret ) = text.split_once( '.' )?;
	let url_safe = |part: &str| {
		!part.is_empty()
			&& part.bytes().all( |b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' )
	};
	( url_safe( id ) && url_safe( secret ) ).then_some( Credential { id , secret } )
}

pub fn join( id: &str , secret: &str ) -> String {
	format!( "{id}.{secret}" )
}

/// What a way in remembers about who made it, so the sessions and logs that
/// follow can say so.
#[derive( Debug , Clone , Default , PartialEq , Eq )]
pub struct Marks {
	/// The key whose lineage this is (KEY-22), or empty.
	pub minted_by_key: String,
	/// The admin who reissued the link, or 0.
	pub issued_by: u64,
}

impl Marks {
	/// A change by `by` that reissues something for another account.
	pub fn issued_by( by: &By ) -> Marks {
		Marks { minted_by_key: by.key().to_string() , issued_by: by.id() }
	}

	/// A thing the account made for itself, by whatever door it holds.
	pub fn lineage( by: &By ) -> Marks {
		Marks { minted_by_key: by.key().to_string() , issued_by: 0 }
	}
}

/// What a change ended, as counts: the activity entry and the `Revoked` reply
/// are made from it.
#[derive( Debug , Clone , Copy , Default , PartialEq , Eq )]
pub struct Ended {
	pub sessions: usize,
	/// Phone apps signed out.
	pub apps: usize,
	pub login_links: usize,
	pub challenges: usize,
	pub api_keys: usize,
	pub invite_links: usize,
	pub view_links: usize,
	pub passwords: usize,
}

impl AddAssign for Ended {
	fn add_assign( &mut self , other: Ended ) {
		self.sessions += other.sessions;
		self.apps += other.apps;
		self.login_links += other.login_links;
		self.challenges += other.challenges;
		self.api_keys += other.api_keys;
		self.invite_links += other.invite_links;
		self.view_links += other.view_links;
		self.passwords += other.passwords;
	}
}

/// Ends everything the given keys made, and every key they minted, down the
/// chain (KEY-22): their unused login links, the sessions those opened, the
/// apps those sessions let in, pending two-factor challenges, invite links; the keys themselves are
/// revoked. The keys named are not touched.
pub fn void_made_by( tx: &Tx , key_ids: &[ String ] ) -> Result<Ended> {
	let mut ended = Ended::default();
	let mut seen: BTreeSet<String> = key_ids.iter().cloned().collect();
	let mut queue: Vec<String> = key_ids.to_vec();
	while let Some( key_id ) = queue.pop() {
		ended.login_links += login_tokens::delete_unused_made_by_key( tx , &key_id )?;
		ended.sessions += sessions::end_made_by_key( tx , &key_id )?;
		ended.apps += super::social::oauth::end_made_by_key( tx , &key_id )?;
		ended.challenges += super::two_factor::delete_challenges_made_by_key( tx , &key_id )?;
		ended.invite_links += super::invite_links::switch_off_made_by_key( tx , &key_id )?;
		for child in api_keys::revoke_minted_by( tx , &key_id )? {
			ended.api_keys += 1;
			if seen.insert( child.clone() ) {
				queue.push( child );
			}
		}
	}
	Ok( ended )
}

/// [`void_made_by`] for every key an account holds, whatever state it is in
/// (`voidWhatKeysMadeTx`): runs when the account is disabled, loses admin, has
/// its access revoked or is deleted.
pub fn void_made_by_keys_of( tx: &Tx , user_id: u64 ) -> Result<Ended> {
	let ids: Vec<String> = tx
		.list::<api_keys::ApiKey>( API_KEYS )?
		.into_iter()
		.filter( |key| key.user_id == user_id )
		.map( |key| key.id )
		.collect();
	void_made_by( tx , &ids )
}

/// A store in a temporary folder, for the tests of every model.
#[cfg( test )]
pub( crate ) mod test_support {
	use crate::db::{ Options , Store };
	use crate::encryption::Key;
	use crate::models::{ By , Role , User , users };

	pub fn store() -> ( tempfile::TempDir , Store ) {
		let folder = tempfile::tempdir().expect( "a temporary folder" );
		let options = Options { root: Key::random() , encrypt: true , migrations: &[] };
		let store = Store::open( &folder.path().join( "app.db" ) , &options ).expect( "open" );
		( folder , store )
	}

	/// An account of `role`, made by the operator.
	pub fn account( store: &Store , name: &str , role: Role ) -> User {
		store
			.write( |tx| {
				users::create(
					tx,
					&By::Operator,
					users::NewUser { display_name: name.into() , role , expires_at: None },
				)
			} )
			.expect( "create" )
	}

	pub fn by( user: &User ) -> By {
		By::Account { id: user.id , key: String::new() }
	}

	pub fn policy() -> crate::models::sessions::Policy {
		crate::models::sessions::Policy {
			session_ttl_seconds: 3600,
			session_max_age_seconds: 7200,
			two_factor: true,
			passwords: true,
		}
	}

	/// Makes `user` the owner.
	pub fn make_owner( store: &Store , user: &User ) {
		store.write( |tx| crate::models::owner::set_owner( tx , user.id ) ).expect( "owner" );
	}
}
