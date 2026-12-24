//! The social server: who is on it, what they post, who sees it.
//!
//! Every function that changes something takes a [`Cx`]: the transaction, what
//! this server is called, and a list of the effects open streams are told of
//! once the change is saved. What goes to other servers is queued in the same
//! transaction, so it is sent if and only if the change was kept.

pub mod accounts;
pub mod entities;
pub mod export;
pub mod filters;
pub mod graph;
pub mod import;
pub mod lists;
pub mod media;
pub mod notifications;
pub mod oauth;
pub mod polls;
pub mod reports;
pub mod search;
pub mod statuses;
pub mod text;
pub mod timelines;
pub mod visibility;

use std::cell::RefCell;
use std::sync::atomic::{ AtomicU64 , Ordering };

use crate::db::{ Bucket , Page , Tx };
use crate::errors::{ Refusal , Result , not_found , refuse };
use crate::time::Time;

pub use accounts::Account;
pub use statuses::{ Status , Visibility };

/// Whether this server talks to others, the least first.
#[derive( Debug , Clone , Copy , PartialEq , Eq , PartialOrd , Ord , Default )]
pub enum Mode {
	#[default]
	Off,
	Allowlist,
	Open,
}

impl Mode {
	pub fn parse( text: &str ) -> Mode {
		match text {
			"allowlist" => Mode::Allowlist,
			"open" => Mode::Open,
			_ => Mode::Off,
		}
	}

	pub fn as_str( self ) -> &'static str {
		match self {
			Mode::Off => "off",
			Mode::Allowlist => "allowlist",
			Mode::Open => "open",
		}
	}
}

/// What the rules need to know about this server.
#[derive( Debug , Clone , Default )]
pub struct Env {
	/// The address links in a reply start with.
	pub base: String,
	/// The address other servers know everything here by. Without federation
	/// it is `base`.
	pub origin: String,
	/// What comes after the second @ in an address here.
	pub domain: String,
	pub mode: Mode,
	pub max_characters: usize,
}

impl Env {
	pub fn federates( &self ) -> bool {
		self.mode != Mode::Off
	}
}

/// Who hears of a change.
#[derive( Debug , Clone , PartialEq , Eq , Hash )]
pub enum Stream {
	User( u64 ),
	Local,
	All,
	Tag( String ),
	LocalTag( String ),
	List( u64 ),
	Direct( u64 ),
}

#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum What {
	New( u64 ),
	Edited( u64 ),
	Deleted( u64 ),
	/// The notification's id.
	Notified( u64 ),
	/// The conversation's id.
	Conversation( u64 ),
}

/// One change, for the streams that asked about it.
#[derive( Debug , Clone )]
pub struct Event {
	pub what: What,
	pub streams: Vec<Stream>,
}

/// The effects of one transaction, told once it is saved.
#[derive( Debug , Default )]
pub struct Effects( RefCell<Vec<Event>> );

impl Effects {
	pub fn tell( &self , what: What , streams: Vec<Stream> ) {
		if !streams.is_empty() {
			self.0.borrow_mut().push( Event { what , streams } );
		}
	}

	pub fn take( self ) -> Vec<Event> {
		self.0.into_inner()
	}
}

/// What a rule works with.
#[derive( Clone , Copy )]
pub struct Cx<'a> {
	pub tx: &'a Tx<'a>,
	pub env: &'a Env,
	pub fx: &'a Effects,
}

/// A new id: its first 48 bits are the time, so ids sort by age, and each is
/// larger than the one before.
pub fn new_id() -> u64 {
	static LAST: AtomicU64 = AtomicU64::new( 0 );
	let now = ( Time::now().unix_millis().max( 0 ) as u64 ) << 16;
	let next = |last: u64| Some( now.max( last + 1 ) );
	let last = LAST.try_update( Ordering::SeqCst , Ordering::SeqCst , next ).unwrap_or( now );
	now.max( last + 1 )
}

/// An id for something made elsewhere at `at`, so it sorts among what was made
/// here then. Never later than now.
pub fn id_at( at: Time ) -> u64 {
	let millis = at.unix_millis().clamp( 0 , Time::now().unix_millis() ) as u64;
	let noise = u16::from_be_bytes( crate::encryption::random_bytes::<2>() );
	( millis << 16 ) | u64::from( noise )
}

pub fn no_record() -> Refusal {
	not_found( "Record not found" )
}

pub fn unprocessable( message: impl Into<String> ) -> Refusal {
	refuse( 422 , message )
}

/// Rows read at a time while a page is filled.
const BATCH: usize = 40;
/// Rows looked at before a page is sent as it is, however few it has.
const MOST_READ: usize = 2000;

/// Fills a page from an index, leaving out what `keep` says no to, and reads
/// on until the page is full. Newest first.
pub fn fill<T: serde::de::DeserializeOwned , R>(
	tx: &Tx,
	bucket: Bucket,
	prefix: &[ u8 ],
	page: &Page,
	mut keep: impl FnMut( u64 , T ) -> Result<Option<R>>,
) -> Result<Vec<R>> {
	let from_oldest = page.min_id.is_some();
	let mut next = Page { limit: BATCH , ..*page };
	let mut kept = Vec::new();
	let mut read = 0;
	while kept.len() < page.limit && read < MOST_READ {
		let mut rows = tx.page::<T>( bucket , prefix , &next )?;
		let count = rows.len();
		read += count;
		if from_oldest {
			next.min_id = rows.first().map( |( id , _ )| *id ).or( next.min_id );
			rows.reverse();
		} else {
			next.max_id = rows.last().map( |( id , _ )| *id ).or( next.max_id );
		}
		for ( id , row ) in rows {
			if kept.len() == page.limit {
				break;
			}
			if let Some( row ) = keep( id , row )? {
				kept.push( row );
			}
		}
		if count < BATCH {
			break;
		}
	}
	if from_oldest {
		kept.reverse();
	}
	Ok( kept )
}

#[cfg( test )]
pub mod test_support {
	use super::*;
	use crate::db::Store;
	use crate::models::Role;
	use crate::models::credentials::test_support::{ account , store };

	/// A store with a social server in it.
	pub struct Town {
		_folder: tempfile::TempDir,
		pub store: Store,
		pub env: Env,
	}

	impl Town {
		pub fn new() -> Town {
			let ( folder , store ) = store();
			let base = "https://here.example".to_string();
			let env = Env {
				origin: base.clone(),
				base,
				domain: "here.example".into(),
				mode: Mode::Off,
				max_characters: 500,
			};
			Town { _folder: folder , store , env }
		}

		pub fn write<R>( &self , work: impl FnOnce( &Cx ) -> Result<R> ) -> Result<R> {
			let fx = Effects::default();
			self.store.write( |tx| work( &Cx { tx , env: &self.env , fx: &fx } ) )
		}

		pub fn read<R>( &self , work: impl FnOnce( &Cx ) -> Result<R> ) -> R {
			let fx = Effects::default();
			self.store.read( |tx| work( &Cx { tx , env: &self.env , fx: &fx } ) ).unwrap()
		}

		pub fn person( &self , name: &str ) -> Account {
			let user = account( &self.store , name , Role::User );
			self.write( |cx| accounts::claim( cx , &user , &name.to_lowercase() ) ).unwrap()
		}

		/// Someone on another server.
		pub fn stranger( &self , name: &str , domain: &str ) -> Account {
			self.write( |cx| {
				let uri = format!( "https://{domain}/users/{name}" );
				let account = Account {
					id: new_id(),
					username: name.into(),
					domain: domain.into(),
					inbox: format!( "{uri}/inbox" ),
					url: uri.clone(),
					uri,
					created_at: Some( Time::now() ),
					..Account::default()
				};
				accounts::put_new( cx.tx , &account )?;
				Ok( account )
			} )
			.unwrap()
		}

		pub fn post( &self , author: &Account , text: &str , visibility: Visibility ) -> Status {
			self.reply( author , text , visibility , None )
		}

		pub fn reply(
			&self,
			author: &Account,
			text: &str,
			visibility: Visibility,
			to: Option<&Status>,
		) -> Status {
			self.write( |cx| {
				let author = accounts::require( cx.tx , author.id )?;
				statuses::create( cx , &author , statuses::Draft {
					text: text.into(),
					visibility: Some( visibility ),
					in_reply_to: to.map( |to| to.id ),
					..statuses::Draft::default()
				} )
			} )
			.unwrap()
		}

		pub fn follow( &self , from: &Account , to: &Account ) {
			self.write( |cx| {
				let ( from , to ) = ( accounts::require( cx.tx , from.id )? , accounts::require( cx.tx , to.id )? );
				graph::follow( cx , &from , &to , graph::Wishes::default() )
			} )
			.unwrap();
		}
	}
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::db::{ HOME , pair };
	use crate::models::credentials::test_support::store;

	#[test]
	fn ids_only_grow() {
		let ids: Vec<u64> = ( 0..1000 ).map( |_| new_id() ).collect();
		assert!( ids.is_sorted_by( |a , b| a < b ) );
		let old = id_at( Time::now().plus_days( -1 ) );
		assert!( old < ids[ 0 ] );
		assert!( id_at( Time::now().plus_days( 9 ) ) >> 16 <= new_id() >> 16 );
	}

	#[test]
	fn a_page_starts_from_either_end() {
		let ( _folder , store ) = store();
		store
			.write( |tx| {
				for id in 1..=100_u64 {
					tx.put( HOME , pair( 7 , id ) , &id )?;
				}
				tx.put( HOME , pair( 8 , 1 ) , &1 )?;
				tx.put( HOME , pair( 6 , 999 ) , &999 )
			} )
			.unwrap();
		let page = |page: Page| {
			store
				.read( |tx| fill( tx , HOME , &7_u64.to_be_bytes() , &page , |id , _: u64| Ok( Some( id ) ) ) )
				.unwrap()
		};
		let all = Page { limit: 3 , ..Page::default() };
		assert_eq!( page( all ) , [ 100 , 99 , 98 ] );
		assert_eq!( page( Page { max_id: Some( 98 ) , ..all } ) , [ 97 , 96 , 95 ] );
		assert_eq!( page( Page { since_id: Some( 50 ) , ..all } ) , [ 100 , 99 , 98 ] );
		assert_eq!( page( Page { min_id: Some( 50 ) , ..all } ) , [ 53 , 52 , 51 ] );
		assert_eq!( page( Page { min_id: Some( 98 ) , ..all } ) , [ 100 , 99 ] );
		assert_eq!( page( Page { max_id: Some( 2 ) , ..all } ) , [ 1 ] );
		assert!( page( Page { max_id: Some( 1 ) , ..all } ).is_empty() );
		// Leaving rows out does not leave the page short.
		let even = |from: Page| {
			store
				.read( |tx| {
					fill( tx , HOME , &7_u64.to_be_bytes() , &from , |id , _: u64| {
						Ok( ( id % 25 == 0 ).then_some( id ) )
					} )
				} )
				.unwrap()
		};
		assert_eq!( even( all ) , [ 100 , 75 , 50 ] );
		assert_eq!( even( Page { min_id: Some( 0 ) , ..all } ) , [ 75 , 50 , 25 ] );
	}
}
