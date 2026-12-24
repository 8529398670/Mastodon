//! The store (spec 02): named buckets of JSON records in one redb file.
//!
//! Only this module touches the storage engine. Models work inside a
//! transaction with plain structs; sealing at rest happens here, so no model
//! can forget it (DATA-3).

mod file;
mod migrate;

use std::cell::RefCell;
use std::fs;
use std::path::{ Path , PathBuf };
use std::sync::{ Arc , Condvar , Mutex };
use std::time::{ Duration , Instant };

use redb::{ Database , ReadableDatabase , ReadableTable , TableDefinition , TableError };
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::encryption::Key;
use crate::errors::{ Context , Result };
use crate::models::social::search::Index;

pub use file::{ SealedField , check_file , is_open_elsewhere , rekey_file };
pub use migrate::Migration;

/// How long a writer waits for another, and an opener for the file's lock
/// (DATA-35).
const LOCK_WAIT: Duration = Duration::from_secs( 5 );

/// A page cache per database: small, because an instance is.
const CACHE_BYTES: usize = 16 << 20;

/// The sealing marker's value: records are bound to their place (DATA-30).
const SEALING: &str = "2";

type Table = TableDefinition<'static , &'static [ u8 ] , &'static [ u8 ]>;

/// Unsealed facts about the file itself: its schema version and sealing.
const SCHEMA: Table = TableDefinition::new( "schema" );
const SEQUENCES: TableDefinition<'static , &'static str , u64> = TableDefinition::new( "sequences" );

/// A named map from a key to one JSON record.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub struct Bucket( pub &'static str );

impl Bucket {
	const fn table( self ) -> Table {
		TableDefinition::new( self.0 )
	}
}

pub const USERS: Bucket = Bucket( "users" );
pub const SESSIONS: Bucket = Bucket( "sessions" );
pub const LOGIN_TOKENS: Bucket = Bucket( "login_tokens" );
pub const SIGN_IN_CHALLENGES: Bucket = Bucket( "sign_in_challenges" );
pub const API_KEYS: Bucket = Bucket( "api_keys" );
pub const INVITE_LINKS: Bucket = Bucket( "invite_links" );
pub const VIEW_LINKS: Bucket = Bucket( "view_links" );
pub const MIRRORS: Bucket = Bucket( "mirrors" );
pub const MIRROR_LINKS: Bucket = Bucket( "mirror_links" );
pub const FILES: Bucket = Bucket( "files" );
pub const WEBHOOKS: Bucket = Bucket( "webhooks" );
pub const WEBHOOK_DELIVERIES: Bucket = Bucket( "webhook_deliveries" );
pub const JOBS: Bucket = Bucket( "jobs" );
pub const IP_NAMES: Bucket = Bucket( "ip_names" );
pub const META: Bucket = Bucket( "meta" );
/// The registry of instances. Only `control.db` uses it.
pub const INSTANCES: Bucket = Bucket( "instances" );

// The social server. A key written `a + b` is `pair( a , b )`.

/// Account id: a profile, of someone here or on another server.
pub const SOCIAL_ACCOUNTS: Bucket = Bucket( "social_accounts" );
/// `name@domain`, or the name alone for someone here: account id.
pub const SOCIAL_NAMES: Bucket = Bucket( "social_names" );
/// User id: account id.
pub const SOCIAL_USERS: Bucket = Bucket( "social_users" );
/// The address another server gave an account, a post or a boost: its id.
pub const SOCIAL_URIS: Bucket = Bucket( "social_uris" );
/// What is fixed about this server: its domain once federated, its own key.
pub const SOCIAL_META: Bucket = Bucket( "social_meta" );
/// Status id.
pub const STATUSES: Bucket = Bucket( "statuses" );
/// Author + status.
pub const ACCOUNT_STATUSES: Bucket = Bucket( "account_statuses" );
/// Reader + status: what their home timeline shows.
pub const HOME: Bucket = Bucket( "home" );
/// Status id: public posts from here, and from everywhere.
pub const PUBLIC_LOCAL: Bucket = Bucket( "public_local" );
pub const PUBLIC_ALL: Bucket = Bucket( "public_all" );
/// The hashtag, in lower case: its name as first written and its id.
pub const TAGS: Bucket = Bucket( "tags" );
/// Tag id + status.
pub const TAG_STATUSES: Bucket = Bucket( "tag_statuses" );
/// Reader + tag id, and the other way round.
pub const TAG_FOLLOWS: Bucket = Bucket( "tag_follows" );
pub const TAG_FOLLOWERS: Bucket = Bucket( "tag_followers" );
/// Parent + reply.
pub const REPLIES: Bucket = Bucket( "replies" );
/// A favourite, bookmark or boost, by kind, account and status: its id.
pub const MARKS: Bucket = Bucket( "marks" );
/// Kind, account, mark id: status.
pub const MARKED: Bucket = Bucket( "marked" );
/// Kind, status, mark id: account.
pub const MARKED_BY: Bucket = Bucket( "marked_by" );
/// Follower + followed, and the other way round.
pub const FOLLOWS: Bucket = Bucket( "follows" );
pub const FOLLOWERS: Bucket = Bucket( "followers" );
/// Asked + asker.
pub const FOLLOW_REQUESTS: Bucket = Bucket( "follow_requests" );
/// Blocker + blocked, and the other way round.
pub const BLOCKS: Bucket = Bucket( "blocks" );
pub const BLOCKED_BY: Bucket = Bucket( "blocked_by" );
/// Muter + muted.
pub const MUTES: Bucket = Bucket( "mutes" );
/// Account id, then the server's name.
pub const DOMAIN_BLOCKS: Bucket = Bucket( "domain_blocks" );
/// Account + notification.
pub const NOTIFICATIONS: Bucket = Bucket( "notifications" );
/// Account + the first status of a direct conversation.
pub const CONVERSATIONS: Bucket = Bucket( "conversations" );
/// Account + list.
pub const LISTS: Bucket = Bucket( "lists" );
/// List + account, and the other way round.
pub const LIST_ACCOUNTS: Bucket = Bucket( "list_accounts" );
pub const ACCOUNT_LISTS: Bucket = Bucket( "account_lists" );
/// List + status.
pub const LIST_STATUSES: Bucket = Bucket( "list_statuses" );
/// Account + filter.
pub const FILTERS: Bucket = Bucket( "filters" );
/// Account id: how far they have read.
pub const MARKERS: Bucket = Bucket( "markers" );
/// Media id: a picture, video or sound.
pub const SOCIAL_MEDIA: Bucket = Bucket( "social_media" );
/// Status + voter.
pub const POLL_VOTES: Bucket = Bucket( "poll_votes" );
pub const REPORTS: Bucket = Bucket( "reports" );
/// Account id, then the key an app sent: the post it made.
pub const IDEMPOTENCY: Bucket = Bucket( "idempotency" );
/// Account + scheduled post.
pub const SCHEDULED: Bucket = Bucket( "scheduled" );
/// Account id and the id a post had elsewhere: the post it became here.
pub const IMPORTED: Bucket = Bucket( "imported" );
pub const OAUTH_APPS: Bucket = Bucket( "oauth_apps" );
pub const OAUTH_CODES: Bucket = Bucket( "oauth_codes" );
pub const OAUTH_TOKENS: Bucket = Bucket( "oauth_tokens" );
/// Another server's name: whether it is allowed or blocked, and how it does.
pub const FED_SERVERS: Bucket = Bucket( "fed_servers" );
pub const FED_QUEUE: Bucket = Bucket( "fed_queue" );
/// The hash of an activity's address: when it came.
pub const FED_SEEN: Bucket = Bucket( "fed_seen" );
/// Account id, or 0 for the server itself: the key it signs with.
pub const FED_KEYS: Bucket = Bucket( "fed_keys" );

/// Every bucket, all created when a database is opened, a cut-out feature's
/// included (DATA-2). An app adds its own here.
pub const BUCKETS: &[ Bucket ] = &[
	USERS,
	SESSIONS,
	LOGIN_TOKENS,
	SIGN_IN_CHALLENGES,
	API_KEYS,
	INVITE_LINKS,
	VIEW_LINKS,
	MIRRORS,
	MIRROR_LINKS,
	FILES,
	WEBHOOKS,
	WEBHOOK_DELIVERIES,
	JOBS,
	IP_NAMES,
	META,
	INSTANCES,
	SOCIAL_ACCOUNTS,
	SOCIAL_NAMES,
	SOCIAL_USERS,
	SOCIAL_URIS,
	SOCIAL_META,
	STATUSES,
	ACCOUNT_STATUSES,
	HOME,
	PUBLIC_LOCAL,
	PUBLIC_ALL,
	TAGS,
	TAG_STATUSES,
	TAG_FOLLOWS,
	TAG_FOLLOWERS,
	REPLIES,
	MARKS,
	MARKED,
	MARKED_BY,
	FOLLOWS,
	FOLLOWERS,
	FOLLOW_REQUESTS,
	BLOCKS,
	BLOCKED_BY,
	MUTES,
	DOMAIN_BLOCKS,
	NOTIFICATIONS,
	CONVERSATIONS,
	LISTS,
	LIST_ACCOUNTS,
	ACCOUNT_LISTS,
	LIST_STATUSES,
	FILTERS,
	MARKERS,
	SOCIAL_MEDIA,
	POLL_VOTES,
	REPORTS,
	IDEMPOTENCY,
	SCHEDULED,
	IMPORTED,
	OAUTH_APPS,
	OAUTH_CODES,
	OAUTH_TOKENS,
	FED_SERVERS,
	FED_QUEUE,
	FED_SEEN,
	FED_KEYS,
];

/// A record's key: an account id, or text (DATA-6).
pub trait RecordKey {
	fn key_bytes( &self ) -> Vec<u8>;
}

impl RecordKey for u64 {
	fn key_bytes( &self ) -> Vec<u8> {
		self.to_be_bytes().to_vec()
	}
}

impl RecordKey for str {
	fn key_bytes( &self ) -> Vec<u8> {
		self.as_bytes().to_vec()
	}
}

impl RecordKey for String {
	fn key_bytes( &self ) -> Vec<u8> {
		self.as_bytes().to_vec()
	}
}

impl RecordKey for [ u8 ] {
	fn key_bytes( &self ) -> Vec<u8> {
		self.to_vec()
	}
}

impl RecordKey for Vec<u8> {
	fn key_bytes( &self ) -> Vec<u8> {
		self.clone()
	}
}

impl<K: RecordKey + ?Sized> RecordKey for &K {
	fn key_bytes( &self ) -> Vec<u8> {
		( **self ).key_bytes()
	}
}

/// How a database is opened.
#[derive( Clone )]
pub struct Options {
	/// The key everything in this database derives from: `secret.key` for
	/// `control.db`, the instance's root key for an instance (INST-11).
	pub root: Key,
	/// `server.encrypt_at_rest`.
	pub encrypt: bool,
	/// The steps this database has to have run, oldest first.
	pub migrations: &'static [ Migration ],
}

/// The steps for an instance's database. Append only: a step that has shipped
/// is never edited, moved or removed (DATA-25).
pub const INSTANCE_MIGRATIONS: &[ Migration ] = &[];

/// The steps for `control.db`.
pub const CONTROL_MIGRATIONS: &[ Migration ] = &[];

/// Another process has the database open.
#[derive( Debug , Clone , thiserror::Error )]
#[error( "{} is in use: is another server running?" , .0.display() )]
pub struct InUse( pub PathBuf );

/// Another writer held the database for too long.
#[derive( Debug , Clone , Copy , thiserror::Error )]
#[error( "the database is busy: a writer waited too long" )]
pub struct Busy;

/// One open database file.
pub struct Store {
	db: Database,
	path: PathBuf,
	root: Key,
	seal: Option<Key>,
	writer: Gate,
	search_index: Arc<Index>,
}

impl Store {
	/// Opens the file, making it if it is not there, and brings its schema up
	/// to date before anything reads it.
	pub fn open( path: &Path , options: &Options ) -> Result<Store> {
		let is_new = !path.exists();
		if let Some( folder ) = path.parent() {
			create_private_dir( folder )?;
		}
		let store = Store {
			db: open_database( path )?,
			path: path.to_path_buf(),
			root: options.root.clone(),
			seal: options.encrypt.then( || options.root.subkey( "db" ) ),
			writer: Gate::default(),
			search_index: Arc::default(),
		};
		set_private( path )?;
		store.prepare( is_new , options.migrations )?;
		Ok( store )
	}

	/// The key this database's own fields are sealed under: `totp`, `files`,
	/// `webhooks`, `logs`.
	pub fn key( &self , purpose: &str ) -> Key {
		self.root.subkey( purpose )
	}

	/// Runs `work` on one fixed moment of the database.
	pub fn read<R>( &self , work: impl FnOnce( &Tx ) -> Result<R> ) -> Result<R> {
		let tx = Tx {
			inner: Inner::Read( self.db.begin_read()? ),
			store: self,
			after_commit: RefCell::default(),
		};
		work( &tx )
	}

	/// Runs `work` as the only writer and commits what it did, unless it
	/// fails. Slow work (bcrypt, network, files) does not belong inside:
	/// every other writer waits (DATA-33).
	pub fn write<R>( &self , work: impl FnOnce( &Tx ) -> Result<R> ) -> Result<R> {
		let _turn = self.writer.enter()?;
		let tx = Tx {
			inner: Inner::Write( self.db.begin_write()? ),
			store: self,
			after_commit: RefCell::default(),
		};
		let result = work( &tx )?;
		let Tx { inner , after_commit , .. } = tx;
		if let Inner::Write( raw ) = inner {
			raw.commit()?;
		}
		drop( _turn );
		for run in after_commit.into_inner() {
			run();
		}
		Ok( result )
	}

	/// Runs `work` as a write and throws everything it did away.
	pub fn dry_run<R>( &self , work: impl FnOnce( &Tx ) -> Result<R> ) -> Result<R> {
		let _turn = self.writer.enter()?;
		let tx = Tx {
			inner: Inner::Write( self.db.begin_write()? ),
			store: self,
			after_commit: RefCell::default(),
		};
		let result = work( &tx );
		if let Inner::Write( raw ) = tx.inner {
			raw.abort()?;
		}
		result
	}

	/// Copies one moment of the database into a new file, sealed as it is,
	/// while the server goes on working (DATA-36).
	pub fn snapshot( &self , to: &Path ) -> Result<()> {
		file::copy( &self.db , to )
	}

	fn prepare( &self , is_new: bool , migrations: &'static [ Migration ] ) -> Result<()> {
		let raw = self.db.begin_write()?;
		for bucket in BUCKETS {
			raw.open_table( bucket.table() )?;
		}
		raw.open_table( SEQUENCES )?;
		let mut schema = raw.open_table( SCHEMA )?;
		if is_new {
			schema.insert( b"sealing".as_slice() , SEALING.as_bytes() )?;
			schema.insert( b"version".as_slice() , migrations.len().to_string().as_bytes() )?;
		}
		drop( schema );
		raw.commit()?;
		migrate::run( self , migrations )
	}

	/// The number of migration steps that have run on this database.
	pub fn schema_version( &self ) -> Result<usize> {
		file::schema_version( &self.db )
	}
}

enum Inner {
	Read( redb::ReadTransaction ),
	Write( redb::WriteTransaction ),
}

/// One transaction: a fixed moment to read, or the only writer's turn.
pub struct Tx<'s> {
	inner: Inner,
	store: &'s Store,
	after_commit: RefCell<Vec<Box<dyn FnOnce()>>>,
}

impl<'s> Tx<'s> {
	/// See [`Store::key`].
	pub fn key( &self , purpose: &str ) -> Key {
		self.store.key( purpose )
	}

	/// The database itself, for work that needs a newer moment of it.
	pub fn store( &self ) -> &'s Store {
		self.store
	}

	/// The words of this database's posts.
	pub fn search_index( &self ) -> &'s Arc<Index> {
		&self.store.search_index
	}

	/// Runs `work` once this write has committed, and never if it does not.
	pub fn after_commit( &self , work: impl FnOnce() + 'static ) {
		self.after_commit.borrow_mut().push( Box::new( work ) );
	}

	pub fn get<T: DeserializeOwned>(
		&self,
		bucket: Bucket,
		key: impl RecordKey,
	) -> Result<Option<T>> {
		let key = key.key_bytes();
		let raw = match &self.inner {
			Inner::Read( tx ) => {
				tx.open_table( bucket.table() )?.get( key.as_slice() )?.map( |v| v.value().to_vec() )
			}
			Inner::Write( tx ) => {
				tx.open_table( bucket.table() )?.get( key.as_slice() )?.map( |v| v.value().to_vec() )
			}
		};
		raw.map( |raw| decode( bucket , &key , &raw , self.store.seal.as_ref() ) ).transpose()
	}

	pub fn put( &self , bucket: Bucket , key: impl RecordKey , record: &impl Serialize ) -> Result<()> {
		let key = key.key_bytes();
		let raw = encode( bucket , &key , record , self.store.seal.as_ref() )?;
		self.writer()?.open_table( bucket.table() )?.insert( key.as_slice() , raw.as_slice() )?;
		Ok( () )
	}

	/// Removes a record. Answers whether it was there.
	pub fn delete( &self , bucket: Bucket , key: impl RecordKey ) -> Result<bool> {
		let key = key.key_bytes();
		let removed = self.writer()?.open_table( bucket.table() )?.remove( key.as_slice() )?.is_some();
		Ok( removed )
	}

	/// Every record with its key, in key order.
	pub fn entries<T: DeserializeOwned>( &self , bucket: Bucket ) -> Result<Vec<( Vec<u8> , T )>> {
		self.entries_from( bucket , b"" )
	}

	/// Every record whose key starts with `prefix`, with its key, in key order.
	pub fn entries_from<T: DeserializeOwned>(
		&self,
		bucket: Bucket,
		prefix: &[ u8 ],
	) -> Result<Vec<( Vec<u8> , T )>> {
		// The rows are taken out before any is opened, so a caller may write
		// to the bucket it is walking.
		let raw = match &self.inner {
			Inner::Read( tx ) => rows_from( &tx.open_table( bucket.table() )? , prefix )?,
			Inner::Write( tx ) => rows_from( &tx.open_table( bucket.table() )? , prefix )?,
		};
		raw.into_iter()
			.map( |( key , value )| {
				let record = decode( bucket , &key , &value , self.store.seal.as_ref() )?;
				Ok( ( key , record ) )
			} )
			.collect()
	}

	/// One page of an index whose keys are `prefix` and then an id. Newest
	/// first, whichever end it is taken from.
	pub fn page<T: DeserializeOwned>(
		&self,
		bucket: Bucket,
		prefix: &[ u8 ],
		page: &Page,
	) -> Result<Vec<( u64 , T )>> {
		let raw = match &self.inner {
			Inner::Read( tx ) => page_of( &tx.open_table( bucket.table() )? , prefix , page )?,
			Inner::Write( tx ) => page_of( &tx.open_table( bucket.table() )? , prefix , page )?,
		};
		raw.into_iter()
			.map( |( key , value )| {
				let record = decode( bucket , &key , &value , self.store.seal.as_ref() )?;
				let id = key[ prefix.len().. ].try_into().map( u64::from_be_bytes ).unwrap_or( 0 );
				Ok( ( id , record ) )
			} )
			.collect()
	}

	/// Whether a record is there, without opening it.
	pub fn has( &self , bucket: Bucket , key: impl RecordKey ) -> Result<bool> {
		let key = key.key_bytes();
		Ok( match &self.inner {
			Inner::Read( tx ) => tx.open_table( bucket.table() )?.get( key.as_slice() )?.is_some(),
			Inner::Write( tx ) => tx.open_table( bucket.table() )?.get( key.as_slice() )?.is_some(),
		} )
	}

	/// The keys that start with `prefix`, without opening the records.
	pub fn keys_from( &self , bucket: Bucket , prefix: &[ u8 ] ) -> Result<Vec<Vec<u8>>> {
		let rows = match &self.inner {
			Inner::Read( tx ) => rows_from( &tx.open_table( bucket.table() )? , prefix )?,
			Inner::Write( tx ) => rows_from( &tx.open_table( bucket.table() )? , prefix )?,
		};
		Ok( rows.into_iter().map( |( key , _ )| key ).collect() )
	}

	/// Every record, in key order.
	pub fn list<T: DeserializeOwned>( &self , bucket: Bucket ) -> Result<Vec<T>> {
		Ok( self.entries( bucket )?.into_iter().map( |( _ , record )| record ).collect() )
	}

	/// The first record, in key order, that `wanted` accepts.
	pub fn find<T: DeserializeOwned>(
		&self,
		bucket: Bucket,
		mut wanted: impl FnMut( &T ) -> bool,
	) -> Result<Option<T>> {
		Ok( self.list( bucket )?.into_iter().find( |record| wanted( record ) ) )
	}

	/// Changes one record in place and answers how it is now, or `None` when
	/// it is not there. A failing `change` leaves it as it was.
	pub fn update<T: Serialize + DeserializeOwned>(
		&self,
		bucket: Bucket,
		key: impl RecordKey,
		change: impl FnOnce( &mut T ) -> Result<()>,
	) -> Result<Option<T>> {
		let key = key.key_bytes();
		let Some( mut record ) = self.get::<T>( bucket , key.as_slice() )? else { return Ok( None ) };
		change( &mut record )?;
		self.put( bucket , key.as_slice() , &record )?;
		Ok( Some( record ) )
	}

	/// Deletes every record `doomed` accepts and answers how many.
	pub fn delete_where<T: DeserializeOwned>(
		&self,
		bucket: Bucket,
		mut doomed: impl FnMut( &T ) -> bool,
	) -> Result<usize> {
		let mut removed = 0;
		for ( key , record ) in self.entries::<T>( bucket )? {
			if doomed( &record ) {
				self.delete( bucket , key.as_slice() )?;
				removed += 1;
			}
		}
		Ok( removed )
	}

	/// The next id in a bucket's sequence: from 1, only growing, never reused
	/// (DATA-7).
	pub fn next_id( &self , bucket: Bucket ) -> Result<u64> {
		let mut sequences = self.writer()?.open_table( SEQUENCES )?;
		let next = sequences.get( bucket.0 )?.map_or( 0 , |last| last.value() ) + 1;
		sequences.insert( bucket.0 , next )?;
		Ok( next )
	}

	fn writer( &self ) -> Result<&redb::WriteTransaction> {
		match &self.inner {
			Inner::Write( tx ) => Ok( tx ),
			Inner::Read( _ ) => anyhow::bail!( "a write inside a read transaction" ),
		}
	}
}

/// Which part of an index to take. The ids themselves are left out.
#[derive( Debug , Clone , Copy , Default )]
pub struct Page {
	/// Only older than this.
	pub max_id: Option<u64>,
	/// Only newer than this, starting from the newest.
	pub since_id: Option<u64>,
	/// Only newer than this, starting from the oldest.
	pub min_id: Option<u64>,
	pub limit: usize,
}

fn page_of(
	table: &impl ReadableTable<&'static [ u8 ] , &'static [ u8 ]>,
	prefix: &[ u8 ],
	page: &Page,
) -> Result<Rows> {
	let after = page.min_id.max( page.since_id );
	let first = match after {
		Some( u64::MAX ) => return Ok( Rows::new() ),
		Some( id ) => id + 1,
		None => 0,
	};
	let last = match page.max_id {
		Some( 0 ) => return Ok( Rows::new() ),
		Some( id ) => id - 1,
		None => u64::MAX,
	};
	if first > last {
		return Ok( Rows::new() );
	}
	let from = [ prefix , &first.to_be_bytes() ].concat();
	let to = [ prefix , &last.to_be_bytes() ].concat();
	let range = table.range( from.as_slice()..=to.as_slice() )?;
	// A longer prefix can fall inside the range: its keys have another length.
	let length = prefix.len() + 8;
	let mut rows = Rows::new();
	let mut take = |row: std::result::Result<
		( redb::AccessGuard<'_ , &'static [ u8 ]> , redb::AccessGuard<'_ , &'static [ u8 ]> ),
		redb::StorageError,
	>| {
		let ( key , value ) = row?;
		if key.value().len() == length {
			rows.push( ( key.value().to_vec() , value.value().to_vec() ) );
		}
		Ok::<_ , redb::StorageError>( rows.len() < page.limit )
	};
	if page.limit == 0 {
		return Ok( Rows::new() );
	}
	if page.min_id.is_some() {
		for row in range {
			if !take( row )? {
				break;
			}
		}
		rows.reverse();
	} else {
		for row in range.rev() {
			if !take( row )? {
				break;
			}
		}
	}
	Ok( rows )
}

/// Two ids as one key: everything of the first, in the order of the second.
pub fn pair( first: u64 , second: u64 ) -> Vec<u8> {
	[ first.to_be_bytes() , second.to_be_bytes() ].concat()
}

type Rows = Vec<( Vec<u8> , Vec<u8> )>;

fn rows_from(
	table: &impl ReadableTable<&'static [ u8 ] , &'static [ u8 ]>,
	prefix: &[ u8 ],
) -> Result<Rows> {
	let mut rows = Vec::new();
	for row in table.range( prefix.. )? {
		let ( key , value ) = row?;
		if !key.value().starts_with( prefix ) {
			break;
		}
		rows.push( ( key.value().to_vec() , value.value().to_vec() ) );
	}
	Ok( rows )
}

/// What a sealed record is bound to: its bucket and key, so one moved
/// elsewhere does not open (DATA-26).
fn bound( bucket: Bucket , key: &[ u8 ] ) -> Vec<u8> {
	[ bucket.0.as_bytes() , &[ 0 ] , key ].concat()
}

fn encode(
	bucket: Bucket,
	key: &[ u8 ],
	record: &impl Serialize,
	seal: Option<&Key>,
) -> Result<Vec<u8>> {
	let plain = serde_json::to_vec( record )?;
	Ok( match seal {
		Some( seal ) => seal.seal( &plain , &bound( bucket , key ) ),
		None => plain,
	} )
}

fn decode<T: DeserializeOwned>(
	bucket: Bucket,
	key: &[ u8 ],
	raw: &[ u8 ],
	seal: Option<&Key>,
) -> Result<T> {
	let plain = match seal {
		Some( seal ) => &seal.open( raw , &bound( bucket , key ) ).with_context( || {
			format!( "a record in {} does not open: this is probably the wrong secret.key" , bucket.0 )
		} )?,
		None => raw,
	};
	serde_json::from_slice( plain ).with_context( || {
		format!(
			"a record in {} does not read: was server.encrypt_at_rest changed on this database?",
			bucket.0
		)
	} )
}

fn open_database( path: &Path ) -> Result<Database> {
	let started = Instant::now();
	loop {
		match Database::builder().set_cache_size( CACHE_BYTES ).create( path ) {
			Ok( db ) => return Ok( db ),
			Err( redb::DatabaseError::DatabaseAlreadyOpen ) => {
				if started.elapsed() >= LOCK_WAIT {
					return Err( InUse( path.to_path_buf() ).into() );
				}
				std::thread::sleep( Duration::from_millis( 50 ) );
			}
			Err( err ) => {
				return Err( err ).with_context( || format!( "could not open {}" , path.display() ) );
			}
		}
	}
}

/// Lets one writer in at a time and gives up on a turn that does not come.
#[derive( Default )]
struct Gate {
	taken: Mutex<bool>,
	freed: Condvar,
}

struct Turn<'g>( &'g Gate );

impl Gate {
	fn enter( &self ) -> Result<Turn<'_>> {
		let taken = self.taken.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
		let ( mut taken , waited ) = self
			.freed
			.wait_timeout_while( taken , LOCK_WAIT , |taken| *taken )
			.unwrap_or_else( |poisoned| poisoned.into_inner() );
		if waited.timed_out() && *taken {
			return Err( Busy.into() );
		}
		*taken = true;
		Ok( Turn( self ) )
	}
}

impl Drop for Turn<'_> {
	fn drop( &mut self ) {
		*self.0.taken.lock().unwrap_or_else( |poisoned| poisoned.into_inner() ) = false;
		self.0.freed.notify_one();
	}
}

/// Makes a folder and its parents, readable by this user only.
pub fn create_private_dir( folder: &Path ) -> Result<()> {
	let mut builder = fs::DirBuilder::new();
	builder.recursive( true );
	#[cfg( unix )]
	std::os::unix::fs::DirBuilderExt::mode( &mut builder , 0o700 );
	builder.create( folder ).with_context( || format!( "could not make {}" , folder.display() ) )
}

/// Leaves a file readable by this user only.
pub fn set_private( path: &Path ) -> Result<()> {
	#[cfg( unix )]
	fs::set_permissions( path , std::os::unix::fs::PermissionsExt::from_mode( 0o600 ) )
		.with_context( || format!( "could not restrict {}" , path.display() ) )?;
	#[cfg( not( unix ) )]
	let _ = path;
	Ok( () )
}

fn missing_table( err: &TableError ) -> bool {
	matches!( err , TableError::TableDoesNotExist( _ ) )
}
