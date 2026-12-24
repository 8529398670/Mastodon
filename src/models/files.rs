//! Files (spec 06): uploaded in pieces, sealed piece by piece under a key of
//! their own, never on disk in the clear.

use std::collections::{ BTreeSet , HashMap , HashSet };
use std::fs;
use std::io::{ self , Read , Seek , SeekFrom , Write };
use std::path::{ Path , PathBuf };
use std::sync::{ LazyLock , Mutex };

use macros::schema;

use super::mirrors::{ MirrorFns , MirrorPart };
use super::page::{ self , Page };
use super::soft_delete::{ self , SoftDelete };
use super::user_data::OnNameClash;
use super::user_data::{
	Context , Custom , Mirroring , Part , PartReader , PartReport , PartWriter , Places , same_name,
	suffixed,
};
use super::{ By , User };
use crate::db::{ FILES , SealedField , Store , Tx , USERS , create_private_dir , set_private };
use crate::encryption::{ self , Key , SEAL_OVERHEAD };
use crate::errors::{ Result , conflict , invalid , not_found , refuse };
use crate::time::{ self , Time };

/// The field key rotation re-seals (DATA-29): each file's own key.
pub const SEALED_FIELD: SealedField = SealedField { bucket: FILES , field: "key" , purpose: "files" };

/// The size of one piece of plaintext (FILE-5). Under the 1 MiB body limit on
/// purpose; not a config key.
pub const CHUNK_BYTES: u64 = 768 * 1024;

const OVERHEAD: u64 = SEAL_OVERHEAD as u64;
const SEALED_CHUNK: u64 = CHUNK_BYTES + OVERHEAD;
const NAME_MAX: usize = 255;
const TYPE_MAX: usize = 127;
/// A stray this young may still belong to an upload being made (FILE-24).
const STRAY_AGE_SECONDS: i64 = 24 * 60 * 60;

/// What `files:` in the config says.
#[derive( Debug , Clone , Copy )]
pub struct Settings {
	pub max_file_bytes: u64,
	pub quota_bytes_per_user: u64,
	pub abandoned_upload_hours: u64,
}

impl Default for Settings {
	fn default() -> Settings {
		Settings {
			max_file_bytes: 100 << 20,
			quota_bytes_per_user: 1 << 30,
			abandoned_upload_hours: 24,
		}
	}
}

/// Where the bytes live (FILE-14): `uploads/` for what is arriving,
/// `storage/files/` for what is finished.
#[derive( Debug , Clone )]
pub struct Dirs {
	uploads: PathBuf,
	finished: PathBuf,
}

impl Dirs {
	pub fn new( app_dir: &Path ) -> Dirs {
		Dirs { uploads: app_dir.join( "uploads" ) , finished: app_dir.join( "storage" ).join( "files" ) }
	}

	/// The folders of what posts show. They are apart from the files of the
	/// account page, whose sweep removes what it has no record of.
	pub fn social( app_dir: &Path ) -> Dirs {
		Dirs {
			uploads: app_dir.join( "uploads" ).join( "social" ),
			finished: app_dir.join( "storage" ).join( "social" ),
		}
	}

	pub fn uploads( &self ) -> &Path {
		&self.uploads
	}

	pub fn finished( &self ) -> &Path {
		&self.finished
	}

	/// Makes both folders, private to this user.
	pub fn create( &self ) -> Result<()> {
		create_private_dir( &self.uploads )?;
		create_private_dir( &self.finished )
	}

	/// Paths are made from the id alone (FILE-14), and only from an id that is
	/// plain base64url, so nothing can climb out of the folder.
	fn upload_path( &self , id: &str ) -> Result<PathBuf> {
		Ok( self.uploads.join( plain_id( id )? ) )
	}

	fn finished_path( &self , id: &str ) -> Result<PathBuf> {
		Ok( self.finished.join( plain_id( id )? ) )
	}
}

fn plain_id( id: &str ) -> Result<&str> {
	let plain = !id.is_empty()
		&& id.len() <= 64
		&& id.bytes().all( |byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' );
	anyhow::ensure!( plain , "not a file id" );
	Ok( id )
}

#[schema( doc = "Whether the bytes are all here." )]
pub enum State {
	Uploading,
	Ready,
}

impl Default for State {
	fn default() -> State {
		State::Uploading
	}
}

/// One file, as it is stored (`files` bucket). `key` is sealed and never leaves
/// the server.
#[derive( Debug , Clone , Default , serde::Serialize , serde::Deserialize )]
#[serde( default )]
pub struct File {
	pub id: String,
	pub user_id: u64,
	pub name: String,
	#[serde( rename = "type" )]
	pub media_type: String,
	pub size: u64,
	pub chunks: u64,
	pub received: u64,
	pub state: State,
	/// The file's key, 64 hex characters, sealed with the `files` subkey.
	pub key: String,
	pub created_at: Option<Time>,
	pub updated_at: Option<Time>,
	#[serde( deserialize_with = "time::never" )]
	pub deleted_at: Option<Time>,
	pub deleted_by: u64,
}

impl soft_delete::SoftDelete for File {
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

impl File {
	/// The length the data file has when it is whole (FILE-10).
	pub fn sealed_len( &self ) -> u64 {
		self.size + self.chunks * OVERHEAD
	}

	pub fn view( &self ) -> FileView {
		FileView {
			id: self.id.clone(),
			name: self.name.clone(),
			media_type: self.media_type.clone(),
			size: self.size,
			state: self.state,
			chunks: self.chunks,
			received: self.received,
			created_at: self.created_at.unwrap_or( Time::ZERO ),
		}
	}
}

/// A file as the API shows it: never the key.
#[schema( name = "File" )]
pub struct FileView {
	pub id: String,
	pub name: String,
	/// What the uploader said it was. Shown, never served.
	#[field( rename = "type" )]
	pub media_type: String,
	pub size: u64,
	pub state: State,
	pub chunks: u64,
	/// The next piece to send.
	pub received: u64,
	pub created_at: Time,
}

/// A row of the admin list.
#[schema( name = "AdminFile" )]
pub struct AdminFileRow {
	#[field( flatten )]
	pub file: FileView,
	pub user_id: u64,
	pub user_name: String,
}

/// Whose files a call may reach (FILE-16).
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Scope {
	/// The uploader's own routes.
	Owner( u64 ),
	/// The admin routes: everyone's.
	Admin,
}

impl Scope {
	fn reaches( self , file: &File ) -> bool {
		match self {
			Scope::Owner( id ) => file.user_id == id,
			Scope::Admin => true,
		}
	}
}

/// The piece count for a size (FILE-4).
pub fn chunks_for( size: u64 ) -> u64 {
	size.div_ceil( CHUNK_BYTES )
}

/// The plaintext length of piece `index` (FILE-5).
pub fn piece_len( size: u64 , index: u64 ) -> u64 {
	let chunks = chunks_for( size );
	if index + 1 < chunks { CHUNK_BYTES } else { size - chunks.saturating_sub( 1 ) * CHUNK_BYTES }
}

/// FILE-2: what follows the last `/` or `\`, without control characters or
/// U+FFFD, trimmed.
pub fn clean_name( raw: &str ) -> String {
	let tail = raw.rsplit( [ '/' , '\\' ] ).next().unwrap_or( "" );
	let kept: String = tail.chars().filter( |c| !c.is_control() && *c != '\u{FFFD}' ).collect();
	kept.trim().to_string()
}

fn name_fits( name: &str ) -> bool {
	( 1..=NAME_MAX ).contains( &name.len() )
}

fn aad( id: &str , index: u64 , chunks: u64 ) -> Vec<u8> {
	format!( "{id}|{index}|{chunks}" ).into_bytes()
}

fn seal_piece( key: &Key , id: &str , index: u64 , chunks: u64 , plain: &[ u8 ] ) -> Vec<u8> {
	key.seal( plain , &aad( id , index , chunks ) )
}

/// Seals a file's own key for its record (FILE-12).
pub fn seal_file_key( files_key: &Key , key: &Key ) -> String {
	files_key.seal_text( &key.to_hex() )
}

fn open_file_key( files_key: &Key , sealed: &str ) -> Result<Key> {
	let text = files_key.open_text( sealed ).map_err( |_| {
		anyhow::anyhow!( "a file's key does not open: probably the wrong secret.key" )
	} )?;
	Ok( Key::parse( &text )? )
}

fn file_key( tx: &Tx , file: &File ) -> Result<Key> {
	open_file_key( &tx.key( "files" ) , &file.key )
}

fn load( tx: &Tx , id: &str ) -> Result<Option<File>> {
	tx.get( FILES , id )
}

fn no_such_file() -> crate::errors::Refusal {
	not_found( "no such file" )
}

/// The bytes being staged could not be read from where they come from, as
/// opposed to not being written: an import's bundle is bad, not the disk.
#[derive( Debug , thiserror::Error )]
#[error( "could not read the file's bytes: {0}" )]
pub struct ReadFailed( #[source] pub io::Error );

/// A file that is in reach and not deleted, else 404 `no such file` (FILE-16).
pub fn find( tx: &Tx , scope: Scope , id: &str ) -> Result<File> {
	match load( tx , id )? {
		Some( file ) if scope.reaches( &file ) && !file.is_deleted() => Ok( file ),
		_ => Err( no_such_file().into() ),
	}
}

/// The bytes the account's not-deleted files take, uploads still arriving
/// counted at their full size (FILE-22).
pub fn used_bytes( tx: &Tx , user_id: u64 ) -> Result<u64> {
	Ok( tx
		.list::<File>( FILES )?
		.iter()
		.filter( |file| file.user_id == user_id && !file.is_deleted() )
		.map( |file| file.size )
		.sum() )
}

/// `used_bytes` for every account together (FILE-23), with what their posts
/// show.
pub fn total_used_bytes( tx: &Tx ) -> Result<u64> {
	let files: u64 =
		tx.list::<File>( FILES )?.iter().filter( |file| !file.is_deleted() ).map( |file| file.size ).sum();
	Ok( files + super::social::media::total_used_bytes( tx )? )
}

fn within_quota( settings: &Settings , used: u64 , size: u64 ) -> bool {
	used.saturating_add( size ) <= settings.quota_bytes_per_user
}

/// Starts an upload (FILE-2 to FILE-4). The quota is checked in the same
/// transaction that adds the record (FILE-22).
pub fn start(
	tx: &Tx,
	settings: &Settings,
	user_id: u64,
	name: &str,
	size: u64,
	media_type: &str,
) -> Result<File> {
	let name = clean_name( name );
	if !name_fits( &name ) || media_type.len() > TYPE_MAX {
		return Err( invalid( "a file needs a name and a size" ).into() );
	}
	if size > settings.max_file_bytes {
		return Err( conflict( "file_too_large" ).into() );
	}
	if !within_quota( settings , used_bytes( tx , user_id )? , size ) {
		return Err( conflict( "file_quota" ).into() );
	}
	let now = Time::now();
	let file = File {
		id: encryption::random_token::<12>(),
		user_id,
		name,
		media_type: media_type.to_string(),
		size,
		chunks: chunks_for( size ),
		received: 0,
		state: State::Uploading,
		key: seal_file_key( &tx.key( "files" ) , &Key::random() ),
		created_at: Some( now ),
		updated_at: Some( now ),
		deleted_at: None,
		deleted_by: 0,
	};
	tx.put( FILES , &file.id , &file )?;
	Ok( file )
}

/// At most one request at a time writes an upload (FILE-9). In process memory,
/// because the server is one process.
static UPLOADS_IN_HAND: LazyLock<Mutex<HashSet<String>>> =
	LazyLock::new( || Mutex::new( HashSet::new() ) );

struct UploadLock( String );

impl UploadLock {
	fn take( id: &str ) -> Result<UploadLock> {
		let mut held = UPLOADS_IN_HAND.lock().unwrap_or_else( |p| p.into_inner() );
		if !held.insert( id.to_string() ) {
			return Err( conflict( "another request is writing this upload" ).into() );
		}
		Ok( UploadLock( id.to_string() ) )
	}
}

impl Drop for UploadLock {
	fn drop( &mut self ) {
		UPLOADS_IN_HAND.lock().unwrap_or_else( |p| p.into_inner() ).remove( &self.0 );
	}
}

fn upload_lost() -> crate::errors::Refusal {
	not_found( "upload_lost" )
}

fn open_private( path: &Path , create: bool ) -> io::Result<fs::File> {
	let mut options = fs::OpenOptions::new();
	options.read( true ).write( true ).create( create );
	#[cfg( unix )]
	std::os::unix::fs::OpenOptionsExt::mode( &mut options , 0o600 );
	options.open( path )
}

/// Writes one sealed piece at its place, cuts the file just after it and syncs
/// (FILE-13). A piece past the end of what is there fails as `upload_lost`.
fn put_sealed_piece( path: &Path , index: u64 , sealed: &[ u8 ] ) -> Result<()> {
	let offset = index * SEALED_CHUNK;
	let mut data = match open_private( path , index == 0 ) {
		Ok( data ) => data,
		Err( err ) if err.kind() == io::ErrorKind::NotFound => return Err( upload_lost().into() ),
		Err( err ) => return Err( err.into() ),
	};
	if data.metadata()?.len() < offset {
		return Err( upload_lost().into() );
	}
	data.seek( SeekFrom::Start( offset ) )?;
	data.write_all( sealed )?;
	data.set_len( offset + sealed.len() as u64 )?;
	data.sync_all()?;
	Ok( () )
}

/// Takes piece `index` of an upload (FILE-6, FILE-7) and answers the number of
/// pieces now received.
pub fn write_piece(
	store: &Store,
	dirs: &Dirs,
	user_id: u64,
	file_id: &str,
	index: u64,
	body: &[ u8 ],
) -> Result<u64> {
	let _lock = UploadLock::take( file_id )?;
	let ( file , key ) = store.read( |tx| {
		let file = find( tx , Scope::Owner( user_id ) , file_id )?;
		let key = file_key( tx , &file )?;
		Ok( ( file , key ) )
	} )?;
	if file.state != State::Uploading || index != file.received {
		return Err( conflict( "that is not the next piece" ).with( "received" , file.received ).into() );
	}
	if index >= file.chunks {
		return Err( invalid( "bad piece number" ).into() );
	}
	if body.len() as u64 != piece_len( file.size , index ) {
		return Err( invalid( "that piece is the wrong size" ).into() );
	}
	let sealed = seal_piece( &key , &file.id , index , file.chunks , body );
	if index == 0 {
		dirs.create()?;
	}
	put_sealed_piece( &dirs.upload_path( &file.id )? , index , &sealed )?;
	store.write( |tx| {
		let moved = tx.update::<File>( FILES , file_id , |file| {
			if file.is_deleted() {
				return Err( no_such_file().into() );
			}
			file.received = index + 1;
			file.updated_at = Some( Time::now() );
			Ok( () )
		} )?;
		moved.ok_or_else( || no_such_file().into() ).map( |file| file.received )
	} )
}

/// Seals an upload (FILE-10, FILE-11). Idempotent on a `ready` file.
pub fn finish( store: &Store , dirs: &Dirs , by: &By , file_id: &str ) -> Result<File> {
	let _lock = UploadLock::take( file_id )?;
	let file = store.read( |tx| find( tx , Scope::Owner( by.id() ) , file_id ) )?;
	if file.state == State::Ready {
		return Ok( file );
	}
	if file.received != file.chunks {
		return Err( conflict( "some of the file has not arrived" )
			.with( "received" , file.received )
			.into() );
	}
	let from = dirs.upload_path( &file.id )?;
	let to = dirs.finished_path( &file.id )?;
	if file.chunks == 0 && !from.exists() && !to.exists() {
		dirs.create()?;
		drop( open_private( &from , true )? );
	}
	if from.exists() {
		if fs::metadata( &from )?.len() != file.sealed_len() {
			return Err( upload_lost().into() );
		}
		create_private_dir( dirs.finished() )?;
		fs::rename( &from , &to )?;
	} else if fs::metadata( &to ).map( |found| found.len() ).ok() != Some( file.sealed_len() ) {
		// Neither place has it, or what is in the final place is not this file.
		return Err( upload_lost().into() );
	}
	set_private( &to )?;
	store.write( |tx| {
		let done = tx
			.update::<File>( FILES , file_id , |file| {
				if file.is_deleted() {
					return Err( no_such_file().into() );
				}
				file.state = State::Ready;
				file.updated_at = Some( Time::now() );
				Ok( () )
			} )?
			.ok_or_else( no_such_file )?;
		crate::models::webhooks::emit(
			tx,
			by,
			crate::models::webhooks::event::FILE_UPLOADED,
			serde_json::json!( {
				"file_id": done.id , "user_id": done.user_id , "name": done.name , "size": done.size
			} ),
		);
		Ok( done )
	} )
}

/// The state of an upload, for a client that resumes (FILE-8).
pub fn details( tx: &Tx , user_id: u64 , file_id: &str ) -> Result<File> {
	find( tx , Scope::Owner( user_id ) , file_id )
}

// ---------------------------------------------------------------------------
// Lists

/// What a list can be sorted by (FILE-19).
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum SortBy {
	Name,
	Size,
	CreatedAt,
	UserName,
}

impl SortBy {
	pub fn parse( text: &str ) -> Option<SortBy> {
		match text {
			"name" => Some( SortBy::Name ),
			"size" => Some( SortBy::Size ),
			"created_at" => Some( SortBy::CreatedAt ),
			"user_name" => Some( SortBy::UserName ),
			_ => None,
		}
	}
}

#[derive( Debug , Clone )]
pub struct ListQuery {
	/// Substring of the name, and on the admin list of the owner's display
	/// name, in any case.
	pub q: String,
	/// Newest first when none is given.
	pub sort: Option<SortBy>,
	pub descending: bool,
	pub limit: usize,
	pub offset: usize,
}

impl Default for ListQuery {
	fn default() -> ListQuery {
		ListQuery { q: String::new() , sort: None , descending: false , limit: 200 , offset: 0 }
	}
}

/// The `ready`, not deleted files in reach, filtered, sorted and cut (FILE-19).
pub fn list( tx: &Tx , scope: Scope , query: &ListQuery ) -> Result<Page<AdminFileRow>> {
	let names: HashMap<u64 , String> =
		tx.list::<User>( USERS )?.into_iter().map( |user| ( user.id , user.display_name ) ).collect();
	let needle = query.q.to_lowercase();
	let mut rows: Vec<AdminFileRow> = tx
		.list::<File>( FILES )?
		.into_iter()
		.filter( |file| file.state == State::Ready && !file.is_deleted() && scope.reaches( file ) )
		.map( |file| AdminFileRow {
			user_name: names
				.get( &file.user_id )
				.cloned()
				.unwrap_or_else( || format!( "#{}" , file.user_id ) ),
			user_id: file.user_id,
			file: file.view(),
		} )
		.filter( |row| {
			needle.is_empty()
				|| row.file.name.to_lowercase().contains( &needle )
				|| ( scope == Scope::Admin && row.user_name.to_lowercase().contains( &needle ) )
		} )
		.collect();
	match query.sort {
		None => rows.sort_by( |a , b| b.file.created_at.cmp( &a.file.created_at ) ),
		Some( by ) => {
			rows.sort_by( |a , b| {
				let order = match by {
					SortBy::Name => a.file.name.to_lowercase().cmp( &b.file.name.to_lowercase() ),
					SortBy::Size => a.file.size.cmp( &b.file.size ),
					SortBy::CreatedAt => a.file.created_at.cmp( &b.file.created_at ),
					SortBy::UserName => a.user_name.to_lowercase().cmp( &b.user_name.to_lowercase() ),
				};
				if query.descending { order.reverse() } else { order }
			} );
		}
	}
	Ok( page::cut( rows , query.limit , query.offset ) )
}

// ---------------------------------------------------------------------------
// Rename, delete, restore

/// FILE-20. `expect`, when given, is the name the caller thinks it has: a
/// different stored name is a 409 carrying the current one as `name`. Answers
/// the name as stored.
pub fn rename(
	tx: &Tx,
	scope: Scope,
	file_id: &str,
	name: &str,
	expect: Option<&str>,
) -> Result<String> {
	let clean = clean_name( name );
	if !name_fits( &clean ) {
		return Err( invalid( "a file name must be 1-255 bytes" ).into() );
	}
	let renamed = tx.update::<File>( FILES , file_id , |file| {
		if !scope.reaches( file ) || file.is_deleted() || file.state != State::Ready {
			return Err( no_such_file().into() );
		}
		if let Some( expected ) = expect
			&& file.name != expected
		{
			return Err( conflict( "the name was changed somewhere else in the meantime" )
				.with( "name" , file.name.clone() )
				.into() );
		}
		file.name = clean.clone();
		file.updated_at = Some( Time::now() );
		Ok( () )
	} )?;
	if renamed.is_none() {
		return Err( no_such_file().into() );
	}
	Ok( clean )
}

/// FILE-21. A file still uploading can be deleted; one already deleted is a 404.
pub fn delete( tx: &Tx , scope: Scope , by: &By , file_id: &str ) -> Result<()> {
	let mut gone = None;
	tx.update::<File>( FILES , file_id , |file| {
		if !scope.reaches( file ) || file.is_deleted() {
			return Err( no_such_file().into() );
		}
		soft_delete::mark_deleted( file , by.id() );
		file.updated_at = Some( Time::now() );
		gone = Some( ( file.user_id , file.name.clone() ) );
		Ok( () )
	} )?;
	let Some( ( user_id , name ) ) = gone else { return Err( no_such_file().into() ) };
	crate::models::webhooks::emit(
		tx,
		by,
		crate::models::webhooks::event::FILE_DELETED,
		serde_json::json!( { "file_id": file_id , "user_id": user_id , "name": name } ),
	);
	Ok( () )
}

/// FILE-21: the checks in their order, then the quota again. The own-files
/// route answers 404 `it is not there to restore` for what is not the
/// caller's; the admin route reaches any.
pub fn restore( tx: &Tx , settings: &Settings , scope: Scope , by: &By , file_id: &str ) -> Result<File> {
	let gone = || not_found( "it is not there to restore" );
	let file = load( tx , file_id )?.filter( |file| scope.reaches( file ) ).ok_or_else( gone )?;
	soft_delete::check_restore( tx , &file , by )?;
	let used = used_bytes( tx , file.user_id )?;
	let restored = tx
		.update::<File>( FILES , file_id , |file| {
			soft_delete::unmark_deleted( file );
			// `used` did not count this file while it was deleted.
			if !within_quota( settings , used , file.size ) {
				return Err( conflict( "file_quota" ).into() );
			}
			file.updated_at = Some( Time::now() );
			Ok( () )
		} )?
		.ok_or_else( gone )?;
	Ok( restored )
}

// ---------------------------------------------------------------------------
// Download

/// A finished file being read back: pieces are opened one at a time, and a
/// piece that does not open ends the read with an error before any of its
/// bytes are given (FILE-15, FILE-29).
pub struct Reader {
	data: fs::File,
	key: Key,
	id: String,
	size: u64,
	chunks: u64,
	next: u64,
	plain: Vec<u8>,
	at: usize,
}

impl Reader {
	fn new( data: fs::File , key: Key , file: &File ) -> Reader {
		Reader {
			data,
			key,
			id: file.id.clone(),
			size: file.size,
			chunks: file.chunks,
			next: 0,
			plain: Vec::new(),
			at: 0,
		}
	}

	/// Goes on from byte `at` of the plaintext, for a player that asks for a
	/// part of a video.
	pub fn skip_to( &mut self , at: u64 ) -> io::Result<()> {
		let at = at.min( self.size );
		self.next = at / CHUNK_BYTES;
		self.plain.clear();
		self.at = 0;
		if self.next >= self.chunks {
			return Ok( () );
		}
		self.data.seek( SeekFrom::Start( self.next * SEALED_CHUNK ) )?;
		self.load_next()?;
		self.at = ( at % CHUNK_BYTES ) as usize;
		Ok( () )
	}

	fn load_next( &mut self ) -> io::Result<()> {
		let mut sealed = vec![ 0; ( piece_len( self.size , self.next ) + OVERHEAD ) as usize ];
		self.data.read_exact( &mut sealed )?;
		self.plain = self
			.key
			.open( &sealed , &aad( &self.id , self.next , self.chunks ) )
			.map_err( |_| io::Error::new( io::ErrorKind::InvalidData , "a piece did not open" ) )?;
		self.at = 0;
		self.next += 1;
		Ok( () )
	}
}

impl Read for Reader {
	fn read( &mut self , into: &mut [ u8 ] ) -> io::Result<usize> {
		if self.at >= self.plain.len() {
			if self.next >= self.chunks {
				return Ok( 0 );
			}
			self.load_next()?;
		}
		let count = into.len().min( self.plain.len() - self.at );
		into[ ..count ].copy_from_slice( &self.plain[ self.at..self.at + count ] );
		self.at += count;
		Ok( count )
	}
}

/// A file ready to send: its record and a reader over the plaintext.
pub struct Download {
	pub file: File,
	pub reader: Reader,
}

/// Opens a finished file for download (FILE-27, FILE-28). Whether the caller
/// may, and the activity log of an admin opening someone else's file (FILE-18),
/// are the route's.
pub fn open_download( store: &Store , dirs: &Dirs , scope: Scope , file_id: &str ) -> Result<Download> {
	let ( file , key ) = store.read( |tx| {
		let file = find( tx , scope , file_id )?;
		let key = file_key( tx , &file )?;
		Ok( ( file , key ) )
	} )?;
	if file.state != State::Ready {
		return Err( no_such_file().into() );
	}
	let data = open_finished( dirs , &file )?;
	Ok( Download { reader: Reader::new( data , key , &file ) , file } )
}

/// The data file of a finished file, or 404 when it is not whole (FILE-28).
fn open_finished( dirs: &Dirs , file: &File ) -> Result<fs::File> {
	let whole = fs::File::open( dirs.finished_path( &file.id )? )
		.ok()
		.filter( |data| data.metadata().is_ok_and( |found| found.len() == file.sealed_len() ) );
	whole.ok_or_else( || {
		eprintln!( "[files] file {} has a record but not the right data on disk" , file.id );
		no_such_file().into()
	} )
}

/// The `Content-Disposition` of a download (FILE-27, RFC 6266).
pub fn content_disposition( name: &str ) -> String {
	let fallback: String = name
		.chars()
		.map( |c| if c.is_ascii_alphanumeric() || matches!( c , '.' | '-' | '_' ) { c } else { '_' } )
		.collect();
	let mut encoded = String::new();
	for byte in name.bytes() {
		if byte.is_ascii_alphanumeric() || matches!( byte , b'.' | b'-' | b'_' | b'~' ) {
			encoded.push( byte as char );
		} else {
			encoded.push_str( &format!( "%{byte:02X}" ) );
		}
	}
	format!( "attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}" )
}

// ---------------------------------------------------------------------------
// Staged bytes: copies, imports and mirrors (FILE-31 to FILE-33)

/// Bytes written to `uploads/` while a change is being made. Once the change
/// is kept, `commit` moves them into place; dropped without it, they are
/// removed, so a change that is not kept leaves no bytes.
pub struct Staging {
	dirs: Dirs,
	staged: Mutex<BTreeSet<String>>,
}

/// A file whose bytes are staged but whose record is not made yet.
#[derive( Debug , Clone )]
pub struct Staged {
	pub id: String,
	pub key: Key,
	pub size: u64,
}

impl Staged {
	/// Stands in for bytes that were not staged (a dry run): only the size.
	pub fn stand_in( size: u64 ) -> Staged {
		Staged { id: String::new() , key: Key::random() , size }
	}
}

impl Staging {
	pub fn new( dirs: &Dirs ) -> Staging {
		Staging { dirs: dirs.clone() , staged: Mutex::default() }
	}

	fn remember( &self , id: &str ) {
		self.staged.lock().unwrap_or_else( |p| p.into_inner() ).insert( id.to_string() );
	}

	/// Seals `size` bytes read from `plain` under a new id and key into
	/// `uploads/<new id>`, one piece at a time.
	pub fn stage_from( &self , plain: &mut impl Read , size: u64 ) -> Result<Staged> {
		self.dirs.create()?;
		let staged = Staged { id: encryption::random_token::<12>() , key: Key::random() , size };
		let path = self.dirs.upload_path( &staged.id )?;
		let chunks = chunks_for( size );
		let mut out = open_private( &path , true )?;
		self.remember( &staged.id );
		let mut piece = Vec::new();
		for index in 0..chunks {
			piece.resize( piece_len( size , index ) as usize , 0 );
			plain.read_exact( &mut piece ).map_err( |err| anyhow::Error::new( ReadFailed( err ) ) )?;
			out.write_all( &seal_piece( &staged.key , &staged.id , index , chunks , &piece ) )?;
		}
		out.sync_all()?;
		Ok( staged )
	}

	/// Seals the bytes of `source` again under a new id and key (FILE-31).
	/// `None` when the source's bytes are missing or not whole.
	pub fn copy_of( &self , tx: &Tx , source: &File ) -> Result<Option<Staged>> {
		let key = file_key( tx , source )?;
		let Some( data ) = open_finished( &self.dirs , source ).ok() else { return Ok( None ) };
		let mut reader = Reader::new( data , key , source );
		Ok( Some( self.stage_from( &mut reader , source.size )? ) )
	}

	/// Moves what was staged into `storage/files/`. Call once the change that
	/// made the records is committed.
	pub fn commit( &self ) -> Result<()> {
		create_private_dir( self.dirs.finished() )?;
		let ids: Vec<String> =
			std::mem::take( &mut *self.staged.lock().unwrap_or_else( |p| p.into_inner() ) )
				.into_iter()
				.collect();
		let mut failure = None;
		for id in ids {
			let moved = fs::rename( self.dirs.upload_path( &id )? , self.dirs.finished_path( &id )? );
			if let Err( err ) = moved {
				failure.get_or_insert( err );
			}
		}
		failure.map_or( Ok( () ) , |err| Err( err.into() ) )
	}

	/// Whether the bytes of a finished file are there and whole.
	pub fn has_bytes( &self , file: &File ) -> bool {
		open_finished( &self.dirs , file ).is_ok()
	}

	/// Removes one staged file, for a record that is not going to be made.
	pub fn discard( &self , id: &str ) {
		if self.staged.lock().unwrap_or_else( |p| p.into_inner() ).remove( id )
			&& let Ok( path ) = self.dirs.upload_path( id )
		{
			let _ = fs::remove_file( path );
		}
	}
}

impl Drop for Staging {
	fn drop( &mut self ) {
		let left = std::mem::take( &mut *self.staged.lock().unwrap_or_else( |p| p.into_inner() ) );
		for id in left {
			if let Ok( path ) = self.dirs.upload_path( &id ) {
				let _ = fs::remove_file( path );
			}
		}
	}
}

/// A new `ready` record for staged bytes, owned by `user_id`, in the same
/// transaction as the rest of the change.
pub fn add_staged(
	tx: &Tx,
	staged: &Staged,
	user_id: u64,
	name: &str,
	media_type: &str,
	created_at: Option<Time>,
) -> Result<File> {
	let file = File {
		id: staged.id.clone(),
		user_id,
		name: name.to_string(),
		media_type: media_type.to_string(),
		size: staged.size,
		chunks: chunks_for( staged.size ),
		received: chunks_for( staged.size ),
		state: State::Ready,
		key: seal_file_key( &tx.key( "files" ) , &staged.key ),
		created_at: created_at.or_else( || Some( Time::now() ) ),
		updated_at: Some( Time::now() ),
		deleted_at: None,
		deleted_by: 0,
	};
	tx.put( FILES , &file.id , &file )?;
	Ok( file )
}

/// The `ready`, not deleted files of an account, in key order.
pub fn ready_files( tx: &Tx , user_id: u64 ) -> Result<Vec<File>> {
	Ok( tx
		.list::<File>( FILES )?
		.into_iter()
		.filter( |file| file.user_id == user_id && file.state == State::Ready && !file.is_deleted() )
		.collect() )
}

/// A file's own key, opened, for reading its bytes after the transaction that
/// found the record has ended.
pub fn key_of( tx: &Tx , file: &File ) -> Result<Key> {
	file_key( tx , file )
}

/// Opens a finished file's plaintext, for an export (FILE-33). `None` when its
/// bytes are missing or not whole.
pub fn open_plain( dirs: &Dirs , file: &File , key: Key ) -> Option<Reader> {
	open_finished( dirs , file ).ok().map( |data| Reader::new( data , key , file ) )
}

/// Removes a file's bytes, uploads and finished alike (the record is gone or
/// about to be).
pub fn remove_bytes( dirs: &Dirs , file_id: &str ) -> Result<()> {
	for path in [ dirs.upload_path( file_id )? , dirs.finished_path( file_id )? ] {
		match fs::remove_file( &path ) {
			Ok( () ) => {}
			Err( err ) if err.kind() == io::ErrorKind::NotFound => {}
			Err( err ) => return Err( err.into() ),
		}
	}
	Ok( () )
}

/// Removes an account's files and their bytes once the change that does it is
/// kept (AUTH-89 `left`). Records go in the caller's transaction.
pub fn remove_account_files( tx: &Tx , dirs: &Dirs , user_id: u64 ) -> Result<()> {
	let ids: Vec<String> = ready_files( tx , user_id )?.into_iter().map( |file| file.id ).collect();
	tx.delete_where::<File>( FILES , |file| file.user_id == user_id )?;
	let dirs = dirs.clone();
	tx.after_commit( move || {
		for id in &ids {
			let _ = remove_bytes( &dirs , id );
		}
	} );
	Ok( () )
}

// ---------------------------------------------------------------------------
// The cleanup job (FILE-24)

/// The `files` job: records first and bytes after, then strays. Every step
/// runs whatever happened to the one before. The note is
/// `removed <n> files, <m> strays`.
pub fn sweep( store: &Store , dirs: &Dirs , settings: &Settings ) -> Result<String> {
	let mut failures: Vec<String> = Vec::new();
	let mut doomed: Vec<String> = Vec::new();
	// Without the account list every file would look orphaned.
	match store.read( |tx| tx.list::<User>( USERS ) ) {
		Ok( users ) => {
			let accounts: HashSet<u64> = users.iter().map( |user| user.id ).collect();
			let cutoff = Time::now().plus_seconds( -( settings.abandoned_upload_hours as i64 ) * 3600 );
			let removed = store.write( |tx| {
				let mut ids = Vec::new();
				tx.delete_where::<File>( FILES , |file| {
					let gone = soft_delete::deleted_long_ago( file )
						|| !accounts.contains( &file.user_id )
						|| ( file.state == State::Uploading
							&& file.updated_at.unwrap_or( Time::ZERO ) < cutoff );
					if gone {
						ids.push( file.id.clone() );
					}
					gone
				} )?;
				Ok( ids )
			} );
			match removed {
				Ok( ids ) => doomed = ids,
				Err( err ) => failures.push( format!( "{err:#}" ) ),
			}
		}
		Err( err ) => failures.push( format!( "{err:#}" ) ),
	}
	let removed = doomed.len();
	for id in &doomed {
		if let Err( err ) = remove_bytes( dirs , id ) {
			failures.push( format!( "{err:#}" ) );
		}
	}
	let strays = match remove_strays( store , dirs ) {
		Ok( count ) => count,
		Err( err ) => {
			failures.push( format!( "{err:#}" ) );
			0
		}
	};
	if failures.is_empty() {
		Ok( format!( "removed {removed} files, {strays} strays" ) )
	} else {
		Err( refuse( 500 , failures.join( "; " ) ).into() )
	}
}

/// Regular files with no record and a modification time over 24 hours old.
/// The record ids are read after the folders, so a file arriving in between
/// has its record seen (its age would keep it safe anyway).
fn remove_strays( store: &Store , dirs: &Dirs ) -> Result<usize> {
	let oldest =
		std::time::SystemTime::now() - std::time::Duration::from_secs( STRAY_AGE_SECONDS as u64 );
	let mut candidates: Vec<( PathBuf , String )> = Vec::new();
	for folder in [ dirs.uploads() , dirs.finished() ] {
		let entries = match fs::read_dir( folder ) {
			Ok( entries ) => entries,
			Err( err ) if err.kind() == io::ErrorKind::NotFound => continue,
			Err( err ) => return Err( err.into() ),
		};
		for entry in entries.flatten() {
			let Ok( info ) = entry.metadata() else { continue };
			let old = info.modified().is_ok_and( |at| at < oldest );
			if info.is_file() && old {
				candidates.push( ( entry.path() , entry.file_name().to_string_lossy().into_owned() ) );
			}
		}
	}
	if candidates.is_empty() {
		return Ok( 0 );
	}
	let known: HashSet<String> =
		store.read( |tx| tx.list::<File>( FILES ) )?.into_iter().map( |file| file.id ).collect();
	let mut removed = 0;
	for ( path , name ) in candidates {
		if !known.contains( &name ) && fs::remove_file( &path ).is_ok() {
			removed += 1;
		}
	}
	Ok( removed )
}

// ---------------------------------------------------------------------------
// The `files` part: copy, mirror, export, import, left (AUTH-57, FILE-31 to FILE-33)

/// A file's record in a bundle: no key (AUTH-82).
#[derive( Debug , Clone , Default , serde::Serialize , serde::Deserialize )]
#[serde( default )]
pub struct Exported {
	pub id: String,
	pub user_id: u64,
	pub name: String,
	#[serde( rename = "type" )]
	pub media_type: String,
	pub size: u64,
	pub chunks: u64,
	pub received: u64,
	pub state: State,
	pub created_at: Option<Time>,
	pub updated_at: Option<Time>,
}

impl Exported {
	pub fn of( file: &File ) -> Exported {
		Exported {
			id: file.id.clone(),
			user_id: file.user_id,
			name: file.name.clone(),
			media_type: file.media_type.clone(),
			size: file.size,
			chunks: file.chunks,
			received: file.received,
			state: file.state,
			created_at: file.created_at,
			updated_at: file.updated_at,
		}
	}
}

/// The registry entry for files.
pub fn part() -> Part {
	Part::custom(
		"files",
		Custom {
			copy: copy_part,
			export: Some( export_part ),
			import: Some( import_part ),
			left: Some( left_part ),
			mirror: Mirroring::Mirrored( MirrorPart::custom(
				"files",
				MirrorFns {
					list: mirror_list,
					get: mirror_get,
					create: mirror_create,
					update: mirror_update,
					delete: mirror_delete,
					comparable: mirror_comparable,
					name_limit: NAME_MAX,
					limit_in_bytes: true,
					before_extension: true,
				},
			) ),
		},
	)
}

/// The target's names a new file may not take: its own `ready` files.
fn names_taken( tx: &Tx , user_id: u64 ) -> Result<HashSet<String>> {
	Ok( ready_files( tx , user_id )?.iter().map( |file| same_name( &file.name ) ).collect() )
}

/// Settles a clash. `None` means leave the file out (`skip`).
fn settle_name(
	report: &mut PartReport,
	ctx: &Context,
	taken: &HashSet<String>,
	name: &str,
) -> Option<String> {
	if !taken.contains( &same_name( name ) ) {
		return Some( name.to_string() );
	}
	report.clash( name );
	// `merge` is `suffix` for files.
	( ctx.on_name_clash != OnNameClash::Skip )
		.then( || suffixed( name , &ctx.source.display_name , taken , NAME_MAX , true , true ) )
}

fn copy_part( tx: &Tx , ctx: &mut Context ) -> Result<PartReport> {
	let mut report = PartReport::new( "files" );
	let mut taken = names_taken( tx , ctx.target.id )?;
	for file in ready_files( tx , ctx.source.id )? {
		let Some( name ) = settle_name( &mut report , ctx , &taken , &file.name ) else {
			report.skipped += 1;
			continue;
		};
		if ctx.dry_run {
			if ctx.staging.has_bytes( &file ) {
				taken.insert( same_name( &name ) );
				report.done += 1;
			} else {
				report.skipped += 1;
			}
			continue;
		}
		// A file whose bytes are missing is skipped (AUTH-58). The copy is not
		// held to the target's quota.
		let Some( staged ) = ctx.staging.copy_of( tx , &file )? else {
			report.skipped += 1;
			continue;
		};
		add_staged( tx , &staged , ctx.target.id , &name , &file.media_type , file.created_at )?;
		ctx.ids.set( "files" , &file.id , &staged.id );
		taken.insert( same_name( &name ) );
		report.done += 1;
	}
	Ok( report )
}

fn export_part( tx: &Tx , user: &User , out: &mut PartWriter ) -> Result<()> {
	for file in ready_files( tx , user.id )? {
		out.write( &Exported::of( &file ) )?;
	}
	Ok( () )
}

fn bad_bundle( message: &str ) -> crate::errors::Refusal {
	refuse( 400 , message ).code( crate::errors::code::BAD_BUNDLE )
}

/// The bytes of each file arrived (and were sealed) before this runs, in
/// `ctx.staged` by source id (FILE-33).
fn import_part( tx: &Tx , ctx: &mut Context , input: &mut PartReader ) -> Result<PartReport> {
	let mut report = PartReport::new( "files" );
	let mut taken = names_taken( tx , ctx.target.id )?;
	while let Some( record ) = input.next::<Exported>()? {
		let Some( staged ) = ctx.staged.remove( &record.id ) else {
			report.skipped += 1;
			continue;
		};
		if staged.size != record.size {
			return Err( bad_bundle( "a file's bytes are not the size its record says" ).into() );
		}
		let Some( name ) = settle_name( &mut report , ctx , &taken , &record.name ) else {
			ctx.staging.discard( &staged.id );
			report.skipped += 1;
			continue;
		};
		if !ctx.dry_run {
			add_staged( tx , &staged , ctx.target.id , &name , &record.media_type , record.created_at )?;
			ctx.ids.set( "files" , &record.id , &staged.id );
		}
		taken.insert( same_name( &name ) );
		report.done += 1;
	}
	Ok( report )
}

fn left_part( tx: &Tx , places: &Places , user: &User ) -> Result<()> {
	remove_account_files( tx , &places.files , user.id )
}

fn mirror_value( file: &File ) -> serde_json::Value {
	let mut value = serde_json::to_value( Exported::of( file ) ).unwrap_or_default();
	if let Some( object ) = value.as_object_mut() {
		object.insert( "deleted_at".into() , serde_json::json!( file.deleted_at ) );
		object.insert( "deleted_by".into() , serde_json::json!( file.deleted_by ) );
	}
	value
}

/// Every finished file of the account, deleted ones too: a delete or restore
/// travels as a change (AUTH-72).
fn mirror_list( tx: &Tx , user_id: u64 ) -> Result<Vec<serde_json::Value>> {
	Ok( tx
		.list::<File>( FILES )?
		.iter()
		.filter( |file| file.user_id == user_id && file.state == State::Ready )
		.map( mirror_value )
		.collect() )
}

fn mirror_get( tx: &Tx , id: &str ) -> Result<Option<serde_json::Value>> {
	Ok( load( tx , id )?.filter( |file| file.state == State::Ready ).as_ref().map( mirror_value ) )
}

fn mirror_create(
	tx: &Tx,
	env: &super::mirrors::MirrorEnv,
	to: &User,
	record: &serde_json::Value,
	name: &str,
) -> Result<Option<String>> {
	let id = super::user_data::id_of( record );
	let Some( source ) = load( tx , &id )? else { return Ok( None ) };
	// Missing bytes: skipped now, tried again at the next sync (FILE-32).
	let Some( staged ) = env.staging.copy_of( tx , &source )? else { return Ok( None ) };
	add_staged( tx , &staged , to.id , name , &source.media_type , source.created_at )?;
	Ok( Some( staged.id ) )
}

/// Only the name and the deleted mark travel: a finished file's bytes never
/// change (FILE-32).
fn mirror_update(
	tx: &Tx,
	_: &super::mirrors::MirrorEnv,
	id: &str,
	source: &serde_json::Value,
	name: Option<&str>,
) -> Result<()> {
	let deleted = source.get( "deleted_at" ).is_some_and( |at| !at.is_null() );
	tx.update::<File>( FILES , id , |copy| {
		if let Some( name ) = name {
			copy.name = name.to_string();
		}
		match ( deleted , copy.is_deleted() ) {
			( true , false ) => {
				let at = source.get( "deleted_at" ).and_then( |at| at.as_str() ).and_then( Time::parse );
				copy.deleted_at = at.or_else( || Some( Time::now() ) );
				copy.deleted_by = copy.user_id;
			}
			( false , true ) => {
				copy.deleted_at = None;
				copy.deleted_by = 0;
			}
			_ => {}
		}
		Ok( () )
	} )?;
	Ok( () )
}

fn mirror_delete( tx: &Tx , env: &super::mirrors::MirrorEnv , id: &str ) -> Result<()> {
	if tx.delete( FILES , id )? {
		let ( dirs , id ) = ( env.places.files.clone() , id.to_string() );
		tx.after_commit( move || {
			let _ = remove_bytes( &dirs , &id );
		} );
	}
	Ok( () )
}

fn mirror_comparable( record: &serde_json::Value ) -> serde_json::Value {
	let deleted = record.get( "deleted_at" ).is_some_and( |at| !at.is_null() );
	serde_json::json!( { "deleted": deleted } )
}
