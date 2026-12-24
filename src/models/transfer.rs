//! Moving an account to another instance (AUTH-79 to AUTH-88): an export
//! bundle (a gzip'd tar, streamed as it is made) and an import that reads one.

use std::collections::{ BTreeMap , HashMap , HashSet };
use std::io::{ self , Read , Write };

use macros::schema;
use serde_json::{ Value , json };

use super::user_data::{
	self , Context , IdMap , ImportedPart , NotCopied , OnNameClash , PartReader , PartReport , Places,
};
use super::{ By , Kind , Role , User };
use crate::db::{ Store , Tx , USERS };
use crate::errors::{ Refusal , Result , code , refuse };
use crate::models::files;
use crate::models::webhooks;
use crate::time::Time;

/// The bundle format this build writes and reads (AUTH-81).
pub const FORMAT: u64 = 1;

pub const CONTENT_TYPE: &str = "application/x-transfer+gzip";

/// The manifest is small; a bigger one is not a manifest.
const MANIFEST_MAX_BYTES: u64 = 4 << 20;

const TOO_LARGE_MESSAGE: &str = "the bundle is larger than transfer.max_bytes allows";

fn bad_bundle( message: impl Into<String> ) -> Refusal {
	refuse( 400 , message ).code( code::BAD_BUNDLE )
}

fn too_large() -> Refusal {
	refuse( 413 , TOO_LARGE_MESSAGE ).code( code::TOO_LARGE )
}

// ---------------------------------------------------------------------------
// Export

/// A bundle ready to be written: everything read from one consistent snapshot
/// (AUTH-81), so the stream that follows needs no transaction.
pub struct Export {
	manifest: Vec<u8>,
	exported_at: Time,
	account_id: u64,
	/// The files whose bytes are whole: record and key.
	files: Vec<( files::File , crate::encryption::Key )>,
	parts: Vec<( String , Vec<Value> )>,
	counts: Vec<( String , usize )>,
}

/// Takes the snapshot: refuses what AUTH-80 refuses, in its order, and
/// collects the manifest, the part lines and the files to send.
pub fn prepare_export( store: &Store , places: &Places , by: &By , user_id: u64 ) -> Result<Export> {
	store.read( |tx| {
		let user = user_data::ensure_movable( tx , by , user_id )?;
		let exported_at = Time::now();
		let mut parts = Vec::new();
		let mut counts = Vec::new();
		let mut not_transferred = Vec::new();
		for part in user_data::parts() {
			if part.transferable() {
				let mut out = user_data::PartWriter::default();
				part.export( tx , &user , &mut out )?;
				counts.push( ( part.name.to_string() , out.lines.len() ) );
				parts.push( ( part.name.to_string() , out.lines ) );
			} else {
				not_transferred.push( NotCopied {
					name: part.name.to_string(),
					reason: part.not_copied_reason().unwrap_or( "not transferable yet" ).to_string(),
				} );
			}
		}
		let _ = places;
		let mut sending = Vec::new();
		for file in files::ready_files( tx , user.id )? {
			let key = files::key_of( tx , &file )?;
			// A record whose bytes are missing goes without them (AUTH-84).
			if files::open_plain( &places.files , &file , key.clone() ).is_some() {
				sending.push( ( file , key ) );
			}
		}
		let manifest = manifest_of( &user , exported_at , &counts , &not_transferred );
		Ok( Export {
			manifest: serde_json::to_vec_pretty( &manifest )?,
			exported_at,
			account_id: user.id,
			files: sending,
			parts,
			counts,
		} )
	} )
}

fn manifest_of(
	user: &User,
	exported_at: Time,
	counts: &[ ( String , usize ) ],
	not_transferred: &[ NotCopied ],
) -> Value {
	let mut account = json!( {
		"id": user.id,
		"display_name": user.display_name,
		"role": user.role.as_str(),
		"expires_at": user.expires_at,
	} );
	if !user.username.is_empty() {
		account[ "username" ] = json!( user.username );
	}
	json!( {
		"format": FORMAT,
		"app": crate::app_info::SLUG,
		"exported_at": exported_at,
		"account": account,
		"parts": counts.iter().map( |( name , records )| json!( { "name": name , "records": records } ) ).collect::<Vec<_>>(),
		"not_transferred": not_transferred.iter().map( |row| json!( { "name": row.name , "reason": row.reason } ) ).collect::<Vec<_>>(),
	} )
}

impl Export {
	/// What the bundle holds, as the activity log and the event carry it.
	pub fn counts( &self ) -> Vec<Value> {
		self.counts
			.iter()
			.map( |( name , records )| json!( { "name": name , "records": records } ) )
			.collect()
	}

	/// Streams the bundle: manifest, file bytes, part lines, in that order.
	/// A piece of a file that does not open fails the export rather than
	/// sending it (FILE-33). Once the last byte is written the audit entry and
	/// the event are recorded.
	pub fn write_to( self , store: &Store , places: &Places , by: &By , out: impl Write ) -> Result<()> {
		self.write_bundle( places , out )?;
		let parts = self.counts();
		store.write( |tx| {
			webhooks::emit(
				tx,
				by,
				webhooks::event::USER_EXPORTED,
				json!( { "user_id": self.account_id , "parts": parts } ),
			);
			Ok( () )
		} )
	}

	/// [`Export::write_to`] without the event: for a move that is only being
	/// tried (INST-45).
	pub fn write_bundle( &self , places: &Places , out: impl Write ) -> Result<()> {
		let gzip = flate2::write::GzEncoder::new( out , flate2::Compression::default() );
		let mut tar = tar::Builder::new( gzip );
		append_bytes( &mut tar , "manifest.json" , &self.manifest , self.exported_at )?;
		for ( file , key ) in &self.files {
			let reader = files::open_plain( &places.files , file , key.clone() )
				.ok_or_else( || anyhow::anyhow!( "the bytes of file {} are gone" , file.id ) )?;
			let header = tar_header( &format!( "files/{}" , file.id ) , file.size , self.exported_at )?;
			tar.append( &header , reader )?;
		}
		let _ = places;
		for ( name , lines ) in &self.parts {
			if lines.is_empty() {
				continue;
			}
			let mut body = Vec::new();
			for line in lines {
				serde_json::to_writer( &mut body , line )?;
				body.push( b'\n' );
			}
			append_bytes( &mut tar , &format!( "parts/{name}.jsonl" ) , &body , self.exported_at )?;
		}
		tar.into_inner()?.finish()?;
		Ok( () )
	}
}

fn tar_header( path: &str , size: u64 , at: Time ) -> Result<tar::Header> {
	let mut header = tar::Header::new_gnu();
	header.set_path( path )?;
	header.set_size( size );
	header.set_mode( 0o600 );
	header.set_mtime( at.unix().max( 0 ) as u64 );
	header.set_entry_type( tar::EntryType::Regular );
	header.set_cksum();
	Ok( header )
}

fn append_bytes<W: Write>(
	tar: &mut tar::Builder<W>,
	path: &str,
	bytes: &[ u8 ],
	at: Time,
) -> Result<()> {
	tar.append( &tar_header( path , bytes.len() as u64 , at )? , bytes )?;
	Ok( () )
}

// ---------------------------------------------------------------------------
// Import

/// What an import answers (AUTH-86).
#[schema( name = "AccountImported" )]
pub struct ImportReply {
	pub dry_run: bool,
	pub parts: Vec<ImportedPart>,
	pub not_transferred: Vec<NotCopied>,
}

#[derive( Debug , serde::Deserialize )]
struct Manifest {
	#[serde( default )]
	format: u64,
	#[serde( default )]
	app: String,
	#[serde( default )]
	account: ManifestAccount,
	#[serde( default )]
	parts: Vec<ManifestPart>,
}

#[derive( Debug , Default , serde::Deserialize )]
#[serde( default )]
struct ManifestAccount {
	display_name: String,
	role: String,
}

#[derive( Debug , serde::Deserialize )]
struct ManifestPart {
	name: String,
	#[serde( default )]
	records: u64,
}

/// Fails with a marker once more than `max` bytes have been read.
struct Capped<R> {
	inner: R,
	read: u64,
	max: u64,
}

#[derive( Debug , thiserror::Error )]
#[error( "over the size cap" )]
struct OverCap;

impl<R: Read> Read for Capped<R> {
	fn read( &mut self , into: &mut [ u8 ] ) -> io::Result<usize> {
		let count = self.inner.read( into )?;
		self.read += count as u64;
		if self.read > self.max {
			return Err( io::Error::other( OverCap ) );
		}
		Ok( count )
	}
}

/// Reads whatever failed while reading the bundle as the refusal it is: past
/// a cap is 413, anything else is a bundle that is not one.
fn unreadable( err: &( dyn std::error::Error + 'static ) ) -> Refusal {
	let mut at: Option<&( dyn std::error::Error + 'static )> = Some( err );
	while let Some( found ) = at {
		let inside_io = found.downcast_ref::<io::Error>().and_then( |io_err| io_err.get_ref() );
		if found.downcast_ref::<OverCap>().is_some()
			|| inside_io.is_some_and( |inner| inner.downcast_ref::<OverCap>().is_some() )
		{
			return too_large();
		}
		at = found.source();
	}
	bad_bundle( "the body is not a bundle this server can read" )
}

fn as_unreadable( err: anyhow::Error ) -> anyhow::Error {
	if let Some( refusal ) = crate::errors::as_refusal( &err ) {
		return refusal.clone().into();
	}
	if let Some( failed ) = err.downcast_ref::<files::ReadFailed>() {
		return unreadable( failed ).into();
	}
	err
}

/// Everything read from a bundle before the transaction opens.
struct Bundle {
	manifest: Manifest,
	lines: BTreeMap<String , Vec<Value>>,
	/// Each file's bytes, sealed into `uploads/` as they arrived; on a dry run
	/// stand-ins that only hold the size.
	staged: BTreeMap<String , files::Staged>,
}

/// Reads and checks a whole bundle (AUTH-82, AUTH-83). File bytes are sealed
/// into `uploads/` as they arrive (AUTH-84), so nothing is held in memory.
fn read_bundle(
	body: impl Read,
	max_bytes: u64,
	dry_run: bool,
	room: Option<u64>,
	staging: &files::Staging,
) -> Result<Bundle> {
	let received = Capped { inner: body , read: 0 , max: max_bytes };
	let unpacked =
		Capped { inner: flate2::read::GzDecoder::new( received ) , read: 0 , max: max_bytes };
	let mut archive = tar::Archive::new( unpacked );
	let mut entries = archive.entries().map_err( |err| unreadable( &err ) )?;

	let first = entries.next().ok_or_else( || bad_bundle( "the bundle is empty" ) )?;
	let mut first = first.map_err( |err| unreadable( &err ) )?;
	ensure_regular( &first , "manifest.json" )?;
	if first.path_bytes().as_ref() != b"manifest.json" {
		return Err( bad_bundle( "manifest.json must be the first entry" ).into() );
	}
	if first.size() > MANIFEST_MAX_BYTES {
		return Err( bad_bundle( "the manifest is too large" ).into() );
	}
	let mut text = Vec::new();
	first.read_to_end( &mut text ).map_err( |err| unreadable( &err ) )?;
	let manifest: Manifest =
		serde_json::from_slice( &text ).map_err( |_| bad_bundle( "manifest.json does not parse" ) )?;
	check_manifest( &manifest )?;

	let listed: HashMap<&str , u64> =
		manifest.parts.iter().map( |part| ( part.name.as_str() , part.records ) ).collect();
	let mut seen: HashSet<String> = HashSet::new();
	let mut lines: BTreeMap<String , Vec<Value>> = BTreeMap::new();
	let mut sizes: BTreeMap<String , u64> = BTreeMap::new();
	let mut staged: BTreeMap<String , files::Staged> = BTreeMap::new();
	#[allow( unused_assignments )]
	let mut accepts_files = false;
	accepts_files = true;
	let mut in_parts = false;
	let mut file_bytes = 0u64;
	for entry in entries {
		let mut entry = entry.map_err( |err| unreadable( &err ) )?;
		let path = String::from_utf8( entry.path_bytes().to_vec() )
			.map_err( |_| bad_bundle( "an entry has a name that is not text" ) )?;
		ensure_regular( &entry , &path )?;
		if !seen.insert( path.clone() ) {
			return Err( bad_bundle( format!( "{path} is in the bundle twice" ) ).into() );
		}
		if let Some( id ) = path.strip_prefix( "files/" ) {
			if in_parts {
				return Err(
					bad_bundle( "every files/ entry must come before every parts/ entry" ).into()
				);
			}
			if !accepts_files || !plain_name( id ) {
				return Err( bad_bundle( format!( "{path} is not a path a bundle has" ) ).into() );
			}
			let size = entry.size();
			// INST-32: the files may not pass what the instance has left.
			file_bytes = file_bytes.saturating_add( size );
			if room.is_some_and( |room| file_bytes > room ) {
				return Err( refuse( 413 , "this instance has no room left for that account's files" )
					.code( code::INSTANCE_QUOTA )
					.into() );
			}
			sizes.insert( id.to_string() , size );
			staged.insert( id.to_string() , stage_entry( &mut entry , size , dry_run , staging )? );
		} else if let Some( name ) =
			path.strip_prefix( "parts/" ).and_then( |rest| rest.strip_suffix( ".jsonl" ) )
		{
			in_parts = true;
			if !plain_name( name ) || !listed.contains_key( name ) {
				return Err( bad_bundle( format!( "{path} is not a part the manifest lists" ) ).into() );
			}
			let mut text = Vec::new();
			entry.read_to_end( &mut text ).map_err( |err| unreadable( &err ) )?;
			lines.insert( name.to_string() , parse_lines( &text )? );
		} else {
			return Err( bad_bundle( format!( "{path} is not a path a bundle has" ) ).into() );
		}
	}
	for ( name , records ) in &listed {
		let found = lines.get( *name ).map_or( 0 , |found| found.len() ) as u64;
		if found != *records {
			return Err( bad_bundle( format!(
				"part {name} has {found} lines, the manifest says {records}"
			) )
			.into() );
		}
	}
	check_files( &lines , &sizes )?;
	Ok( Bundle {
		manifest,
		lines,
		staged,
	} )
}

fn ensure_regular<R: Read>( entry: &tar::Entry<R> , path: &str ) -> Result<()> {
	if entry.header().entry_type() != tar::EntryType::Regular {
		return Err( bad_bundle( format!( "{path} is not a regular file" ) ).into() );
	}
	Ok( () )
}

/// An id or part name: one plain path segment.
fn plain_name( name: &str ) -> bool {
	!name.is_empty()
		&& name.len() <= 128
		&& name != "."
		&& name != ".."
		&& name
			.bytes()
			.all( |byte| byte.is_ascii_alphanumeric() || matches!( byte , b'-' | b'_' | b'.' ) )
}

/// The checks that come before anything else is read (AUTH-82).
fn check_manifest( manifest: &Manifest ) -> Result<()> {
	if manifest.format == 0 {
		return Err( bad_bundle( "the manifest has no format" ).into() );
	}
	if manifest.format > FORMAT {
		return Err( refuse( 409 , "this bundle is a newer format than this server reads" )
			.code( code::FORMAT_UNSUPPORTED )
			.into() );
	}
	if manifest.app != crate::app_info::SLUG {
		return Err( refuse( 409 , "this bundle is from another app" ).code( code::APP_MISMATCH ).into() );
	}
	let known: HashSet<&str> = user_data::parts().iter().map( |part| part.name ).collect();
	for part in &manifest.parts {
		if !known.contains( part.name.as_str() ) {
			return Err( refuse( 409 , format!( "this app has no part named {}" , part.name ) )
				.code( code::UNKNOWN_PART )
				.into() );
		}
	}
	Ok( () )
}

fn parse_lines( text: &[ u8 ] ) -> Result<Vec<Value>> {
	let mut lines = Vec::new();
	let body = text.strip_suffix( b"\n" ).unwrap_or( text );
	if body.is_empty() && text.is_empty() {
		return Ok( lines );
	}
	for line in body.split( |byte| *byte == b'\n' ) {
		match serde_json::from_slice::<Value>( line ) {
			Ok( value ) if value.is_object() => lines.push( value ),
			_ => return Err( bad_bundle( "a line of a part is not a JSON object" ).into() ),
		}
	}
	Ok( lines )
}

/// Each `files/<id>` is named by a record of the `files` part, its size that
/// record's `size` (AUTH-82).
fn check_files( lines: &BTreeMap<String , Vec<Value>> , sizes: &BTreeMap<String , u64> ) -> Result<()> {
	let records: HashMap<String , u64> = lines
		.get( "files" )
		.map( |rows| {
			rows.iter()
				.map( |row| {
					( user_data::id_of( row ) , row.get( "size" ).and_then( Value::as_u64 ).unwrap_or( 0 ) )
				} )
				.collect()
		} )
		.unwrap_or_default();
	for ( id , held ) in sizes {
		match records.get( id ) {
			None => return Err( bad_bundle( format!( "files/{id} is named by no record" ) ).into() ),
			Some( size ) if size != held => {
				return Err(
					bad_bundle( format!( "files/{id} is not the size its record says" ) ).into()
				);
			}
			Some( _ ) => {}
		}
	}
	Ok( () )
}

/// Seals one file's bytes as they arrive, or counts them on a dry run.
fn stage_entry<R: Read>(
	entry: &mut tar::Entry<R>,
	size: u64,
	dry_run: bool,
	staging: &files::Staging,
) -> Result<files::Staged> {
	if dry_run {
		let copied =
			io::copy( &mut entry.take( size ) , &mut io::sink() ).map_err( |err| unreadable( &err ) )?;
		if copied != size {
			return Err( bad_bundle( "a file is shorter than its entry says" ).into() );
		}
		return Ok( files::Staged::stand_in( size ) );
	}
	staging.stage_from( entry , size ).map_err( as_unreadable )
}

/// Who receives an import: an account that is there, or one made in the
/// import's own transaction (INST-43).
pub enum Receiver {
	Existing( u64 ),
	New( NewAccount ),
}

/// The account a move makes in the target: what carries over from the source
/// (INST-43) and the target's room for accounts.
pub struct NewAccount {
	pub display_name: String,
	pub role: Role,
	pub expires_at: Option<Time>,
	/// Empty when the source had none.
	pub username: String,
	/// Accounts the target allows besides its seat; 0 is no limit (INST-32).
	pub max_accounts: u64,
}

/// What an import did.
pub struct Imported {
	pub reply: ImportReply,
	/// The receiving account: 0 on a dry run that would have made it.
	pub user_id: u64,
	pub created: bool,
}

/// Makes the receiving account inside the import's transaction (INST-43,
/// INST-44): a person with the source's display name, role, expiry and
/// username. `instance_admin` does not travel: only the owner appoints one
/// (INST-27).
fn create_receiver( tx: &Tx , by: &By , new: &NewAccount ) -> Result<User> {
	if new.max_accounts > 0 {
		let held =
			super::users::list( tx )?.iter().filter( |user| user.kind != Kind::Owner ).count() as u64;
		if held >= new.max_accounts {
			return Err( refuse( 409 , "this instance already has all the accounts it may" )
				.code( code::INSTANCE_FULL )
				.into() );
		}
	}
	if !new.username.is_empty() && super::passwords::find_by_username( tx , &new.username )?.is_some()
	{
		return Err( crate::errors::conflict( "username_taken" ).into() );
	}
	let role = if new.role >= Role::InstanceAdmin { Role::Admin } else { new.role };
	let made = super::users::create(
		tx,
		by,
		super::users::NewUser { display_name: new.display_name.clone() , role , expires_at: None },
	)?;
	tx.update::<User>( USERS , made.id , |user| {
		user.expires_at = new.expires_at;
		user.username = new.username.clone();
		Ok( () )
	} )?
	.ok_or_else( || crate::errors::not_found( "no such user" ).into() )
}

/// Imports a bundle into an existing account (AUTH-79 to AUTH-86): every part in
/// one transaction, or nothing. `max_bytes` is `transfer.max_bytes`. The
/// bundle's files may not be more than `room` bytes (413 `instance_quota`,
/// INST-32); `None` is no limit.
pub fn import(
	store: &Store,
	places: &Places,
	by: &By,
	user_id: u64,
	on_name_clash: OnNameClash,
	dry_run: bool,
	max_bytes: u64,
	room: Option<u64>,
	body: impl Read,
) -> Result<ImportReply> {
	let receiver = Receiver::Existing( user_id );
	let into =
		import_into( store , places , by , receiver , on_name_clash , dry_run , max_bytes , room , body );
	Ok( into?.reply )
}

/// [`import`] into an account that may be made in the same transaction.
pub fn import_into(
	store: &Store,
	places: &Places,
	by: &By,
	receiver: Receiver,
	on_name_clash: OnNameClash,
	dry_run: bool,
	max_bytes: u64,
	room: Option<u64>,
	body: impl Read,
) -> Result<Imported> {
	// The account's refusals come before any work (AUTH-80).
	if let Receiver::Existing( user_id ) = &receiver {
		store.read( |tx| user_data::ensure_movable( tx , by , *user_id ) )?;
	}
	let staging = files::Staging::new( &places.files );
	// Laid out by hand so the files-only argument is a line of its own.
	#[rustfmt::skip]
	let bundle = read_bundle(
		body , max_bytes , dry_run , room,
		&staging,
	)
	.map_err( as_unreadable )?;
	let work = |tx: &Tx| -> Result<Imported> {
		let ( target , created ) = match &receiver {
			Receiver::Existing( user_id ) => (
				tx.get::<User>( USERS , *user_id )?
					.ok_or_else( || crate::errors::not_found( "no such user" ) )?,
				false,
			),
			Receiver::New( new ) => ( create_receiver( tx , by , new )? , true ),
		};
		let user_id = target.id;
		let source = User {
			display_name: bundle.manifest.account.display_name.clone(),
			role: Role::parse( &bundle.manifest.account.role ).unwrap_or_default(),
			kind: Kind::Person,
			..User::default()
		};
		let mut ctx = Context {
			source: &source,
			target: &target,
			on_name_clash,
			dry_run,
			ids: IdMap::default(),
			staging: &staging,
			staged: bundle.staged.clone(),
		};
		let mut reply = ImportReply { dry_run , parts: Vec::new() , not_transferred: Vec::new() };
		let mut reports: Vec<PartReport> = Vec::new();
		for part in user_data::parts() {
			if part.transferable() {
				let mut reader =
					PartReader::new( bundle.lines.get( part.name ).cloned().unwrap_or_default() );
				let report = part.import( tx , &mut ctx , &mut reader )?;
				reply.parts.push( report.imported() );
				reports.push( report );
			} else {
				reply.not_transferred.push( NotCopied {
					name: part.name.to_string(),
					reason: part.not_copied_reason().unwrap_or( "not transferable yet" ).to_string(),
				} );
			}
		}
		if !dry_run {
			let counts: Vec<Value> = reports
				.iter()
				.map( |r| json!( { "name": r.name , "imported": r.done , "merged": r.merged , "skipped": r.skipped } ) )
				.collect();
			webhooks::emit(
				tx,
				by,
				webhooks::event::USER_IMPORTED,
				json!( { "user_id": user_id , "from_display_name": source.display_name , "parts": counts } ),
			);
		}
		Ok( Imported { reply , user_id: if dry_run && created { 0 } else { user_id } , created } )
	};
	if dry_run {
		return store.dry_run( work );
	}
	let imported = store.write( work )?;
	staging.commit()?;
	Ok( imported )
}
