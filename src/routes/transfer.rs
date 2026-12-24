use axum::http::header;
use macros::{ route , schema };
use serde_json::json;
use std::io::{ self , Read , Write };
use std::sync::Arc;
use std::sync::mpsc::{ Receiver , SyncSender , sync_channel };
use std::thread;

use super::types::*;
use crate::db::Store;
use crate::errors::{ Result , code , invalid , refuse };
use crate::http::{ Ctx , Response , Sent };
use crate::logs::Kind;
use crate::models::files;
use crate::models::owner::By;
use crate::models::transfer;
use crate::models::user_data::{ self , OnNameClash , Places };

/// How many bytes of files the instance has room for, or none for no limit
/// (INST-32).
fn import_room( c: &Ctx , store: &Store ) -> Result<Option<u64>> {
	let limit = super::files::instance_limit( c )?;
	if limit == 0 {
		return Ok( None );
	}
	let used = store.read( |tx| files::total_used_bytes( tx ) )?;
	Ok( Some( limit.saturating_sub( used ) ) )
}
/// One piece of a bundle on its way from the export thread to the reply.
enum Piece {
	Data( Vec<u8> ),
	Done,
	Failed,
}

/// What the export writes into: pieces of about `PIECE` bytes go to the reader
/// as they fill, so the bundle is never whole in memory (AUTH-81).
struct Pipe {
	sender: SyncSender<Piece>,
	held: Vec<u8>,
}

const PIECE: usize = 64 * 1024;

impl Pipe {
	fn send( &mut self ) -> io::Result<()> {
		if self.held.is_empty() {
			return Ok( () );
		}
		let piece = Piece::Data( std::mem::take( &mut self.held ) );
		self.sender.send( piece ).map_err( |_| io::Error::from( io::ErrorKind::BrokenPipe ) )
	}
}

impl Write for Pipe {
	fn write( &mut self , bytes: &[ u8 ] ) -> io::Result<usize> {
		self.held.extend_from_slice( bytes );
		if self.held.len() >= PIECE {
			self.send()?;
		}
		Ok( bytes.len() )
	}

	fn flush( &mut self ) -> io::Result<()> {
		self.send()
	}
}

impl Drop for Pipe {
	fn drop( &mut self ) {
		let _ = self.send();
	}
}

/// The bundle as the reply reads it. A bundle that failed part way is an error
/// here, so the connection breaks and it cannot pass for a whole one.
struct Streamed {
	receiver: Receiver<Piece>,
	piece: Vec<u8>,
	at: usize,
	over: bool,
}

impl Read for Streamed {
	fn read( &mut self , into: &mut [ u8 ] ) -> io::Result<usize> {
		while self.at >= self.piece.len() {
			if self.over {
				return Ok( 0 );
			}
			match self.receiver.recv() {
				Ok( Piece::Data( piece ) ) => ( self.piece , self.at ) = ( piece , 0 ),
				Ok( Piece::Done ) => self.over = true,
				Ok( Piece::Failed ) | Err( _ ) => {
					return Err( io::Error::other( "the export stopped before the end" ) );
				}
			}
		}
		let count = into.len().min( self.piece.len() - self.at );
		into[ ..count ].copy_from_slice( &self.piece[ self.at..self.at + count ] );
		self.at += count;
		Ok( count )
	}
}

/// Starts writing a prepared bundle on a thread of its own and answers how to
/// read it.
fn stream( export: transfer::Export , store: Arc<Store> , places: Places , by: By ) -> Streamed {
	let ( sender , receiver ) = sync_channel( 4 );
	thread::spawn( move || {
		let ender = sender.clone();
		let pipe = Pipe { sender , held: Vec::new() };
		let result = export.write_to( &store , &places , &by , pipe );
		// The pipe has sent its last piece by now.
		let _ = ender.send( match result {
			Ok( () ) => Piece::Done,
			Err( err ) => {
				eprintln!( "[transfer] an export was cut short: {err:#}" );
				Piece::Failed
			}
		} );
	} );
	Streamed { receiver , piece: Vec::new() , at: 0 , over: false }
}

#[schema]
pub struct ExportUserDataIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
}

/// Everything the account made in the app (its themes and shortcuts, its files, and the app's own
/// records), as one bundle for POST /api/admin/users/{user_id}/import on another instance of this
/// app. Read from one snapshot and streamed as it is made. Sessions, API keys, login, invite and
/// view links, webhooks, mirrors, the password, the PIN and two-factor never leave. Nothing changes
/// here: moving is export, import, then deleting this account. The bundle holds the account's data
/// in the clear, so whoever relays it keeps it no longer than the import takes. 409 for the owner,
/// an owner seat or a service account; the owner rule applies.
#[route(
	"POST /api/admin/users/{user_id}/export",
	summary = "Export an account's data to move it",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 , 409 ],
	reply_type = "application/x-transfer+gzip",
	reply_description = "The bundle: a gzip'd tar of manifest.json, files/<file id> and parts/<part>.jsonl",
	mcp_http = "a transfer bundle is a binary stream",
)]
fn export_user_data( c: &Ctx , input: ExportUserDataIn ) -> Result<Response> {
	let by = c.actor()?.by();
	let store = c.store()?;
	let places = Places::new( &c.scope()?.folder );
	// The refusals of AUTH-80 come here, before a byte is sent.
	let export = transfer::prepare_export( &store , &places , &by , input.user_id )?;
	c.audit(
		Kind::Admin,
		"user data exported",
		json!( { "user_id": input.user_id , "parts": export.counts() } ),
	);
	let body = stream( export , store , places , by );
	let name = format!( "attachment; filename=\"account-{}.transfer.tar.gz\"" , input.user_id );
	Ok( Response::reader( transfer::CONTENT_TYPE , body )
		.header( header::CONTENT_DISPOSITION , name )
		.header( header::CACHE_CONTROL , "private, no-store" )
		.header( header::VARY , "Cookie, Authorization" ) )
}

#[schema]
pub struct ImportUserDataIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// A record whose name the account already has: suffix (the default) imports it with " (from
	/// <exported account's name>)" added; merge puts its items into the account's record of that
	/// name where the part supports it, and is suffix elsewhere; skip leaves it out.
	#[field( query )]
	pub on_name_clash: Option<String>,
	/// true reads the whole bundle and says what would be imported, and writes nothing; false (the
	/// default) imports it.
	#[field( query )]
	pub dry_run: Option<String>,
}

#[schema]
pub struct ImportUserDataOut {
	pub dry_run: bool,
	/// The kinds of record that did not move, and why: shared between people, or not transferable
	/// yet.
	pub not_transferred: Vec<UserDataNotCopied>,
	/// What each part imported, in the order the app registered them.
	pub parts: Vec<TransferPart>,
}

/// The body is a bundle from POST /api/admin/users/{user_id}/export on another instance of this
/// app, sent as it came; it is exempt from server.body_limit_bytes and capped at
/// transfer.max_bytes, as sent and as unpacked (413 too_large). Every record arrives as a new one
/// of user_id's, with a new id, in one step: all of it or none. Themes and shortcuts arrive only in
/// an account with none of its own. 400 bad_bundle for a bundle that is not well formed; 409
/// format_unsupported, app_mismatch or unknown_part for one this app cannot read; 413
/// instance_quota when the files would pass the instance's storage. 409 for the owner, an owner
/// seat or a service account; the owner rule applies. dry_run=true reads it all and writes nothing.
#[route(
	"POST /api/admin/users/{user_id}/import",
	summary = "Import an account's data from another instance",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 , 409 , 413 ],
	body_type = "application/x-transfer+gzip",
	stream_body,
	mcp_http = "a transfer bundle is a binary stream",
)]
fn import_user_data( c: &Ctx , input: ImportUserDataIn ) -> Result<ImportUserDataOut> {
	let by = c.actor()?.by();
	let store = c.store()?;
	// The account's refusals come before the rest (AUTH-80).
	store.read( |tx| user_data::ensure_movable( tx , &by , input.user_id ) )?;
	let clash = match input.on_name_clash.as_deref() {
		Some( word ) if !word.is_empty() => OnNameClash::parse( word )?,
		_ => OnNameClash::default(),
	};
	let dry_run = match input.dry_run.as_deref() {
		None | Some( "" ) | Some( "false" ) => false,
		Some( "true" ) => true,
		Some( _ ) => return Err( invalid( "dry_run must be true or false" ).field( "dry_run" ).into() ),
	};
	let max_bytes = c.config().transfer.max_bytes.max( 1 ) as u64;
	let sent = c.header( "content-length" ).and_then( |text| text.parse::<u64>().ok() );
	if sent.is_some_and( |length| length > max_bytes ) {
		return Err( refuse( 413 , "the bundle is larger than transfer.max_bytes allows" )
			.code( code::TOO_LARGE )
			.into() );
	}
	#[allow( unused_assignments )]
	#[allow( unused_mut )]
	let mut room = None;
	room = import_room( c , &store )?;
	let body: Box<dyn Read + Send> = match c.take_body() {
		Sent::Reader( reader ) => reader,
		Sent::Bytes( bytes ) => Box::new( io::Cursor::new( bytes ) ),
	};
	let places = Places::new( &c.scope()?.folder );
	let reply = transfer::import(
		&store,
		&places,
		&by,
		input.user_id,
		clash,
		dry_run,
		max_bytes,
		room,
		body,
	)?;
	if !reply.dry_run {
		let parts: Vec<_> = reply
			.parts
			.iter()
			.map( |part| json!( { "name": part.name , "imported": part.imported , "merged": part.merged , "skipped": part.skipped } ) )
			.collect();
		c.audit(
			Kind::Admin,
			"user data imported",
			json!( { "user_id": input.user_id , "on_name_clash": clash.as_str() , "parts": parts } ),
		);
	}
	Ok( ImportUserDataOut {
		dry_run: reply.dry_run,
		not_transferred: reply
			.not_transferred
			.into_iter()
			.map( |part| UserDataNotCopied { name: part.name , reason: part.reason } )
			.collect(),
		parts: reply
			.parts
			.into_iter()
			.map( |part| TransferPart {
				clashes: part.clashes,
				imported: part.imported,
				merged: part.merged,
				name: part.name,
				skipped: part.skipped,
			} )
			.collect(),
	} )
}
