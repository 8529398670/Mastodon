use axum::http::header;
use macros::{ route , schema };
use serde_json::json;
use std::io::Read;

use super::paging::Page;
use super::types::*;
use crate::errors::{ Result , code , invalid , refuse };
use crate::http::{ Ctx , Response , Sent };
use crate::logs::Kind;
use crate::models::files::{ self , Dirs , Scope };
use crate::time::Time;

/// What `files:` in the config says.
fn settings( c: &Ctx ) -> files::Settings {
	let config = c.config();
	files::Settings {
		max_file_bytes: config.files.max_file_bytes.max( 0 ) as u64,
		quota_bytes_per_user: config.files.quota_bytes_per_user.max( 0 ) as u64,
		abandoned_upload_hours: config.files.abandoned_upload_hours.max( 0 ) as u64,
	}
}

fn dirs( c: &Ctx ) -> Result<Dirs> {
	Ok( Dirs::new( &c.scope()?.folder ) )
}

/// The instance's storage limit, 0 for none (INST-32): its own, else the
/// container's default. Control has none.
pub( super ) fn instance_limit( c: &Ctx ) -> Result<u64> {
	let scope = c.scope()?;
	if scope.is_control() {
		return Ok( 0 );
	}
	let own = scope.instance.limits.storage_bytes;
	Ok( if own > 0 { own } else { c.config().instances.default_storage_bytes.max( 0 ) as u64 } )
}

fn state_text( state: files::State ) -> String {
	match state {
		files::State::Uploading => "uploading",
		files::State::Ready => "ready",
	}
	.to_string()
}

fn plain( file: &files::File ) -> File {
	let view = file.view();
	File {
		chunks: view.chunks,
		created_at: view.created_at,
		id: view.id,
		name: view.name,
		received: view.received,
		size: view.size,
		state: state_text( view.state ),
		kind: view.media_type,
	}
}

fn upload_out( file: &files::File ) -> CreateFileOut {
	let view = file.view();
	CreateFileOut {
		chunk_bytes: files::CHUNK_BYTES,
		chunks: view.chunks,
		created_at: view.created_at,
		id: view.id,
		name: view.name,
		received: view.received,
		size: view.size,
		state: state_text( view.state ),
		kind: view.media_type,
	}
}

fn list_query(
	page: &Page,
	q: &Option<String>,
	sort: &Option<String>,
	dir: &Option<String>,
) -> files::ListQuery {
	files::ListQuery {
		q: q.clone().unwrap_or_default(),
		sort: sort.as_deref().and_then( files::SortBy::parse ),
		descending: dir.as_deref() == Some( "desc" ),
		limit: page.limit as usize,
		offset: page.offset.unwrap_or( 0 ) as usize,
	}
}

/// A finished file as a download (FILE-27). HEAD answers the headers only.
fn send( c: &Ctx , download: files::Download ) -> Response {
	let file = download.file;
	let mut response = if c.method == "HEAD" {
		Response::new( 200 ).header( header::CONTENT_TYPE , "application/octet-stream" )
	} else {
		Response::reader( "application/octet-stream" , download.reader )
	};
	response = response
		.header( header::CONTENT_DISPOSITION , files::content_disposition( &file.name ) )
		.header( header::CACHE_CONTROL , "private, no-store" )
		.header( header::VARY , "Cookie, Authorization" )
		.header( header::CONTENT_LENGTH , file.size.to_string() );
	response
}

/// Moves a file to the bin, for both delete routes (FILE-21).
fn remove( c: &Ctx , file_id: &str , scope: Scope ) -> Result<()> {
	let by = c.actor()?.by();
	let owner = c.store()?.write( |tx| {
		let file = files::find( tx , scope , file_id )?;
		files::delete( tx , scope , &by , file_id )?;
		Ok( file.user_id )
	} )?;
	c.audit( Kind::Admin , "file deleted" , json!( { "file_id": file_id , "user_id": owner } ) );
	Ok( () )
}

/// Renames a file, for both rename routes (FILE-20).
fn rename(
	c: &Ctx,
	file_id: &str,
	name: &str,
	expect: Option<&str>,
	scope: Scope,
) -> Result<String> {
	let ( stored , owner ) = c.store()?.write( |tx| {
		let file = files::find( tx , scope , file_id )?;
		Ok( ( files::rename( tx , scope , file_id , name , expect )? , file.user_id ) )
	} )?;
	c.audit( Kind::Admin , "file renamed" , json!( { "file_id": file_id , "user_id": owner } ) );
	Ok( stored )
}

/// Brings a file back, for both restore routes (FILE-21).
fn bring_back( c: &Ctx , file_id: &str , scope: Scope ) -> Result<File> {
	let by = c.actor()?.by();
	let settings = settings( c );
	let file = c.store()?.write( |tx| files::restore( tx , &settings , scope , &by , file_id ) )?;
	c.audit( Kind::Admin , "file restored" , json!( { "file_id": file_id } ) );
	Ok( plain( &file ) )
}

#[schema]
pub struct MyStorageOut {
	pub quota_bytes: u64,
	pub used_bytes: u64,
}

/// How many bytes your files use, and your quota (files.quota_bytes_per_user, always above 0).
#[route(
	"GET /api/account/storage",
	summary = "Your storage",
	tag = "Files",
	feature = "files",
	mcp = "my_storage",
)]
fn my_storage( c: &Ctx ) -> Result<MyStorageOut> {
	let user_id = c.user_id()?;
	let used = c.store()?.read( |tx| files::used_bytes( tx , user_id ) )?;
	Ok( MyStorageOut { quota_bytes: settings( c ).quota_bytes_per_user , used_bytes: used } )
}

#[schema]
pub struct ListAllFilesIn {
	#[field( flatten )]
	pub page: Page,
	/// Keep files whose name or owner contains this, in any case.
	#[field( query )]
	pub q: Option<String>,
	/// Field to sort the whole list by. Rows without it go last.
	#[field( query , one_of = [ "name" , "user_name" , "size" , "created_at" ] )]
	pub sort: Option<String>,
	/// Default asc.
	#[field( query , one_of = [ "asc" , "desc" ] , error = "dir must be asc or desc" )]
	pub dir: Option<String>,
}

#[schema]
pub struct ListAllFilesOutFile {
	pub chunks: u64,
	pub created_at: Time,
	pub id: String,
	pub name: String,
	pub received: u64,
	pub size: u64,
	#[field( one_of = [ "uploading" , "ready" ] )]
	pub state: String,
	#[field( rename = "type" )]
	pub kind: String,
	pub user_id: u64,
	pub user_name: String,
}

#[schema]
pub struct ListAllFilesOut {
	pub files: Vec<ListAllFilesOutFile>,
	/// Offset of the next page, or null on the last one.
	pub next: Option<u64>,
	pub total: u64,
}

/// Every account's files, a page at a time, with whose each one is (user_id, user_name). next is
/// the offset of the following page, or null on the last one.
#[route(
	"GET /api/admin/files",
	summary = "List everyone's files",
	tag = "Files",
	role = ADMIN,
	feature = "files",
	mcp = "admin_list_files",
)]
fn list_all_files( c: &Ctx , input: ListAllFilesIn ) -> Result<ListAllFilesOut> {
	let query = list_query( &input.page , &input.q , &input.sort , &input.dir );
	let page = c.store()?.read( |tx| files::list( tx , Scope::Admin , &query ) )?;
	let files = page
		.rows
		.into_iter()
		.map( |row| ListAllFilesOutFile {
			chunks: row.file.chunks,
			created_at: row.file.created_at,
			id: row.file.id,
			name: row.file.name,
			received: row.file.received,
			size: row.file.size,
			state: state_text( row.file.state ),
			kind: row.file.media_type,
			user_id: row.user_id,
			user_name: row.user_name,
		} )
		.collect();
	Ok( ListAllFilesOut { files , next: page.next.map( |next| next as u64 ) , total: page.total as u64 } )
}

#[schema]
pub struct DeleteAnyFileIn {
	/// The file's id, from GET /api/admin/files (admin_list_files over MCP).
	#[field( path )]
	pub file_id: String,
}

#[schema]
pub struct DeleteAnyFileOut {
	pub ok: bool,
}

#[route(
	"POST /api/admin/files/{file_id}/delete",
	summary = "Delete anyone's file",
	tag = "Files",
	access = SESSION_ONLY,
	role = ADMIN,
	feature = "files",
)]
fn delete_any_file( c: &Ctx , input: DeleteAnyFileIn ) -> Result<DeleteAnyFileOut> {
	remove( c , &input.file_id , Scope::Admin )?;
	Ok( DeleteAnyFileOut { ok: true } )
}

#[schema]
pub struct DownloadAnyFileIn {
	/// The file's id, from GET /api/admin/files (admin_list_files over MCP).
	#[field( path )]
	pub file_id: String,
}

/// Written to the activity log when the file is someone else's.
#[route(
	"GET /api/admin/files/{file_id}/download",
	summary = "Download anyone's file",
	tag = "Files",
	access = SESSION_ONLY,
	role = ADMIN,
	feature = "files",
	reply_type = "application/octet-stream",
	reply_description = "The file, always as an attachment",
)]
fn download_any_file( c: &Ctx , input: DownloadAnyFileIn ) -> Result<Response> {
	let by = c.actor()?.by();
	let store = c.store()?;
	let download = files::open_download( &store , &dirs( c )? , Scope::Admin , &input.file_id )?;
	if download.file.user_id != by.id() {
		let detail = json!( { "file_id": download.file.id , "user_id": download.file.user_id } );
		c.audit( Kind::Admin , "file opened by admin" , detail );
	}
	Ok( send( c , download ) )
}

#[schema]
pub struct RenameAnyFileIn {
	/// The file's id, from GET /api/admin/files (admin_list_files over MCP).
	#[field( path )]
	pub file_id: String,
	/// The name you think it has. Answers 409 if it has another.
	#[field( omit , nullable )]
	pub expect: Option<String>,
	/// Cleaned like an upload's name. 1-255 bytes.
	#[field( error = "a file name must be 1-255 bytes" )]
	pub name: String,
}

#[schema]
pub struct RenameAnyFileOut {
	/// As stored.
	pub name: String,
	pub ok: bool,
}

#[route(
	"POST /api/admin/files/{file_id}/rename",
	summary = "Rename any file",
	tag = "Files",
	access = SESSION_ONLY,
	role = ADMIN,
	feature = "files",
	errors = [ 409 ],
)]
fn rename_any_file( c: &Ctx , input: RenameAnyFileIn ) -> Result<RenameAnyFileOut> {
	let name = rename( c , &input.file_id , &input.name , input.expect.as_deref() , Scope::Admin )?;
	Ok( RenameAnyFileOut { name , ok: true } )
}

#[schema]
pub struct RestoreAnyFileIn {
	/// The file's id, from GET /api/admin/files (admin_list_files over MCP).
	#[field( path )]
	pub file_id: String,
}

#[route(
	"POST /api/admin/files/{file_id}/restore",
	summary = "Put back a deleted file",
	tag = "Files",
	access = SESSION_ONLY,
	role = ADMIN,
	feature = "files",
	errors = [ 409 ],
)]
fn restore_any_file( c: &Ctx , input: RestoreAnyFileIn ) -> Result<File> {
	bring_back( c , &input.file_id , Scope::Admin )
}

#[schema]
pub struct AllStorageOut {
	/// The instance's storage limit, or 0 for none.
	pub quota_bytes: u64,
	pub used_bytes: u64,
}

/// How many bytes everyone's files use together, and this instance's storage limit (0 for none).
#[route(
	"GET /api/admin/storage",
	summary = "Storage for everyone",
	tag = "Files",
	role = ADMIN,
	feature = "files",
	mcp = "admin_storage",
)]
fn all_storage( c: &Ctx ) -> Result<AllStorageOut> {
	let used = c.store()?.read( |tx| files::total_used_bytes( tx ) )?;
	Ok( AllStorageOut { quota_bytes: instance_limit( c )? , used_bytes: used } )
}

#[schema]
pub struct ListMyFilesIn {
	#[field( flatten )]
	pub page: Page,
	/// Keep files whose name contains this, in any case.
	#[field( query )]
	pub q: Option<String>,
	/// Field to sort the whole list by. Rows without it go last.
	#[field( query , one_of = [ "name" , "size" , "created_at" ] )]
	pub sort: Option<String>,
	/// Default asc.
	#[field( query , one_of = [ "asc" , "desc" ] , error = "dir must be asc or desc" )]
	pub dir: Option<String>,
}

#[schema]
pub struct ListMyFilesOut {
	pub files: Vec<File>,
	/// Offset of the next page, or null on the last one.
	pub next: Option<u64>,
	pub total: u64,
}

/// Your uploaded files, a page at a time: id, name, type, size, state (always ready: a file still
/// uploading is not listed) and when. next is the offset of the following page, or null on the last
/// one.
#[route(
	"GET /api/files",
	summary = "List your files",
	tag = "Files",
	feature = "files",
	mcp = "files_list",
)]
fn list_my_files( c: &Ctx , input: ListMyFilesIn ) -> Result<ListMyFilesOut> {
	let query = list_query( &input.page , &input.q , &input.sort , &input.dir );
	let scope = Scope::Owner( c.user_id()? );
	let page = c.store()?.read( |tx| files::list( tx , scope , &query ) )?;
	let files = page.rows.into_iter().map( |row| row.file ).map( |view| File {
		chunks: view.chunks,
		created_at: view.created_at,
		id: view.id,
		name: view.name,
		received: view.received,
		size: view.size,
		state: state_text( view.state ),
		kind: view.media_type,
	} );
	Ok( ListMyFilesOut {
		files: files.collect(),
		next: page.next.map( |next| next as u64 ),
		total: page.total as u64,
	} )
}

#[schema]
pub struct CreateFileIn {
	#[field( error = "a file needs a name and a size" )]
	pub name: String,
	#[field( minimum = 0 , error = "a file needs a name and a size" )]
	pub size: u64,
	/// Shown in the list. Downloads are always application/octet-stream.
	#[field( omit , rename = "type" )]
	pub kind: Option<String>,
}

#[schema]
pub struct CreateFileOut {
	/// Every piece but the last is exactly this long.
	pub chunk_bytes: u64,
	pub chunks: u64,
	pub created_at: Time,
	pub id: String,
	pub name: String,
	pub received: u64,
	pub size: u64,
	#[field( one_of = [ "uploading" , "ready" ] )]
	pub state: String,
	#[field( rename = "type" )]
	pub kind: String,
}

/// Then send each piece in order and finish. A file over files.max_file_bytes, or one that would
/// pass files.quota_bytes_per_user, is a 409.
#[route(
	"POST /api/files",
	summary = "Start an upload",
	tag = "Files",
	feature = "files",
	status = 201,
	errors = [ 409 , 413 ],
	reply_description = "Created",
	mcp = "files_start_upload",
	call = started_upload,
	mcp_title = "Start uploading a file",
	mcp_description = "Reserve room for a file and get where to send it. The bytes do not go through MCP: POST each piece of chunk_bytes bytes (the last may be shorter), in order from index 0, as the raw body (Content-Type: application/octet-stream) to chunk_url with {index} filled in and the same Authorization: Bearer header this MCP connection uses. curl is a shell recipe that does all of it. Then call files_finish_upload.",
)]
fn create_file( c: &Ctx , input: CreateFileIn ) -> Result<CreateFileOut> {
	let settings = settings( c );
	let user_id = c.user_id()?;
	let limit = instance_limit( c )?;
	let kind = input.kind.unwrap_or_default();
	let file = c.store()?.write( |tx| {
		// INST-32: the instance's storage comes on top of the quota.
		if limit > 0 && files::total_used_bytes( tx )?.saturating_add( input.size ) > limit {
			return Err( refuse( 413 , "this instance has no room left for that file" )
				.code( code::INSTANCE_QUOTA )
				.into() );
		}
		files::start( tx , &settings , user_id , &input.name , input.size , &kind )
	} )?;
	Ok( upload_out( &file ) )
}

#[schema]
pub struct GetMyFileIn {
	/// The file's id, from GET /api/files (files_list over MCP).
	#[field( path )]
	pub file_id: String,
}

#[schema]
pub struct GetMyFileOut {
	/// Every piece but the last is exactly this long.
	pub chunk_bytes: u64,
	pub chunks: u64,
	pub created_at: Time,
	pub id: String,
	pub name: String,
	pub received: u64,
	pub size: u64,
	#[field( one_of = [ "uploading" , "ready" ] )]
	pub state: String,
	#[field( rename = "type" )]
	pub kind: String,
}

/// One file: its details, and for an unfinished upload how many pieces have arrived (received),
/// which is where to resume.
#[route(
	"GET /api/files/{file_id}",
	summary = "One of your files",
	tag = "Files",
	feature = "files",
	mcp = "files_get",
)]
fn get_my_file( c: &Ctx , input: GetMyFileIn ) -> Result<GetMyFileOut> {
	let user_id = c.user_id()?;
	let file = c.store()?.read( |tx| files::details( tx , user_id , &input.file_id ) )?;
	let out = upload_out( &file );
	Ok( GetMyFileOut {
		chunk_bytes: out.chunk_bytes,
		chunks: out.chunks,
		created_at: out.created_at,
		id: out.id,
		name: out.name,
		received: out.received,
		size: out.size,
		state: out.state,
		kind: out.kind,
	} )
}

#[schema]
pub struct PutFileChunkIn {
	/// The file's id, from GET /api/files (files_list over MCP).
	#[field( path )]
	pub file_id: String,
	#[field( path , minimum = 0 , error = "bad piece number" )]
	pub index: u64,
}

#[schema]
pub struct PutFileChunkOut {
	pub received: u64,
}

/// The body is the raw bytes. Pieces go in order, from 0. A browser session sends its csrf token in
/// the X-CSRF-Token header. A 409 carries received, the piece to send next. Counts against
/// server.rate_limit_upload_max.
#[route(
	"POST /api/files/{file_id}/chunks/{index}",
	summary = "Send the next piece of an upload",
	tag = "Files",
	feature = "files",
	errors = [ 409 ],
	stream_body,
	body_type = "application/octet-stream",
	mcp_http = "File bytes: MCP messages are JSON, and clients cap their size. files_start_upload says where to send each piece, with the same key.",
)]
fn put_file_chunk( c: &Ctx , input: PutFileChunkIn ) -> Result<PutFileChunkOut> {
	// One piece is held in memory, never more (FILE-6).
	let body = match c.take_body() {
		Sent::Bytes( bytes ) => bytes.to_vec(),
		Sent::Reader( reader ) => {
			let mut piece = Vec::new();
			reader.take( files::CHUNK_BYTES + 1 ).read_to_end( &mut piece )?;
			piece
		}
	};
	let store = c.store()?;
	let received =
		files::write_piece( &store , &dirs( c )? , c.user_id()? , &input.file_id , input.index , &body )?;
	Ok( PutFileChunkOut { received } )
}

#[schema]
pub struct DeleteMyFileIn {
	/// The file's id, from GET /api/files (files_list over MCP).
	#[field( path )]
	pub file_id: String,
}

#[schema]
pub struct DeleteMyFileOut {
	pub ok: bool,
}

/// Move one of your files to the bin. It can be restored for ten minutes; after that it is gone.
#[route(
	"POST /api/files/{file_id}/delete",
	summary = "Delete a file",
	tag = "Files",
	feature = "files",
	bulk,
	mcp = "files_delete",
	mcp_note = "files_restore brings it back.",
	destructive,
)]
fn delete_my_file( c: &Ctx , input: DeleteMyFileIn ) -> Result<DeleteMyFileOut> {
	remove( c , &input.file_id , Scope::Owner( c.user_id()? ) )?;
	Ok( DeleteMyFileOut { ok: true } )
}

#[schema]
pub struct DownloadMyFileIn {
	/// The file's id, from GET /api/files (files_list over MCP).
	#[field( path )]
	pub file_id: String,
}

#[route(
	"GET /api/files/{file_id}/download",
	summary = "Download one of your files",
	tag = "Files",
	feature = "files",
	reply_type = "application/octet-stream",
	reply_description = "The file, always as an attachment",
	mcp = "files_download_url",
	call = download_address,
	mcp_title = "Where to download a file",
	mcp_description = "The address of one of your files. GET it over HTTP with the same Authorization: Bearer header this MCP connection uses; the bytes do not come through MCP.",
)]
fn download_my_file( c: &Ctx , input: DownloadMyFileIn ) -> Result<Response> {
	let by = c.actor()?.by();
	let scope = Scope::Owner( by.id() );
	let store = c.store()?;
	let download = files::open_download( &store , &dirs( c )? , scope , &input.file_id )?;
	Ok( send( c , download ) )
}

#[schema]
pub struct FinishFileIn {
	/// The file's id, from GET /api/files (files_list over MCP).
	#[field( path )]
	pub file_id: String,
}

/// Seal an upload once every piece has arrived; the file is then ready to download. Asked again, it
/// answers the same. If pieces are missing it says how many arrived (received).
#[route(
	"POST /api/files/{file_id}/finish",
	summary = "Finish an upload",
	tag = "Files",
	feature = "files",
	errors = [ 409 ],
	mcp = "files_finish_upload",
)]
fn finish_file( c: &Ctx , input: FinishFileIn ) -> Result<File> {
	let by = c.actor()?.by();
	let store = c.store()?;
	let before = store.read( |tx| files::details( tx , by.id() , &input.file_id ) )?;
	let file = files::finish( &store , &dirs( c )? , &by , &input.file_id )?;
	// Asked again, it answers the same and writes nothing (FILE-11).
	if before.state != files::State::Ready {
		c.audit( Kind::Admin , "file uploaded" , json!( { "file_id": file.id , "size": file.size } ) );
	}
	Ok( plain( &file ) )
}

#[schema]
pub struct RenameMyFileIn {
	/// The file's id, from GET /api/files (files_list over MCP).
	#[field( path )]
	pub file_id: String,
	/// The name you think it has. Answers 409 if it has another.
	#[field( omit , nullable )]
	pub expect: Option<String>,
	/// Cleaned like an upload's name. 1-255 bytes.
	#[field( error = "a file name must be 1-255 bytes" )]
	pub name: String,
}

#[schema]
pub struct RenameMyFileOut {
	/// As stored.
	pub name: String,
	pub ok: bool,
}

/// Give one of your files a new name. expect, when given, is the name you think it has now; a
/// rename made meanwhile is refused with the current name.
#[route(
	"POST /api/files/{file_id}/rename",
	summary = "Rename a file",
	tag = "Files",
	feature = "files",
	errors = [ 409 ],
	mcp = "files_rename",
)]
fn rename_my_file( c: &Ctx , input: RenameMyFileIn ) -> Result<RenameMyFileOut> {
	let scope = Scope::Owner( c.user_id()? );
	let name = rename( c , &input.file_id , &input.name , input.expect.as_deref() , scope )?;
	Ok( RenameMyFileOut { name , ok: true } )
}

#[schema]
pub struct RestoreMyFileIn {
	/// The file's id, from GET /api/files (files_list over MCP).
	#[field( path )]
	pub file_id: String,
}

/// Bring back a file you deleted, while it is still in the bin and your storage quota has room.
#[route(
	"POST /api/files/{file_id}/restore",
	summary = "Restore a deleted file",
	tag = "Files",
	feature = "files",
	errors = [ 409 ],
	bulk,
	mcp = "files_restore",
)]
fn restore_my_file( c: &Ctx , input: RestoreMyFileIn ) -> Result<File> {
	bring_back( c , &input.file_id , Scope::Owner( c.user_id()? ) )
}

fn started_upload( c: &Ctx , input: CreateFileIn ) -> Result<serde_json::Value> {
	let out = create_file( c , input )?;
	let pieces = format!( "{}/api/files/{}/chunks/" , c.base_url() , out.id );
	let curl = format!(
		"for ((i = 0; i < {}; i++)); do dd if=FILE bs={} skip=$i count=1 2>/dev/null | curl -sf \
         -o /dev/null -H \"Authorization: Bearer $KEY\" -H 'Content-Type: application/octet-stream' \
         --data-binary @- \"{pieces}$i\"; done",
		out.chunks,
		files::CHUNK_BYTES,
	);
	let mut reply = serde_json::to_value( &out )?;
	reply[ "chunk_url" ] = json!( format!( "{pieces}{{index}}" ) );
	reply[ "finish_tool" ] = json!( "files_finish_upload" );
	reply[ "curl" ] = json!( curl );
	Ok( reply )
}

fn download_address( c: &Ctx , input: DownloadMyFileIn ) -> Result<serde_json::Value> {
	let file = get_my_file( c , GetMyFileIn { file_id: input.file_id.clone() } )?;
	if file.state != "ready" {
		return Err( invalid( "that file has not finished uploading" ).into() );
	}
	let url = format!( "{}/api/files/{}/download" , c.base_url() , input.file_id );
	Ok( json!( { "id": input.file_id , "name": file.name , "size": file.size , "url": url } ) )
}
