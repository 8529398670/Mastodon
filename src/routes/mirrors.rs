use macros::{ route , schema };
use serde_json::json;

use super::types::{ Mirror , MirrorPart , UserDataNotCopied };
use crate::errors::Result;
use crate::http::Ctx;
use crate::logs::Kind;
use crate::models::mirrors;
use crate::models::user_data::{ OnNameClash , Places };

/// A mirror as the API shows it.
fn view( mirror: mirrors::Mirror ) -> Mirror {
	Mirror {
		created_at: mirror.created_at,
		created_by: mirror.created_by,
		from_user_id: mirror.from_user_id,
		id: mirror.id,
		last_error: mirror.last_error,
		last_report: mirror
			.last_report
			.into_iter()
			.map( |part| MirrorPart {
				conflicts: part.conflicts,
				copied: part.copied,
				deleted: part.deleted,
				name: part.name,
				skipped: part.skipped,
				updated: part.updated,
			} )
			.collect(),
		last_sync_at: mirror.last_sync_at,
		not_mirrored: mirror
			.not_mirrored
			.into_iter()
			.map( |part| UserDataNotCopied { name: part.name , reason: part.reason } )
			.collect(),
		on_name_clash: mirror.on_name_clash,
		to_user_id: mirror.to_user_id,
		two_way: mirror.two_way,
	}
}

fn clash_of( word: Option<&str> ) -> Result<OnNameClash> {
	Ok( match word {
		Some( word ) => OnNameClash::parse( word )?,
		None => OnNameClash::default(),
	} )
}

#[schema]
pub struct ListMirrorsIn {
	/// Only the mirrors this account is on, either side.
	#[field( query , minimum = 0 , error = "invalid user id" )]
	pub user_id: Option<u64>,
}

#[schema]
pub struct ListMirrorsOut {
	pub mirrors: Vec<Mirror>,
}

/// Every mirror, or with user_id only those that account is on, with each one's last sync, its
/// report and any error.
#[route(
	"GET /api/admin/mirrors",
	summary = "Mirrors between accounts",
	tag = "Admin",
	role = ADMIN,
	mcp = "admin_list_mirrors",
)]
fn list_mirrors( c: &Ctx , input: ListMirrorsIn ) -> Result<ListMirrorsOut> {
	let mirrors = c.store()?.read( |tx| mirrors::list( tx , input.user_id.filter( |id| *id > 0 ) ) )?;
	Ok( ListMirrorsOut { mirrors: mirrors.into_iter().map( view ).collect() } )
}

#[schema]
pub struct CreateMirrorIn {
	/// The account whose data is mirrored.
	#[field( minimum = 1 , error = "invalid from_user_id" )]
	pub from_user_id: u64,
	/// A record whose name the other account already has: suffix (the default) copies it with "
	/// (from <name>)" added; skip leaves it out. merge is suffix here.
	#[field( omit , one_of = [ "suffix" , "merge" , "skip" ] , error = "on_name_clash must be suffix, merge or skip" )]
	pub on_name_clash: Option<String>,
	/// The account that receives the copies.
	#[field( minimum = 1 , error = "invalid to_user_id" )]
	pub to_user_id: u64,
	/// Mirror to_user_id's data back to from_user_id too. When a record changed on both sides, the
	/// later change wins.
	#[field( omit )]
	pub two_way: Option<bool>,
}

#[schema]
pub struct CreateMirrorOut {
	pub mirror: Option<Mirror>,
}

/// Copies what from_user_id makes in the app to to_user_id, and keeps the copies current: new
/// records, changes and deletes follow within about a minute. two_way mirrors to_user_id's back as
/// well; when a record changed on both sides, the later change wins. Records that arrived through a
/// mirror are never mirrored onward. The parts are copy-from's (themes and shortcuts are not
/// mirrored); the refusals are copy-from's, plus 409 when the two accounts already have a mirror.
/// The first sync runs now, and the reply carries its report.
#[route(
	"POST /api/admin/mirrors",
	summary = "Mirror one account's data into another",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 , 409 ],
	mcp = "admin_create_mirror",
)]
fn create_mirror( c: &Ctx , input: CreateMirrorIn ) -> Result<CreateMirrorOut> {
	let clash = clash_of( input.on_name_clash.as_deref() )?;
	let by = c.actor()?.by();
	let places = Places::new( &c.scope()?.folder );
	let two_way = input.two_way.unwrap_or( false );
	let store = c.store()?;
	let mirror = mirrors::create(
		&store,
		&places,
		&by,
		input.from_user_id,
		input.to_user_id,
		two_way,
		clash,
	)?;
	c.audit(
		Kind::Admin,
		"mirror created",
		json!( { "mirror_id": mirror.id , "from_user_id": mirror.from_user_id , "to_user_id": mirror.to_user_id , "two_way": mirror.two_way , "on_name_clash": mirror.on_name_clash } ),
	);
	Ok( CreateMirrorOut { mirror: Some( view( mirror ) ) } )
}

#[schema]
pub struct DeleteMirrorIn {
	/// The mirror's id, from GET /api/admin/mirrors (admin_list_mirrors over MCP).
	#[field( path , minimum = 1 , error = "invalid mirror id" )]
	pub mirror_id: u64,
	/// Delete the copies the mirror made too. Without it they stay, as ordinary records of the
	/// account they are in.
	#[field( omit )]
	pub remove_copies: Option<bool>,
}

#[schema]
pub struct DeleteMirrorOut {
	pub ok: bool,
	/// Copies deleted (remove_copies).
	pub removed: u64,
}

/// The mirror stops. Its copies stay, as ordinary records of the account they are in, unless
/// remove_copies is true.
#[route(
	"POST /api/admin/mirrors/{mirror_id}/delete",
	summary = "End a mirror",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 ],
	mcp = "admin_delete_mirror",
	destructive,
)]
fn delete_mirror( c: &Ctx , input: DeleteMirrorIn ) -> Result<DeleteMirrorOut> {
	let by = c.actor()?.by();
	let places = Places::new( &c.scope()?.folder );
	let remove_copies = input.remove_copies.unwrap_or( false );
	let ( mirror , removed ) = c.store()?.write( |tx| {
		let mirror = mirrors::get( tx , input.mirror_id )?;
		let removed = mirrors::delete( tx , &places , &by , input.mirror_id , remove_copies )?;
		Ok( ( mirror , removed ) )
	} )?;
	c.audit(
		Kind::Admin,
		"mirror deleted",
		json!( { "mirror_id": mirror.id , "from_user_id": mirror.from_user_id , "to_user_id": mirror.to_user_id , "remove_copies": remove_copies , "removed": removed } ),
	);
	Ok( DeleteMirrorOut { ok: true , removed } )
}

#[schema]
pub struct SyncMirrorIn {
	/// The mirror's id, from GET /api/admin/mirrors (admin_list_mirrors over MCP).
	#[field( path , minimum = 1 , error = "invalid mirror id" )]
	pub mirror_id: u64,
}

#[schema]
pub struct SyncMirrorOut {
	pub mirror: Option<Mirror>,
}

/// Runs the mirror's sync now and answers with it; the sync also runs on its own every 30 seconds
/// or so.
#[route(
	"POST /api/admin/mirrors/{mirror_id}/sync",
	summary = "Bring a mirror up to date now",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 , 409 ],
	mcp = "admin_sync_mirror",
)]
fn sync_mirror( c: &Ctx , input: SyncMirrorIn ) -> Result<SyncMirrorOut> {
	let places = Places::new( &c.scope()?.folder );
	let store = c.store()?;
	let mirror = mirrors::sync( &store , &places , input.mirror_id )?;
	Ok( SyncMirrorOut { mirror: Some( view( mirror ) ) } )
}
