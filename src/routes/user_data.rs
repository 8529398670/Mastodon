use macros::{ route , schema };
use serde_json::json;

use super::types::*;
use crate::errors::Result;
use crate::http::Ctx;
use crate::logs::Kind;
use crate::models::user_data::{ self , OnNameClash , Places };

#[schema]
pub struct CopyUserDataIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// Say what would be copied, and write nothing.
	#[field( omit )]
	pub dry_run: Option<bool>,
	/// The account whose data is copied. user_id, in the path, receives the copy.
	#[field( minimum = 1 , error = "invalid from_user_id" )]
	pub from_user_id: u64,
	/// A record whose name the target already has: suffix (the default) copies it with " (from
	/// <source's name>)" added; merge puts its items into the target's record of that name where
	/// the part supports it, and is suffix elsewhere; skip leaves it out.
	#[field( omit , one_of = [ "suffix" , "merge" , "skip" ] , error = "on_name_clash must be suffix, merge or skip" )]
	pub on_name_clash: Option<String>,
}

#[schema]
pub struct CopyUserDataOut {
	pub dry_run: bool,
	/// The kinds of record this app never copies, and why: records shared between people.
	pub not_copied: Vec<UserDataNotCopied>,
	/// What each part copied, in the order the app registered them.
	pub parts: Vec<UserDataPart>,
}

/// Copies what from_user_id made in the app (its themes and shortcuts, its files, and the app's own
/// records) to user_id, as new records, in one step: all of it or none. Sessions, API keys, login
/// and invite links, webhooks, the password, the PIN and two-factor are never copied. Themes and
/// shortcuts are copied only to an account with none of its own. 409 when either account is the
/// owner, an owner seat or a service account; the owner rule applies to both accounts. dry_run says
/// what would be copied and writes nothing.
#[route(
	"POST /api/admin/users/{user_id}/copy-from",
	summary = "Copy another account's data into this one",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 , 409 ],
	mcp = "admin_copy_user_data",
)]
fn copy_user_data( c: &Ctx , input: CopyUserDataIn ) -> Result<CopyUserDataOut> {
	let clash = match input.on_name_clash.as_deref() {
		Some( word ) => OnNameClash::parse( word )?,
		None => OnNameClash::default(),
	};
	let dry_run = input.dry_run.unwrap_or( false );
	let by = c.actor()?.by();
	let places = Places::new( &c.scope()?.folder );
	let store = c.store()?;
	let reply = user_data::copy_data(
		&store,
		&places,
		&by,
		input.user_id,
		input.from_user_id,
		clash,
		dry_run,
	)?;
	if !reply.dry_run {
		let parts: Vec<_> = reply
			.parts
			.iter()
			.map( |part| json!( { "name": part.name , "copied": part.copied , "merged": part.merged , "skipped": part.skipped } ) )
			.collect();
		c.audit(
			Kind::Admin,
			"user data copied",
			json!( { "user_id": input.user_id , "from_user_id": input.from_user_id , "on_name_clash": clash.as_str() , "parts": parts } ),
		);
	}
	Ok( CopyUserDataOut {
		dry_run: reply.dry_run,
		not_copied: reply
			.not_copied
			.into_iter()
			.map( |part| UserDataNotCopied { name: part.name , reason: part.reason } )
			.collect(),
		parts: reply
			.parts
			.into_iter()
			.map( |part| UserDataPart {
				clashes: part.clashes,
				copied: part.copied,
				merged: part.merged,
				name: part.name,
				skipped: part.skipped,
			} )
			.collect(),
	} )
}
