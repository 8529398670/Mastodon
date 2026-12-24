use macros::{ route , schema };
use serde_json::json;

use super::types::*;
use crate::errors::Result;
use crate::http::Ctx;
use crate::instances::{ self , MoveRequest };
use crate::logs::Kind;
use crate::models::user_data::ImportedPart;
use crate::security::guards;

#[schema]
pub struct MoveAccountIn {
	/// The instance's id.
	#[field( path , pattern = r"^[A-Za-z0-9_-]{12}$" )]
	pub iid: String,
	/// The account to move, in instance iid.
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// true runs the whole move and keeps nothing: nothing is created, imported or deleted.
	#[field( omit )]
	pub dry_run: Option<bool>,
	/// An account of to_iid to merge into. Left out, the move creates one with the source's display
	/// name, role, expiry and username.
	#[field( omit )]
	pub into_user_id: Option<u64>,
	/// true leaves the source account where it is; by default it is deleted once the move has
	/// committed.
	#[field( omit )]
	pub keep_source: Option<bool>,
	/// A record whose name the receiving account already has: suffix (the default), merge or skip,
	/// as the import's.
	#[field( omit )]
	pub on_name_clash: Option<String>,
	/// The instance it moves to, another of this container's.
	pub to_iid: String,
}

#[schema]
pub struct MoveAccountOut {
	/// true when the move made the receiving account (or would have, on a dry run).
	pub created: bool,
	pub dry_run: bool,
	/// The kinds of record that did not move, and why.
	pub not_transferred: Vec<UserDataNotCopied>,
	/// What each part imported, in the order the app registered them.
	pub parts: Vec<TransferPart>,
	/// false with keep_source, on a dry run, or when the delete after the move failed: then the
	/// account is in both instances until it is deleted.
	pub source_deleted: bool,
	/// The receiving account in to_iid; 0 on a dry run that would have created one.
	pub user_id: u64,
}

/// Moves one account of instance iid, with everything it made, into instance to_iid of this
/// container, in one step: the export and import of an account's data, inside the server, with no
/// size cap. Records get new ids, names clash by on_name_clash, files are sealed again under the
/// target's keys. Without into_user_id the move creates the receiving account; unless keep_source,
/// the source account is deleted once the move has committed. 404 for an instance or account that
/// is not there; 400 when to_iid is iid; 503 instance_offline, 410 instance_purged or 409 for an
/// archived instance; 409 owner_seat for an owner seat, 409 for a service account, 409
/// instance_full past the target's max_accounts, 409 for a username the target already has; 413
/// instance_quota past its storage. For the owner's session in control, or a service account's
/// admin key in control (ProjectPortal's).
#[route(
	"POST /api/owner/instances/{iid}/users/{user_id}/move",
	summary = "Move an account to another instance",
	tag = "Instances",
	role = ADMIN,
	errors = [ 404 , 409 , 410 , 413 ],
	guards = [ guards::owner_or_control_key ],
	mcp_http = "For ProjectPortal's control key, which calls the HTTP API; an MCP connection works inside one instance.",
)]
fn move_account( c: &Ctx , input: MoveAccountIn ) -> Result<MoveAccountOut> {
	let request = MoveRequest {
		iid: input.iid.clone(),
		user_id: input.user_id,
		to_iid: input.to_iid.clone(),
		into_user_id: input.into_user_id,
		keep_source: input.keep_source.unwrap_or( false ),
		dry_run: input.dry_run.unwrap_or( false ),
		on_name_clash: input.on_name_clash.clone(),
	};
	let moved = instances::move_account( &c.app , &request )?;
	if !moved.dry_run {
		let detail = json!( {
			"from": input.iid , "to": input.to_iid,
			"from_user_id": input.user_id , "to_user_id": moved.user_id,
			"created": moved.created , "source_deleted": moved.source_deleted,
		} );
		c.audit( Kind::Admin , "account moved" , detail.clone() );
		let by_name = |scope: &str , message: &str , kind: Kind , detail: serde_json::Value| {
			if let Ok( Some( scope ) ) = c.app.instances.enter( scope ) {
				let entry = crate::logs::Entry::new( kind , crate::logs::Level::Info , message )
					.with_request_id( &c.id )
					.with_actor( c.log_actor() )
					.with_origin( c.ip.to_string() , c.user_agent() )
					.with_detail( detail );
				c.app.log( &scope , entry );
			}
		};
		by_name(
			&input.iid,
			"user data exported",
			Kind::Admin,
			json!( { "user_id": input.user_id , "moved": true } ),
		);
		by_name(
			&input.to_iid,
			"user data imported",
			Kind::Admin,
			json!( { "user_id": moved.user_id , "moved": true } ),
		);
		if moved.source_deleted {
			by_name(
				&input.iid,
				"user deleted",
				Kind::Admin,
				json!( { "user_id": input.user_id , "moved": true } ),
			);
		}
	}
	Ok( MoveAccountOut {
		created: moved.created,
		dry_run: moved.dry_run,
		not_transferred: moved
			.not_transferred
			.into_iter()
			.map( |row| UserDataNotCopied { name: row.name , reason: row.reason } )
			.collect(),
		parts: moved.parts.into_iter().map( part_wire ).collect(),
		source_deleted: moved.source_deleted,
		user_id: moved.user_id,
	} )
}

fn part_wire( part: ImportedPart ) -> TransferPart {
	TransferPart {
		clashes: part.clashes,
		imported: part.imported,
		merged: part.merged,
		name: part.name,
		skipped: part.skipped,
	}
}
