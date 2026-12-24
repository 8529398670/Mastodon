use macros::{ route , schema };

use super::paging::{ Page , SortKey , contains , sort_rows };
use super::sign_in::whole;
use super::types::*;
use crate::db::Tx;
use crate::errors::Result;
use crate::errors::{ conflict , not_found };
use crate::http::Ctx;
use crate::models::Role;
use crate::models::invite_links::{ self as model , NewInviteLink };
use crate::models::users;
use crate::time::Time;

use crate::logs::Kind;

use serde_json::json;

use crate::models::webhooks::{ self , event };

/// A link as the API shows it (AUTH-31). It counts as live only while its
/// maker is still an enabled admin (AUTH-38).
fn row_of( tx: &Tx , link: &model::InviteLink ) -> crate::errors::Result<InviteLink> {
	Ok( InviteLink {
		created_by: link.created_by,
		created_by_name: users::get( tx , link.created_by )?.map( |maker| maker.display_name ),
		expires_at: link.expires_at.unwrap_or_else( Time::now ),
		id: link.id.clone(),
		label: link.label.clone(),
		live: model::is_usable( tx , link )?,
		max_uses: u64::from( link.max_uses ),
		remaining: link.places_left() as u64,
		revoked: link.revoked_at.is_some(),
		role: link.joining_role(),
		used: link.accounts.len() as u64,
	} )
}

/// Answers an invite link change: the model call and the row it leaves.
fn changed(
	c: &Ctx,
	change: impl FnOnce( &Tx , &crate::models::By ) -> crate::errors::Result<model::InviteLink>,
) -> Result<( model::InviteLink , InviteLink )> {
	let by = c.actor()?.by();
	c.store()?.write( |tx| {
		let link = change( tx , &by )?;
		let row = row_of( tx , &link )?;
		Ok( ( link , row ) )
	} )
}

#[schema]
pub struct ListInviteLinksIn {
	#[field( flatten )]
	pub page: Page,
	/// Keep links whose label or maker contains this, in any case.
	#[field( query )]
	pub q: Option<String>,
	/// Field to sort the whole list by. Rows without it go last.
	#[field( query , one_of = [ "label" , "used" , "expires_at" ] )]
	pub sort: Option<String>,
	/// Default asc.
	#[field( query , one_of = [ "asc" , "desc" ] , error = "dir must be asc or desc" )]
	pub dir: Option<String>,
}

#[schema]
pub struct ListInviteLinksOut {
	pub invite_links: Vec<InviteLink>,
	/// Offset of the next page, or null on the last one.
	pub next: Option<u64>,
	pub total: u64,
}

/// Group invite links, a page at a time: label, places used and left, expiry, and whether each
/// still works. The links themselves are never shown again after creation. next is the offset of
/// the following page, or null on the last one.
#[route(
	"GET /api/admin/invite-links",
	summary = "List invite links",
	tag = "Invite links",
	role = ADMIN,
	feature = "invite_links",
	mcp = "admin_list_invite_links",
)]
fn list_invite_links( c: &Ctx , input: ListInviteLinksIn ) -> Result<ListInviteLinksOut> {
	let mut rows = c.store()?.read( |tx| {
		let mut rows = Vec::new();
		for link in model::list( tx )? {
			let row = row_of( tx , &link )?;
			let maker = row.created_by_name.clone().unwrap_or_default();
			if contains( input.q.as_deref() , &[ row.label.as_str() , maker.as_str() ] ) {
				rows.push( row );
			}
		}
		Ok( rows )
	} )?;
	let key = |row: &InviteLink| match input.sort.as_deref() {
		Some( "label" ) => SortKey::text( &row.label ),
		Some( "used" ) => SortKey::Number( row.used as f64 ),
		Some( "expires_at" ) => SortKey::time( Some( row.expires_at ) ),
		_ => SortKey::Missing,
	};
	if input.sort.is_some() {
		sort_rows( &mut rows , input.dir.as_deref() , key );
	}
	let cut = input.page.cut( rows );
	Ok( ListInviteLinksOut { invite_links: cut.rows , next: cut.next , total: cut.total } )
}

#[schema]
pub struct CreateInviteLinkIn {
	#[field(
		minimum = 1,
		maximum = 365,
		error = "label must be 1-80 characters, uses 1-1000, days 1-365"
	)]
	pub days: u64,
	#[field(
		min_length = 1,
		max_length = 80,
		error = "label must be 1-80 characters, uses 1-1000, days 1-365"
	)]
	pub label: String,
	#[field(
		minimum = 1,
		maximum = 1000,
		error = "label must be 1-80 characters, uses 1-1000, days 1-365"
	)]
	pub max_uses: u64,
	/// The role each person who joins gets: user, or viewer (reads only).
	#[field( default = "user" , one_of = [ "user" , "viewer" ] , error = "role must be user or viewer" )]
	pub role: Role,
}

#[schema]
pub struct CreateInviteLinkOut {
	pub created_by: u64,
	#[field( omit )]
	pub created_by_name: Option<String>,
	pub expires_at: Time,
	pub id: String,
	/// The link to hand out, shown in this response only. A credential: treat it like a password.
	pub join_path: String,
	pub label: String,
	pub live: bool,
	pub max_uses: u64,
	pub remaining: u64,
	pub revoked: bool,
	/// The role each person who joins gets.
	#[field( one_of = [ "user" , "viewer" ] )]
	pub role: Role,
	pub used: u64,
}

/// One link for a group: each person who opens it joins as a new account with role (user, the
/// default, or viewer), up to max_uses people, for days days.
#[route(
	"POST /api/admin/invite-links",
	summary = "Create an invite link",
	tag = "Invite links",
	role = ADMIN,
	feature = "invite_links",
	status = 201,
	mcp = "admin_create_invite_link",
	call = with_join_url,
	mcp_note = "Answers with join_url (shown only now) and the link's details. Revoking or deleting this API key switches the link off.",
)]
fn create_invite_link( c: &Ctx , input: CreateInviteLinkIn ) -> Result<CreateInviteLinkOut> {
	// An instance whose owner switched invite links off has none to make (INST-32).
	if c.overrides().invite_links_off {
		return Err( not_found( "not found" ).into() );
	}
	let by = c.actor()?.by();
	let scope = c.scope()?;
	let new = NewInviteLink {
		label: input.label,
		places: i64::try_from( input.max_uses ).unwrap_or( i64::MAX ),
		days: i64::try_from( input.days ).unwrap_or( i64::MAX ),
		role: Some( input.role ),
	};
	let ( made , row ) = scope.store.write( |tx| {
		let made = model::create( tx , &by , new )?;
		webhooks::emit(
			tx,
			&by,
			event::INVITE_LINK_CREATED,
			json!( { "link_id": made.link.id , "label": made.link.label } ),
		);
		let row = row_of( tx , &made.link )?;
		Ok( ( made , row ) )
	} )?;
	c.audit(
		Kind::Admin,
		"invite link created",
		json!( { "link_id": made.link.id , "label": made.link.label , "max_uses": made.link.max_uses , "role": made.link.joining_role() } ),
	);
	Ok( CreateInviteLinkOut {
		created_by: row.created_by,
		created_by_name: row.created_by_name,
		expires_at: row.expires_at,
		id: row.id,
		join_path: format!( "/join/{}" , whole( &scope , &made.credential ) ),
		label: row.label,
		live: row.live,
		max_uses: row.max_uses,
		remaining: row.remaining,
		revoked: row.revoked,
		role: row.role,
		used: row.used,
	} )
}

#[schema]
pub struct DeleteInviteLinkIn {
	/// The link's id, from GET /api/admin/invite-links (admin_list_invite_links over MCP).
	#[field( path )]
	pub link_id: String,
}

#[schema]
pub struct DeleteInviteLinkOut {
	pub ok: bool,
}

/// Take an invite link off the list and stop it working. The accounts it made stay.
#[route(
	"POST /api/admin/invite-links/{link_id}/delete",
	summary = "Delete an invite link",
	tag = "Invite links",
	role = ADMIN,
	feature = "invite_links",
	bulk,
	mcp = "admin_delete_invite_link",
	mcp_note = "admin_restore_invite_link undoes it for a few minutes.",
	destructive,
)]
fn delete_invite_link( c: &Ctx , input: DeleteInviteLinkIn ) -> Result<DeleteInviteLinkOut> {
	changed( c , |tx , by| model::delete( tx , by , &input.link_id ) )?;
	c.audit( Kind::Admin , "invite link deleted" , json!( { "link_id": input.link_id } ) );
	Ok( DeleteInviteLinkOut { ok: true } )
}

#[schema]
pub struct SetInviteLinkLimitsIn {
	/// The link's id, from GET /api/admin/invite-links (admin_list_invite_links over MCP).
	#[field( path )]
	pub link_id: String,
	/// Counted from now. Leave out to keep the expiry.
	#[field(
		omit,
		nullable,
		minimum = 1,
		maximum = 365,
		error = "uses must be 1-1000 and days 1-365"
	)]
	pub days: Option<u64>,
	/// Not fewer than have joined.
	#[field( minimum = 1 , maximum = 1000 , error = "uses must be 1-1000 and days 1-365" )]
	pub max_uses: u64,
}

/// Set how many people the link may take in (never fewer than have joined) and, when days is given,
/// a new expiry counted from now. The link then counts as this key's: revoking the key switches it
/// off.
#[route(
	"POST /api/admin/invite-links/{link_id}/limits",
	summary = "Change an invite link's places and expiry",
	tag = "Invite links",
	role = ADMIN,
	feature = "invite_links",
	mcp = "admin_set_invite_link_limits",
)]
fn set_invite_link_limits( c: &Ctx , input: SetInviteLinkLimitsIn ) -> Result<InviteLink> {
	let places = i64::try_from( input.max_uses ).ok();
	let days = input.days.map( |days| i64::try_from( days ).unwrap_or( i64::MAX ) );
	let ( _ , row ) = changed( c , |tx , by| model::set_limits( tx , by , &input.link_id , places , days ) )?;
	c.audit(
		Kind::Admin,
		"invite link limits changed",
		json!( { "link_id": input.link_id , "max_uses": input.max_uses , "days": input.days } ),
	);
	Ok( row )
}

#[schema]
pub struct RenameInviteLinkIn {
	/// The link's id, from GET /api/admin/invite-links (admin_list_invite_links over MCP).
	#[field( path )]
	pub link_id: String,
	/// The label you think it has. Answers 409 if it has another.
	#[field( omit , nullable )]
	pub expect: Option<String>,
	/// 1-80 characters.
	#[field( min_length = 1 , max_length = 80 , error = "label must be 1-80 characters" )]
	pub label: String,
}

#[schema]
pub struct RenameInviteLinkOut {
	pub label: String,
	pub ok: bool,
}

/// Change the label people see on an invite link's join page (1-80 characters). expect, when given,
/// is the label you think it has now.
#[route(
	"POST /api/admin/invite-links/{link_id}/rename",
	summary = "Rename an invite link",
	tag = "Invite links",
	role = ADMIN,
	feature = "invite_links",
	errors = [ 409 ],
	mcp = "admin_rename_invite_link",
)]
fn rename_invite_link( c: &Ctx , input: RenameInviteLinkIn ) -> Result<RenameInviteLinkOut> {
	let ( link , _ ) = changed( c , |tx , by| {
		if let Some( expect ) = &input.expect
			&& let Some( current ) = model::get( tx , &input.link_id )?
			&& current.label != expect.trim()
		{
			return Err( conflict( "the label was changed somewhere else in the meantime" )
				.with( "label" , current.label )
				.into() );
		}
		model::rename( tx , by , &input.link_id , &input.label )
	} )?;
	c.audit(
		Kind::Admin,
		"invite link renamed",
		json!( { "link_id": input.link_id , "label": link.label } ),
	);
	Ok( RenameInviteLinkOut { label: link.label , ok: true } )
}

#[schema]
pub struct RestoreInviteLinkIn {
	/// The link's id, from GET /api/admin/invite-links (admin_list_invite_links over MCP).
	#[field( path )]
	pub link_id: String,
}

/// Bring back an invite link deleted in the last few minutes, working as before. The link then
/// counts as this key's: revoking the key switches it off.
#[route(
	"POST /api/admin/invite-links/{link_id}/restore",
	summary = "Undo deleting an invite link",
	tag = "Invite links",
	role = ADMIN,
	feature = "invite_links",
	errors = [ 409 ],
	bulk,
	mcp = "admin_restore_invite_link",
)]
fn restore_invite_link( c: &Ctx , input: RestoreInviteLinkIn ) -> Result<InviteLink> {
	let ( _ , row ) = changed( c , |tx , by| model::restore( tx , by , &input.link_id ) )?;
	c.audit( Kind::Admin , "invite link restored" , json!( { "link_id": input.link_id } ) );
	Ok( row )
}

#[schema]
pub struct RevokeInviteLinkIn {
	/// The link's id, from GET /api/admin/invite-links (admin_list_invite_links over MCP).
	#[field( path )]
	pub link_id: String,
}

#[schema]
pub struct RevokeInviteLinkOut {
	pub ok: bool,
}

/// Stop an invite link from letting anyone else join or sign in through it. Accounts it already
/// made keep working. Cannot be switched back on.
#[route(
	"POST /api/admin/invite-links/{link_id}/revoke",
	summary = "Switch off an invite link",
	tag = "Invite links",
	role = ADMIN,
	feature = "invite_links",
	bulk,
	mcp = "admin_revoke_invite_link",
	destructive,
)]
fn revoke_invite_link( c: &Ctx , input: RevokeInviteLinkIn ) -> Result<RevokeInviteLinkOut> {
	let by = c.actor()?.by();
	c.store()?.write( |tx| {
		model::revoke( tx , &by , &input.link_id )?;
		webhooks::emit( tx , &by , event::INVITE_LINK_REVOKED , json!( { "link_id": input.link_id } ) );
		Ok( () )
	} )?;
	c.audit( Kind::Admin , "invite link revoked" , json!( { "link_id": input.link_id } ) );
	Ok( RevokeInviteLinkOut { ok: true } )
}

#[schema]
pub struct SwitchOnInviteLinkIn {
	/// The link's id, from GET /api/admin/invite-links (admin_list_invite_links over MCP).
	#[field( path )]
	pub link_id: String,
}

#[route(
	"POST /api/admin/invite-links/{link_id}/switch-on",
	summary = "Switch an invite link back on",
	tag = "Invite links",
	role = ADMIN,
	feature = "invite_links",
	bulk,
	mcp = "admin_switch_on_invite_link",
	mcp_description = "Undo admin_revoke_invite_link: anyone still holding the link can use it again. The link then counts as this key's: revoking the key switches it off.",
)]
fn switch_on_invite_link( c: &Ctx , input: SwitchOnInviteLinkIn ) -> Result<InviteLink> {
	let ( _ , row ) = changed( c , |tx , by| model::switch_on( tx , by , &input.link_id ) )?;
	c.audit( Kind::Admin , "invite link switched back on" , json!( { "link_id": input.link_id } ) );
	Ok( row )
}

/// The tool answers with the whole address beside the path.
fn with_join_url( c: &Ctx , input: CreateInviteLinkIn ) -> Result<serde_json::Value> {
	crate::mcp::with_address( c , create_invite_link( c , input )? , "join_path" , "join_url" )
}
