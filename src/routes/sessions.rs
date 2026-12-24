use macros::{ route , schema };

use super::paging::Page;
use super::types::*;
use crate::errors::Result;
use crate::errors::{ conflict , invalid };
use crate::http::Ctx;
use crate::models::{ owner , sessions };
use crate::time::Time;

use crate::logs::{ IpNames , Kind };
use serde_json::json;

/// One row of a device list. `ip` is left out where the reader may not see
/// addresses (AUTH-13).
fn row_of( session: &crate::models::Session , current: Option<&str> , show_ip: bool ) -> Session {
	Session {
		created_at: session.created_at.unwrap_or_else( Time::now ),
		current: current == Some( session.id.as_str() ),
		expires_at: session.expires_at.unwrap_or_else( Time::now ),
		id: session.id.clone(),
		ip: Some( session.ip.clone() ).filter( |ip| show_ip && !ip.is_empty() ),
		ip_name: None,
		label: Some( session.label.clone() ).filter( |label| !label.is_empty() ),
		last_seen_at: session.last_seen_at,
		user_agent: Some( session.user_agent.clone() ).filter( |agent| !agent.is_empty() ),
	}
}

/// Adds what the owner calls each address (LOG-19): the owner's own notes,
/// shown to the owner only.
fn name_addresses(
	tx: &crate::db::Tx,
	reader: &crate::models::User,
	rows: &mut [ Session ],
) -> crate::errors::Result<()> {
	if !owner::is_owner( tx , reader )? {
		return Ok( () );
	}
	let notes: Vec<( String , String )> = tx
		.list::<serde_json::Value>( crate::db::IP_NAMES )?
		.iter()
		.filter_map( |row| {
			let text =
				|key: &str| row.get( key ).and_then( |value| value.as_str() ).map( str::to_string );
			Some( ( text( "target" )? , text( "name" )? ) )
		} )
		.collect();
	let names = IpNames::new( &notes );
	for row in rows {
		row.ip_name = row.ip.as_deref().and_then( |ip| names.name_of( ip ) ).map( str::to_string );
	}
	Ok( () )
}

#[schema]
pub struct ListMySessionsIn {
	#[field( flatten )]
	pub page: Page,
}

#[schema]
pub struct ListMySessionsOut {
	/// Offset of the next page, or null on the last one.
	pub next: Option<u64>,
	pub sessions: Vec<Session>,
	pub total: u64,
}

/// Where your account is signed in, a page at a time: id, when it started and was last seen, the
/// browser, and the name you gave it. Through an API key no device is current. next is the offset
/// of the following page, or null on the last one.
#[route(
	"GET /api/account/sessions",
	summary = "Your signed-in devices",
	tag = "Account",
	feature = "sessions",
	errors = [ 403 ],
	mcp = "list_my_sessions",
)]
fn list_my_sessions( c: &Ctx , input: ListMySessionsIn ) -> Result<ListMySessionsOut> {
	let ( user , current ) = {
		let actor = c.actor()?;
		( actor.user.clone() , actor.session().map( |session| session.id.clone() ) )
	};
	let rows = c.store()?.read( |tx| {
		let found = sessions::list( tx , user.id )?;
		let mut rows: Vec<Session> =
			found.iter().map( |s| row_of( s , current.as_deref() , true ) ).collect();
		name_addresses( tx , &user , &mut rows )?;
		Ok( rows )
	} )?;
	let cut = input.page.cut( rows );
	Ok( ListMySessionsOut { next: cut.next , sessions: cut.rows , total: cut.total } )
}

#[schema]
pub struct RevokeMyOtherSessionsOut {
	pub ok: bool,
	pub removed: u64,
}

#[route(
	"POST /api/account/sessions/revoke-others",
	summary = "Sign out every other device",
	tag = "Account",
	feature = "sessions",
	mcp = "revoke_my_other_sessions",
	mcp_title = "Sign out all your devices",
	mcp_description = "End every session your account has: through an API key there is no current device to keep, so every browser signs in again. API keys keep working. Answers with how many were removed.",
	destructive,
)]
fn revoke_my_other_sessions( c: &Ctx ) -> Result<RevokeMyOtherSessionsOut> {
	let ( user_id , current ) = {
		let actor = c.actor()?;
		( actor.user.id , actor.session().map( |session| session.id.clone() ) )
	};
	let removed =
		c.store()?.write( |tx| sessions::revoke_others( tx , user_id , current.as_deref() ) )?;
	c.audit( Kind::Auth , "sessions_revoked" , json!( { "removed": removed } ) );
	Ok( RevokeMyOtherSessionsOut { ok: true , removed: removed as u64 } )
}

#[schema]
pub struct LabelMySessionIn {
	/// The device's id, from GET /api/account/sessions or GET /api/admin/users/{user_id}/sessions
	/// (list_my_sessions or admin_list_user_sessions over MCP).
	#[field( path )]
	pub session_id: String,
	/// The name you think it has. Answers 409 if it has another.
	#[field( omit , nullable )]
	pub expect: Option<String>,
	/// At most 80 characters.
	#[field( max_length = 80 , error = "a device name can be at most 80 characters" )]
	pub label: String,
}

#[schema]
pub struct LabelMySessionOut {
	pub label: String,
	pub ok: bool,
}

/// Give one of your devices a name (at most 80 characters; empty clears it). expect, when given, is
/// the name you think it has now.
#[route(
	"POST /api/account/sessions/{session_id}/label",
	summary = "Name one of your devices",
	tag = "Account",
	feature = "sessions",
	errors = [ 404 , 409 ],
	mcp = "label_my_session",
)]
fn label_my_session( c: &Ctx , input: LabelMySessionIn ) -> Result<LabelMySessionOut> {
	let user_id = c.user_id()?;
	let session = c.store()?.write( |tx| {
		if let Some( expect ) = &input.expect
			&& let Some( found ) = sessions::get( tx , &input.session_id )?
			&& found.user_id == user_id
			&& found.label != expect.trim()
		{
			return Err( conflict( "the name was changed somewhere else in the meantime" )
				.with( "label" , found.label )
				.into() );
		}
		sessions::set_label( tx , user_id , &input.session_id , &input.label )
	} )?;
	c.audit( Kind::Auth , "session_labelled" , json!( {} ) );
	Ok( LabelMySessionOut { label: session.label , ok: true } )
}

#[schema]
pub struct RevokeMySessionIn {
	/// The device's id, from GET /api/account/sessions or GET /api/admin/users/{user_id}/sessions
	/// (list_my_sessions or admin_list_user_sessions over MCP).
	#[field( path )]
	pub session_id: String,
}

#[schema]
pub struct RevokeMySessionOut {
	pub ok: bool,
}

/// End one of your signed-in sessions; that browser has to sign in again.
#[route(
	"POST /api/account/sessions/{session_id}/revoke",
	summary = "Sign out one of your devices",
	tag = "Account",
	feature = "sessions",
	errors = [ 404 ],
	bulk,
	mcp = "revoke_my_session",
	destructive,
)]
fn revoke_my_session( c: &Ctx , input: RevokeMySessionIn ) -> Result<RevokeMySessionOut> {
	let ( user_id , current ) = {
		let actor = c.actor()?;
		( actor.user.id , actor.session().map( |session| session.id.clone() ) )
	};
	c.store()?
		.write( |tx| sessions::revoke_own( tx , user_id , &input.session_id , current.as_deref() ) )?;
	c.audit( Kind::Auth , "session_revoked" , json!( {} ) );
	Ok( RevokeMySessionOut { ok: true } )
}

#[schema]
pub struct ListUserSessionsIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// Rows to return. Default 200.
	#[field( query , default = 200 , minimum = 1 , maximum = 1000 , error = "limit must be 1-1000" )]
	pub limit: u64,
	/// Rows to skip: the next value of the previous page.
	#[field( query , minimum = 0 , error = "offset must be 0 or more" )]
	pub offset: Option<u64>,
}

#[schema]
pub struct ListUserSessionsOut {
	/// Offset of the next page, or null on the last one.
	pub next: Option<u64>,
	pub sessions: Vec<Session>,
	pub total: u64,
}

/// Where an account is signed in: every session, with when it started and was last seen. Addresses
/// are shown to the owner and service accounts only. Nobody sees the owner's, and only the owner
/// sees another admin's.
#[route(
	"GET /api/admin/users/{user_id}/sessions",
	summary = "An account's signed-in devices",
	tag = "Admin",
	role = ADMIN,
	feature = "sessions",
	errors = [ 404 ],
	mcp = "admin_list_user_sessions",
)]
fn list_user_sessions( c: &Ctx , input: ListUserSessionsIn ) -> Result<ListUserSessionsOut> {
	let ( by , caller , current ) = {
		let actor = c.actor()?;
		( actor.by() , actor.user.clone() , actor.session().map( |session| session.id.clone() ) )
	};
	let rows = c.store()?.read( |tx| {
		// The ladder decides whose devices may be seen (AUTH-26); addresses go
		// to the owner and to service accounts only.
		owner::guard_id( tx , &by , input.user_id , owner::Act::Other )?;
		let show_ip = owner::is_owner( tx , &caller )? || caller.is_service();
		let found = sessions::list( tx , input.user_id )?;
		let mut rows: Vec<Session> =
			found.iter().map( |s| row_of( s , current.as_deref() , show_ip ) ).collect();
		name_addresses( tx , &caller , &mut rows )?;
		Ok( rows )
	} )?;
	let page = super::paging::Page { limit: input.limit , offset: input.offset };
	let cut = page.cut( rows );
	Ok( ListUserSessionsOut { next: cut.next , sessions: cut.rows , total: cut.total } )
}

#[schema]
pub struct RevokeUserSessionIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// The device's id, from GET /api/account/sessions or GET /api/admin/users/{user_id}/sessions
	/// (list_my_sessions or admin_list_user_sessions over MCP).
	#[field( path )]
	pub session_id: String,
}

#[schema]
pub struct RevokeUserSessionOut {
	pub ok: bool,
}

#[route(
	"POST /api/admin/users/{user_id}/sessions/{session_id}/revoke",
	summary = "Sign out one of an account's devices",
	tag = "Admin",
	role = ADMIN,
	feature = "sessions",
	errors = [ 404 ],
	bulk,
	mcp = "admin_revoke_user_session",
	mcp_description = "End one of an account's sessions, rather than all of them with admin_revoke_access.",
	destructive,
)]
fn revoke_user_session( c: &Ctx , input: RevokeUserSessionIn ) -> Result<RevokeUserSessionOut> {
	let ( by , current ) = {
		let actor = c.actor()?;
		( actor.by() , actor.session().map( |session| session.id.clone() ) )
	};
	if current.as_deref() == Some( input.session_id.as_str() ) {
		return Err( invalid( "use sign out for this device" ).into() );
	}
	c.store()?.write( |tx| sessions::revoke_for( tx , &by , input.user_id , &input.session_id ) )?;
	c.audit( Kind::Admin , "session revoked" , json!( { "user_id": input.user_id } ) );
	Ok( RevokeUserSessionOut { ok: true } )
}
