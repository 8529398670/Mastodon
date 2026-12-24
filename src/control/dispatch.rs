//! The operations of CLI-20 as routes: which request is which call on a
//! [`Backend`], and what a refusal looks like on the wire. Pure: it takes a
//! parsed request and answers, so the server's loop and the tests share it.

use serde::Deserialize;
use serde::de::DeserializeOwned;

use serde::Serialize;

use super::http::{ Reply , Request };
use crate::errors::as_refusal;
use crate::manage::backend::{ Backend , LinkAsk };
use crate::manage::backend::{ BackupAsk , ImportAsk , OpenPostsAsk , RestoreInstanceAsk };

#[derive( Debug , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct Empty {}

/// `POST /v1/users`.
#[derive( Debug , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct NewUserBody {
	pub display_name: String,
	pub role: String,
	pub max_uses: Option<i64>,
	pub expires_in_minutes: Option<i64>,
}

/// `POST /v1/users/{id}/disabled`.
#[derive( Debug , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct DisabledBody {
	pub disabled: bool,
}

/// `POST /v1/instances/address`.
#[derive( Debug , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct AddressBody {
	pub address: String,
}

/// `POST /v1/owner`.
#[derive( Debug , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct OwnerBody {
	pub user_id: u64,
}

/// `POST /v1/api-keys`.
#[derive( Debug , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct NewKeyBody {
	pub user_id: u64,
	pub name: String,
	pub role: String,
	pub days: Option<i64>,
}

/// `POST /v1/portal-connect`.
#[derive( Debug , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct PortalBody {
	pub name: String,
	pub days: i64,
}

/// `POST /v1/invite-links`.
#[derive( Debug , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct InviteBody {
	pub user_id: u64,
	pub label: String,
	pub uses: i64,
	pub days: i64,
}

/// What a request asks for.
#[derive( Debug , PartialEq , Eq )]
enum Op<'a> {
	Health,
	Instances,
	Address,
	Users,
	NewUser,
	Login( u64 ),
	Disabled( u64 ),
	RevokeAccess( u64 ),
	ResetTwoFactor( u64 ),
	DeleteUser( u64 ),
	Owner,
	Keys,
	NewKey,
	Portal,
	RevokeKey( &'a str ),
	DeleteKey( &'a str ),
	NewInvite,
	ImportPosts,
	OpenPosts,
	Backup,
	RestoreInstance,
}

/// The call a path and method name, or the refusal for a path that is
/// nothing, or a method it does not take.
fn route<'a>( method: &str , segments: &[ &'a str ] ) -> Result<Op<'a> , Reply> {
	let ( op , takes ) = match segments {
		[ "v1" , "health" ] => ( Op::Health , "GET" ),
		[ "v1" , "instances" ] => ( Op::Instances , "GET" ),
		[ "v1" , "instances" , "address" ] => ( Op::Address , "POST" ),
		[ "v1" , "users" ] if method == "GET" => ( Op::Users , "GET" ),
		[ "v1" , "users" ] => ( Op::NewUser , "POST" ),
		[ "v1" , "users" , id , action ] => {
			let id = id
				.parse::<u64>()
				.ok()
				.filter( |id| *id > 0 )
				.ok_or_else( || Reply::error( 400 , "user id must be a positive integer" ) )?;
			let op = match *action {
				"login-token" => Op::Login( id ),
				"disabled" => Op::Disabled( id ),
				"revoke-access" => Op::RevokeAccess( id ),
				"reset-two-factor" => Op::ResetTwoFactor( id ),
				"delete" => Op::DeleteUser( id ),
				_ => return Err( unknown() ),
			};
			( op , "POST" )
		}
		[ "v1" , "owner" ] => ( Op::Owner , "POST" ),
		[ "v1" , "api-keys" ] if method == "GET" => ( Op::Keys , "GET" ),
		[ "v1" , "api-keys" ] => ( Op::NewKey , "POST" ),
		[ "v1" , "portal-connect" ] => ( Op::Portal , "POST" ),
		[ "v1" , "api-keys" , id , "revoke" ] => ( Op::RevokeKey( id ) , "POST" ),
		[ "v1" , "api-keys" , id , "delete" ] => ( Op::DeleteKey( id ) , "POST" ),
		[ "v1" , "invite-links" ] => ( Op::NewInvite , "POST" ),
		[ "v1" , "posts" , "import" ] => ( Op::ImportPosts , "POST" ),
		[ "v1" , "posts" , "open" ] => ( Op::OpenPosts , "POST" ),
		[ "v1" , "backup" ] => ( Op::Backup , "POST" ),
		[ "v1" , "instances" , "restore" ] => ( Op::RestoreInstance , "POST" ),
		_ => return Err( unknown() ),
	};
	if method == takes { Ok( op ) } else { Err( Reply::error( 405 , "method not allowed" ) ) }
}

fn unknown() -> Reply {
	Reply::error( 404 , "no such operation" )
}

/// `{"ok": true}`, for an operation with nothing to give back.
#[derive( Serialize )]
struct Done {
	ok: bool,
}

/// Answers one request with `backend`.
pub fn dispatch( backend: &dyn Backend , request: &Request ) -> Reply {
	let segments: Vec<&str> = request.path.trim_matches( '/' ).split( '/' ).collect();
	let op = match route( &request.method , &segments ) {
		Ok( op ) => op,
		Err( reply ) => return reply,
	};
	let body = request.body.as_slice();
	match op {
		Op::Health => answer( backend.health() ),
		Op::Instances => answer( backend.instances() ),
		Op::Users => answer( backend.users() ),
		Op::NewUser => with::<NewUserBody>( body , |new| {
			let link =
				LinkAsk { max_uses: new.max_uses , expires_in_minutes: new.expires_in_minutes };
			answer( backend.create_user( &new.display_name , &new.role , link ) )
		} ),
		Op::Login( id ) => with::<LinkAsk>( body , |link| answer( backend.reissue_login( id , link ) ) ),
		Op::Disabled( id ) => {
			with::<DisabledBody>( body , |set| answer( backend.set_disabled( id , set.disabled ) ) )
		}
		Op::RevokeAccess( id ) => with::<Empty>( body , |_| answer( backend.revoke_access( id ) ) ),
		Op::ResetTwoFactor( id ) => with::<Empty>( body , |_| {
			answer( backend.reset_two_factor( id ).map( |()| Done { ok: true } ) )
		} ),
		Op::DeleteUser( id ) => with::<Empty>( body , |_| answer( backend.delete_user( id ) ) ),
		Op::Owner => with::<OwnerBody>( body , |owner| answer( backend.transfer_owner( owner.user_id ) ) ),
		Op::Keys => match user_id_of( &request.query ) {
			Ok( user_id ) => answer( backend.keys( user_id ) ),
			Err( reply ) => reply,
		},
		Op::NewKey => with::<NewKeyBody>( body , |new| {
			answer( backend.create_key( new.user_id , &new.name , &new.role , new.days ) )
		} ),
		Op::Portal => with::<PortalBody>( body , |portal| {
			answer( backend.portal_connect( &portal.name , portal.days ) )
		} ),
		Op::RevokeKey( id ) => with::<Empty>( body , |_| answer( backend.revoke_key( id ) ) ),
		Op::DeleteKey( id ) => with::<Empty>( body , |_| answer( backend.delete_key( id ) ) ),
		Op::Address => with::<AddressBody>( body , |new| answer( backend.set_address( &new.address ) ) ),
		Op::NewInvite => with::<InviteBody>( body , |new| {
			answer( backend.create_invite( new.user_id , &new.label , new.uses , new.days ) )
		} ),
		Op::ImportPosts => with::<ImportAsk>( body , |ask| answer( backend.import_posts( &ask ) ) ),
		Op::OpenPosts => with::<OpenPostsAsk>( body , |ask| answer( backend.open_posts( &ask ) ) ),
		Op::Backup => with::<BackupAsk>( body , |ask| answer( backend.backup( &ask ) ) ),
		Op::RestoreInstance => {
			with::<RestoreInstanceAsk>( body , |ask| answer( backend.restore_instance( &ask ) ) )
		}
	}
}

/// The body as `T`; an empty one reads as `{}` so an operation with only
/// optional fields can be sent bare. Unknown fields are refused (CLI-20).
fn with<T: DeserializeOwned>( body: &[ u8 ] , run: impl FnOnce( T ) -> Reply ) -> Reply {
	let text: &[ u8 ] = if body.iter().all( u8::is_ascii_whitespace ) { b"{}" } else { body };
	match serde_json::from_slice::<T>( text ) {
		Ok( parsed ) => run( parsed ),
		Err( err ) => Reply::error( 400 , &format!( "malformed request body: {err}" ) ),
	}
}

/// `user_id=3` in the query, or none.
fn user_id_of( query: &str ) -> Result<Option<u64> , Reply> {
	let mut found = None;
	for pair in query.split( '&' ).filter( |pair| !pair.is_empty() ) {
		match pair.split_once( '=' ) {
			Some( ( "user_id" , value ) ) => {
				let id = value.parse::<u64>().ok().filter( |id| *id > 0 );
				found = Some(
					id.ok_or_else( || Reply::error( 400 , "user id must be a positive integer" ) )?,
				);
			}
			_ => return Err( Reply::error( 400 , "unknown query parameter" ) ),
		}
	}
	Ok( found )
}

/// 200 and the value, or the status the refusal carries, else 500 with the
/// reason: a caller on this machine may read it (the console has it anyway).
fn answer<T: Serialize>( result: crate::errors::Result<T> ) -> Reply {
	match result {
		Ok( value ) => Reply::json( 200 , &value ),
		Err( err ) => match as_refusal( &err ) {
			Some( refusal ) => Reply::error( refusal.status , &refusal.message ),
			None => Reply::error( 500 , &format!( "{err:#}" ) ),
		},
	}
}
