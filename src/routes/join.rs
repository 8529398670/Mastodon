use macros::{ route , schema };

use super::admin::account_room;
use super::sign_in::{ audit_as , finish , guesses };
use super::types::*;
use crate::errors::Result;
use crate::errors::{ invalid , not_found };
use crate::http::Ctx;
use crate::instances::Scope;
use crate::models::invite_links as model;
use crate::models::{ By , credentials , users };
use crate::security;
use serde_json::json;
use std::sync::Arc;

use crate::models::webhooks::{ self , event };

/// The instance an invite link is for. A link of an instance whose owner
/// switched invite links off answers like a bad one (INST-32).
fn open<'a>( c: &Ctx , whole: &'a str ) -> Result<( Arc<Scope> , &'a str )> {
	let gone = || not_found( "invite_link_invalid" );
	let ( scope , credential ) = security::open_scope( &c.app , whole )?.ok_or_else( gone )?;
	if scope.instance.auth_overrides.invite_links_off {
		return Err( gone().into() );
	}
	Ok( ( c.bind( scope ) , credential ) )
}

/// The id of the link a credential names, for the log.
fn link_id( credential: &str ) -> String {
	credentials::parse( credential ).map( |parts| parts.id.to_string() ).unwrap_or_default()
}

fn joined( user: &crate::models::User , challenge: Option<String> ) -> Joined {
	match challenge {
		Some( challenge ) => Joined::NeedsCode( NeedsCode { challenge , two_factor: true } ),
		None => Joined::Done( JoinedDone { display_name: user.display_name.clone() , ok: true } ),
	}
}

fn typed_name( name: Option<String> ) -> Result<String> {
	let name = name.unwrap_or_default().trim().to_string();
	if name.is_empty() || name.chars().count() > users::NAME_MAX_CHARS {
		return Err( invalid( "display name must be 1-80 characters" ).into() );
	}
	Ok( name )
}

#[schema]
pub struct JoinClaimIn {
	pub credential: String,
	#[field( omit )]
	pub display_name: Option<String>,
	#[field( omit )]
	pub pin: Option<String>,
	#[field( omit )]
	pub user_id: Option<u64>,
}

#[route(
	"POST /api/join/claim",
	summary = "Sign in as an existing account",
	tag = "Invite links",
	access = PUBLIC,
	feature = "invite_links",
)]
fn join_claim( c: &Ctx , input: JoinClaimIn ) -> Result<Joined> {
	let ( scope , credential ) = open( c , &input.credential )?;
	let policy = security::policy( &c.config() );
	let guard = guesses( &scope.id );
	let user_id = input.user_id.unwrap_or( 0 );
	let ( user , entered ) = match model::claim(
		&scope.store,
		&policy,
		&guard.pin,
		credential,
		user_id,
		input.pin.as_deref(),
		None,
	) {
		Ok( done ) => done,
		Err( err ) => {
			if crate::errors::as_refusal( &err ).is_some_and( |r| r.message == "pin_wrong" ) {
				audit_as(
					c,
					&scope,
					None,
					true,
					"wrong pin on an invite link",
					json!( { "link_id": link_id( credential ) , "user_id": user_id } ),
				);
			}
			return Err( err );
		}
	};
	let ( message , _ ) = super::sign_in::how(
		&scope,
		&entered,
		"signed back in through an invite link",
		"invite link accepted, waiting for a code",
	);
	audit_as( c , &scope , Some( &user ) , false , &message , json!( { "link_id": link_id( credential ) } ) );
	Ok( joined( &user , finish( c , &scope , &entered )? ) )
}

#[schema]
pub struct JoinCreateIn {
	pub credential: String,
	#[field( omit )]
	pub display_name: Option<String>,
	#[field( omit )]
	pub pin: Option<String>,
	#[field( omit )]
	pub user_id: Option<u64>,
}

#[route(
	"POST /api/join/create",
	summary = "Join as a new account",
	tag = "Invite links",
	access = PUBLIC,
	feature = "invite_links",
	status = 201,
	errors = [ 409 ],
)]
fn join_create( c: &Ctx , input: JoinCreateIn ) -> Result<Joined> {
	let ( scope , credential ) = open( c , &input.credential )?;
	let name = typed_name( input.display_name )?;
	let policy = security::policy( &c.config() );
	let config = c.config();
	let ( user , entered ) = scope.store.write( |tx| {
		// The instance's account limit counts the people who join too (INST-32).
		account_room( tx , &scope , &config )?;
		let ( user , entered ) = model::create_account( tx , &policy , credential , &name , None )?;
		let by = By::Account { id: user.id , key: String::new() };
		webhooks::emit( tx , &by , event::USER_CREATED , json!( { "user_id": user.id , "display_name": user.display_name , "role": user.role , "invite_link_id": link_id( credential ) } ) );
		Ok( ( user , entered ) )
	} )?;
	audit_as(
		c,
		&scope,
		Some( &user ),
		false,
		"joined through an invite link",
		json!( { "link_id": link_id( credential ) } ),
	);
	Ok( joined( &user , finish( c , &scope , &entered )? ) )
}

#[schema]
pub struct JoinInfoIn {
	pub credential: String,
	#[field( omit )]
	pub display_name: Option<String>,
	#[field( omit )]
	pub pin: Option<String>,
	#[field( omit )]
	pub user_id: Option<u64>,
}

#[schema]
pub struct JoinInfoOut {
	pub label: String,
	pub remaining: u64,
}

#[route(
	"POST /api/join/info",
	summary = "What an invite link is",
	tag = "Invite links",
	access = PUBLIC,
	feature = "invite_links",
)]
fn join_info( c: &Ctx , input: JoinInfoIn ) -> Result<JoinInfoOut> {
	let ( scope , credential ) = open( c , &input.credential )?;
	let link = scope.store.read( |tx| model::find_usable( tx , credential ) )?;
	Ok( JoinInfoOut { label: link.label.clone() , remaining: link.places_left() as u64 } )
}

#[schema]
pub struct JoinMatchIn {
	pub credential: String,
	#[field( omit )]
	pub display_name: Option<String>,
	#[field( omit )]
	pub pin: Option<String>,
	#[field( omit )]
	pub user_id: Option<u64>,
}

#[schema]
pub struct JoinMatchOutMatche {
	pub display_name: String,
	pub has_pin: bool,
	pub id: u64,
}

#[schema]
pub struct JoinMatchOut {
	pub can_create: bool,
	pub matches: Vec<JoinMatchOutMatche>,
}

#[route(
	"POST /api/join/match",
	summary = "Accounts matching a name",
	tag = "Invite links",
	access = PUBLIC,
	feature = "invite_links",
)]
fn join_match( c: &Ctx , input: JoinMatchIn ) -> Result<JoinMatchOut> {
	let ( scope , credential ) = open( c , &input.credential )?;
	let typed = typed_name( input.display_name )?;
	let ( link , found ) = scope.store.read( |tx| {
		let link = model::find_usable( tx , credential )?;
		Ok( ( link , model::match_names( tx , credential , &typed )? ) )
	} )?;
	let matches = found
		.into_iter()
		.map( |each| JoinMatchOutMatche {
			display_name: each.user.display_name,
			has_pin: !each.user.pin_hash.is_empty(),
			id: each.user.id,
		} )
		.collect();
	Ok( JoinMatchOut { can_create: link.places_left() > 0 , matches } )
}
