//! Choosing a name, once, before anything can be posted.

use macros::{ route , schema };
use serde_json::json;

use crate::errors::{ Result , not_found };
use crate::http::Ctx;
use crate::logs::Kind;
use crate::models::social::accounts;
use crate::models::users;

#[schema]
pub struct SocialProfile {
	/// The caller's account id, or empty if no name is chosen yet.
	pub id: String,
	/// The caller's name, or empty.
	pub username: String,
	/// A name that is free, for whoever has none.
	pub suggested: String,
	/// The part after the second @ in everyone's address.
	pub domain: String,
	/// Whether this server talks to others now.
	pub federates: bool,
	pub max_characters: u64,
	pub is_moderator: bool,
}

fn shown( c: &Ctx , cx: &crate::models::social::Cx ) -> Result<SocialProfile> {
	let user = users::get( cx.tx , c.user_id()? )?.ok_or_else( || not_found( "no such user" ) )?;
	let own = accounts::of_user( cx.tx , user.id )?;
	Ok( SocialProfile {
		suggested: match own {
			Some( _ ) => String::new(),
			None => accounts::suggest( cx.tx , &user.display_name )?,
		},
		id: own.as_ref().map( |own| own.id.to_string() ).unwrap_or_default(),
		username: own.map( |own| own.username ).unwrap_or_default(),
		domain: cx.env.domain.clone(),
		federates: cx.env.federates(),
		max_characters: cx.env.max_characters as u64,
		is_moderator: c.actor()?.role.is_admin(),
	} )
}

#[route(
	"GET /api/social/profile",
	summary = "Your name on this server",
	tag = "Social",
	access = SESSION_ONLY,
)]
fn get_profile( c: &Ctx ) -> Result<SocialProfile> {
	super::read( c , |cx| shown( c , cx ) )
}

#[schema]
pub struct ClaimNameIn {
	/// Letters, digits and underscores, at most 30. It cannot be changed later.
	pub username: String,
}

#[route(
	"POST /api/social/profile",
	summary = "Choose your name on this server",
	tag = "Social",
	access = SESSION_ONLY,
	errors = [ 409 ],
)]
fn claim( c: &Ctx , input: ClaimNameIn ) -> Result<SocialProfile> {
	let profile = super::write( c , |cx| {
		let user = users::get( cx.tx , c.user_id()? )?.ok_or_else( || not_found( "no such user" ) )?;
		accounts::claim( cx , &user , &input.username )?;
		shown( c , cx )
	} )?;
	c.audit( Kind::Auth , "name chosen" , json!( { "username": profile.username } ) );
	Ok( profile )
}
