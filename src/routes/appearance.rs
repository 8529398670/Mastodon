use macros::{ route , schema };

use super::types::*;
use crate::db::Tx;
use crate::errors::Result;
use crate::http::Ctx;
use crate::models::User;
use crate::models::appearance as model;
use serde::{ Serialize , de::DeserializeOwned };

use crate::logs::Kind;
use serde_json::json;

/// Carries a theme between the route's declared type and the model's: they
/// have the same schema.
fn convert<A: Serialize , B: DeserializeOwned>( from: A ) -> Result<B> {
	Ok( serde_json::from_value( serde_json::to_value( from )? )? )
}

fn convert_all<A: Serialize , B: DeserializeOwned>( from: Vec<A> ) -> Result<Vec<B>> {
	from.into_iter().map( convert ).collect()
}

/// What the account sees: its own list, else the app's defaults, else none
/// (the built-in themes), with whether the list is its own and which
/// built-in themes it has seen (PORTAL-10).
pub( super ) fn themes_seen( tx: &Tx , user: &User ) -> Result<( Option<Vec<Theme>> , bool , i64 )> {
	if model::has_own_list( user ) {
		let themes = user.themes.iter().cloned().map( convert ).collect::<Result<Vec<Theme>>>()?;
		return Ok( ( Some( themes ) , true , i64::from( user.themes_builtins ) ) );
	}
	let ( themes , builtins ) = model::defaults( tx )?;
	let themes = themes.map( convert_all ).transpose()?;
	Ok( ( themes , false , i64::from( builtins ) ) )
}

fn builtins_of( seen: Option<u64> ) -> i32 {
	i32::try_from( seen.unwrap_or( 0 ) ).unwrap_or( i32::MAX )
}

#[schema]
pub struct SetMyThemeIn {
	/// A theme's id. Empty for the first in the list.
	pub theme_id: String,
}

#[schema]
pub struct SetMyThemeOut {
	pub ok: bool,
	pub theme_id: String,
}

/// Switch to another theme from your list (or the defaults), by its id.
#[route(
	"POST /api/account/theme",
	summary = "Pick your theme",
	tag = "Account",
	feature = "appearance",
	mcp = "set_theme",
)]
fn set_my_theme( c: &Ctx , input: SetMyThemeIn ) -> Result<SetMyThemeOut> {
	let user_id = c.user_id()?;
	c.store()?.write( |tx| model::set_user_theme_id( tx , user_id , &input.theme_id ) )?;
	Ok( SetMyThemeOut { ok: true , theme_id: input.theme_id } )
}

#[schema]
pub struct SetMyThemesIn {
	/// Which built-in themes this list has seen: the highest since in Theme.builtIn
	/// (static/js/theme.js) when it was saved. Built-in themes added after that join the list the
	/// browser shows. Left out: 0, the first ones.
	#[field( omit )]
	pub builtins: Option<u64>,
	/// The theme you use.
	#[field( omit )]
	pub theme_id: Option<String>,
	/// Your whole list, 1 to 40 themes. null goes back to following the app's defaults.
	#[field( omit , nullable )]
	pub themes: Option<Vec<Theme>>,
}

#[schema]
pub struct SetMyThemesOut {
	pub ok: bool,
	pub theme_id: String,
	/// What you now see; null while the built-in themes apply.
	pub themes: Option<Vec<Theme>>,
	/// Which built-in themes that list has seen (see builtins on POST /api/account/themes).
	pub themes_builtins: i64,
	pub themes_custom: bool,
}

/// Replace your whole list of color themes (1 to 40) and pick the one you use. themes: null goes
/// back to following the app's defaults. A theme is the Theme schema in the API reference
/// (config/api.json): id, name, mode light|dark, accent, second, and optional colors as #rrggbb.
#[route(
	"POST /api/account/themes",
	summary = "Replace your own themes",
	tag = "Account",
	feature = "appearance",
	mcp = "set_themes",
	mcp_note = "whoami shows the current list.",
)]
fn set_my_themes( c: &Ctx , input: SetMyThemesIn ) -> Result<SetMyThemesOut> {
	let user_id = c.user_id()?;
	let count = input.themes.as_ref().map_or( 0 , Vec::len );
	let themes = input.themes.map( convert_all ).transpose()?;
	let builtins = builtins_of( input.builtins );
	let theme_id = input.theme_id.unwrap_or_default();
	let ( user , seen ) = c.store()?.write( |tx| {
		let user = model::set_user_themes( tx , user_id , themes , builtins , &theme_id )?;
		let seen = themes_seen( tx , &user )?;
		Ok( ( user , seen ) )
	} )?;
	let ( themes , custom , themes_builtins ) = seen;
	c.audit( Kind::Auth , "changed own themes" , json!( { "count": count , "custom": custom } ) );
	Ok( SetMyThemesOut {
		ok: true,
		theme_id: user.theme_id,
		themes,
		themes_builtins,
		themes_custom: custom,
	} )
}

#[schema]
pub struct GetThemeDefaultsOut {
	/// Which built-in themes that list has seen (see builtins on POST /api/account/themes).
	pub builtins: u64,
	/// null while the built-in themes apply.
	pub themes: Option<Vec<Theme>>,
}

/// The theme list everyone without their own list sees. themes is null while the built-in ones
/// apply.
#[route(
	"GET /api/admin/theme-defaults",
	summary = "Default themes",
	tag = "Admin",
	role = ADMIN,
	feature = "appearance",
	errors = [ 404 ],
	mcp = "admin_get_theme_defaults",
)]
fn get_theme_defaults( c: &Ctx ) -> Result<GetThemeDefaultsOut> {
	let ( themes , builtins ) = c.store()?.read( model::defaults )?;
	let themes = themes.map( convert_all ).transpose()?;
	Ok( GetThemeDefaultsOut { builtins: u64::try_from( builtins ).unwrap_or( 0 ) , themes } )
}

#[schema]
pub struct SetThemeDefaultsIn {
	/// Which built-in themes this list has seen: the highest since in Theme.builtIn
	/// (static/js/theme.js) when it was saved. Built-in themes added after that join the list the
	/// browser shows. Left out: 0, the first ones.
	#[field( omit )]
	pub builtins: Option<u64>,
	/// 1 to 40 themes. null goes back to the built-in ones.
	#[field( omit , nullable )]
	pub themes: Option<Vec<Theme>>,
}

#[schema]
pub struct SetThemeDefaultsOut {
	/// Which built-in themes that list has seen (see builtins on POST /api/account/themes).
	pub builtins: u64,
	pub ok: bool,
	pub themes: Option<Vec<Theme>>,
}

/// Replace the theme list everyone without their own list sees, 1 to 40 themes in the Theme schema
/// of the API reference. null puts the built-in themes back.
#[route(
	"POST /api/admin/theme-defaults",
	summary = "Replace the default themes",
	tag = "Admin",
	role = ADMIN,
	feature = "appearance",
	errors = [ 404 ],
	mcp = "admin_set_theme_defaults",
)]
fn set_theme_defaults( c: &Ctx , input: SetThemeDefaultsIn ) -> Result<SetThemeDefaultsOut> {
	let themes = input.themes.map( convert_all ).transpose()?;
	let builtins = builtins_of( input.builtins );
	let ( themes , builtins ) = c.store()?.write( |tx| {
		model::set_defaults( tx , themes , builtins )?;
		model::defaults( tx )
	} )?;
	let builtin_only = themes.is_none();
	let count = themes.as_ref().map_or( 0 , Vec::len );
	c.audit(
		Kind::Admin,
		"changed the default themes",
		json!( { "count": count , "built_in": builtin_only } ),
	);
	let themes = themes.map( convert_all ).transpose()?;
	Ok( SetThemeDefaultsOut { builtins: u64::try_from( builtins ).unwrap_or( 0 ) , ok: true , themes } )
}

#[schema]
pub struct SetUserThemeIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// The theme to put on the account and make its pick, in the Theme schema. One with the same id
	/// replaces it.
	pub theme: Theme,
}

#[schema]
pub struct SetUserThemeOut {
	pub ok: bool,
	/// The theme the account now uses.
	pub theme_id: String,
}

/// Put one theme (the Theme schema) on another account and make it the one it uses. It starts from
/// the list the account sees now (its own, else the defaults, else the built-in ones), replaces the
/// theme with the same id or adds it at the end (at most 40), and saves that as the account's own
/// list. Only the owner does this to an admin, and nobody to the owner.
#[route(
	"POST /api/admin/users/{user_id}/theme",
	summary = "Give an account a theme",
	tag = "Admin",
	role = ADMIN,
	feature = "appearance",
	errors = [ 404 ],
	mcp = "admin_set_user_theme",
)]
fn set_user_theme( c: &Ctx , input: SetUserThemeIn ) -> Result<SetUserThemeOut> {
	let by = c.actor()?.by();
	let theme = convert( input.theme )?;
	let theme_id =
		c.store()?.write( |tx| model::set_user_theme_as( tx , &by , input.user_id , theme ) )?;
	c.audit(
		Kind::Admin,
		"gave an account a theme",
		json!( { "user_id": input.user_id , "theme_id": theme_id } ),
	);
	Ok( SetUserThemeOut { ok: true , theme_id } )
}
