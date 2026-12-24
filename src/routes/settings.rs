use macros::{ route , schema };
use serde::{ Serialize , de::DeserializeOwned };
use serde_json::{ Map , Value , json };

use super::types::*;
use crate::config::settings::{ self , SettingsInput };
use crate::errors::Result;
use crate::http::Ctx;
use crate::logs::Kind;

/// The model's types and the API's have one shape: they cross by their JSON.
fn same_shape<T: Serialize , U: DeserializeOwned>( from: &T ) -> Result<U> {
	Ok( serde_json::from_value( serde_json::to_value( from )? )? )
}

#[route(
	"GET /api/owner/settings",
	summary = "config.yaml, as a form",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "settings",
)]
fn get_settings( c: &Ctx ) -> Result<SettingsSnapshot> {
	same_shape( &settings::snapshot( &c.app.live )? )
}

#[schema]
pub struct SaveSettingsIn {
	/// Setting paths and their new values.
	pub changes: Map<String , Value>,
	pub version: String,
}

#[route(
	"POST /api/owner/settings",
	summary = "Save settings",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "settings",
	errors = [ 409 ],
)]
fn save_settings( c: &Ctx , input: SaveSettingsIn ) -> Result<SettingsResult> {
	super::federation::check_settings( c , &input.changes )?;
	let result = settings::change(
		&c.app.live,
		&SettingsInput { changes: input.changes , version: input.version },
	)?;
	if !result.changes.is_empty() {
		c.audit(
			Kind::Admin,
			"settings changed",
			json!( { "changes": result.changes , "restart": result.restart , "scripts": result.scripts } ),
		);
	}
	same_shape( &result )
}
