use macros::{ route , schema };

use crate::errors::Result;
use crate::http::Ctx;
use crate::models::shortcuts;
use std::collections::BTreeMap;

use crate::logs::Kind;
use serde_json::json;

#[schema]
pub struct SetMyShortcutsIn {
	/// Action name to binding, such as "search": "Mod+K". Mod is Cmd on a Mac and Ctrl elsewhere.
	/// Only changed shortcuts are listed; an empty binding switches that key off. Replaces the
	/// whole set; {} puts every key back to its default.
	pub shortcuts: BTreeMap<String , String>,
}

#[schema]
pub struct SetMyShortcutsOut {
	pub ok: bool,
	pub shortcuts: BTreeMap<String , String>,
}

/// Replace your changed keyboard shortcuts: action name to binding, such as "search": "Mod+K" (Mod
/// is Cmd on a Mac, Ctrl elsewhere). Send the whole set; an empty binding switches a key off, and
/// {} puts every key back to its default.
#[route(
	"POST /api/account/shortcuts",
	summary = "Change your keyboard shortcuts",
	tag = "Account",
	feature = "shortcuts",
	mcp = "set_shortcuts",
	mcp_note = "whoami shows the current set.",
)]
fn set_my_shortcuts( c: &Ctx , input: SetMyShortcutsIn ) -> Result<SetMyShortcutsOut> {
	let user_id = c.user_id()?;
	let count = input.shortcuts.len();
	let user = c.store()?.write( |tx| shortcuts::set( tx , user_id , input.shortcuts ) )?;
	c.audit( Kind::Auth , "changed own shortcuts" , json!( { "count": count } ) );
	Ok( SetMyShortcutsOut { ok: true , shortcuts: user.shortcuts } )
}
