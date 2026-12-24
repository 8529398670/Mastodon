//! The types the reference gives a name: what more than one route answers with.

use std::collections::BTreeMap;

use macros::schema;
use serde_json::{ Map , Value };

use crate::models::Role;
use crate::time::Time;

#[schema( name = "APIKey" )]
pub struct APIKey {
	/// A short-lived key another key made for itself (POST /api/keys/self/mint), usually an agent
	/// on MCP.
	pub agent_key: bool,
	pub created_at: Time,
	/// The admin who made this key for its owner. Absent if the owner made it.
	#[field( omit )]
	pub created_by: Option<u64>,
	#[field( omit )]
	pub created_by_name: Option<String>,
	/// The key's owner. On the admin list only.
	#[field( omit )]
	pub display_name: Option<String>,
	pub expired: bool,
	#[field( omit )]
	pub expires_at: Option<Time>,
	pub id: String,
	#[field( omit )]
	pub last_used_at: Option<Time>,
	pub live: bool,
	/// Whether this key may make keys for other accounts. Only the owner, or an instance admin on
	/// their own key, switches it on.
	pub may_mint_keys: bool,
	/// Whether this key may make a login link for its own account.
	pub may_sign_in: bool,
	/// The key that made this one, or empty. Revoking that key revokes this one.
	pub minted_by_key: String,
	pub name: String,
	pub revoked: bool,
	#[field( omit )]
	pub revoked_at: Option<Time>,
	#[field( one_of = [ "admin" , "user" , "viewer" ] )]
	pub role: Role,
	pub user_id: u64,
}

#[schema( name = "AgentKey" )]
pub struct AgentKey {
	/// A short-lived key another key made for itself (POST /api/keys/self/mint), usually an agent
	/// on MCP.
	pub agent_key: bool,
	/// The API reference as Markdown; read it with the same Authorization header.
	#[field( omit , feature = "openapi" )]
	pub api_doc_url: Option<String>,
	/// This server's address. Every route in the API reference is under it.
	pub base_url: String,
	pub created_at: Time,
	/// The admin who made this key for its owner. Absent if the owner made it.
	#[field( omit )]
	pub created_by: Option<u64>,
	#[field( omit )]
	pub created_by_name: Option<String>,
	/// Shown in this response only, and never recoverable.
	pub credential: String,
	/// The key's owner. On the admin list only.
	#[field( omit )]
	pub display_name: Option<String>,
	pub expired: bool,
	#[field( omit )]
	pub expires_at: Option<Time>,
	pub id: String,
	#[field( omit )]
	pub last_used_at: Option<Time>,
	pub live: bool,
	/// Whether this key may make keys for other accounts. Only the owner, or an instance admin on
	/// their own key, switches it on.
	pub may_mint_keys: bool,
	/// Whether this key may make a login link for its own account.
	pub may_sign_in: bool,
	/// The key that made this one, or empty. Revoking that key revokes this one.
	pub minted_by_key: String,
	pub name: String,
	/// POST here with the new key, body {}, to revoke it when the job is done.
	pub revoke_url: String,
	pub revoked: bool,
	#[field( omit )]
	pub revoked_at: Option<Time>,
	#[field( one_of = [ "admin" , "user" , "viewer" ] )]
	pub role: Role,
	pub usage: String,
	pub user_id: u64,
}

#[schema( name = "File" )]
pub struct File {
	pub chunks: u64,
	pub created_at: Time,
	pub id: String,
	pub name: String,
	pub received: u64,
	pub size: u64,
	#[field( one_of = [ "uploading" , "ready" ] )]
	pub state: String,
	#[field( rename = "type" )]
	pub kind: String,
}

#[schema]
pub struct IPNamesName {
	pub created_at: Time,
	pub name: String,
	pub target: String,
}

#[schema( name = "IPNames" )]
pub struct IPNames {
	pub names: Vec<IPNamesName>,
}

#[schema]
pub struct InstanceAuthOverrides {
	#[field( omit )]
	pub api_keys_off: Option<bool>,
	#[field( omit )]
	pub invite_links_off: Option<bool>,
	#[field( omit )]
	pub passwords_off: Option<bool>,
}

#[schema]
pub struct InstanceLimits {
	/// Accounts allowed. 0 uses the server's default.
	#[field( minimum = 0 )]
	pub max_accounts: u64,
	/// Requests per minute. 0 uses the server's default.
	#[field( minimum = 0 )]
	pub requests_per_minute: u64,
	/// File bytes allowed. 0 uses the server's default.
	#[field( minimum = 0 )]
	pub storage_bytes: u64,
}

#[schema( name = "Instance" )]
pub struct Instance {
	/// The host name where phone apps and other servers find this instance, or empty.
	pub address: String,
	/// Accounts in the instance, its owner seat left out. null when it is not active.
	pub accounts: Option<u64>,
	pub archived_at: Option<Time>,
	pub auth_overrides: InstanceAuthOverrides,
	pub created_at: Time,
	pub iid: String,
	pub limits: InstanceLimits,
	pub name: String,
	pub status: String,
}

#[schema( name = "InviteLink" )]
pub struct InviteLink {
	pub created_by: u64,
	#[field( omit )]
	pub created_by_name: Option<String>,
	pub expires_at: Time,
	pub id: String,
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

#[schema( name = "Job" )]
pub struct Job {
	pub interrupted: bool,
	pub interval_seconds: u64,
	#[field( omit )]
	pub last_error: Option<String>,
	#[field( omit )]
	pub last_finished: Option<Time>,
	#[field( omit )]
	pub last_note: Option<String>,
	#[field( omit , nullable )]
	pub last_ok: Option<bool>,
	#[field( omit )]
	pub last_started: Option<Time>,
	pub name: String,
	pub next_due: Time,
	pub running: bool,
	pub runs: u64,
}

#[schema]
pub struct JoinedDone {
	pub display_name: String,
	pub ok: bool,
}

#[schema]
pub struct NeedsCode {
	pub challenge: String,
	pub two_factor: bool,
}

#[schema( name = "Joined" , one_of , doc = "Either the sign-in finished, or a two-factor code is needed." )]
pub enum Joined {
	Done( JoinedDone ),
	NeedsCode( NeedsCode ),
}

#[schema( name = "LogDay" )]
pub struct LogDay {
	pub date: String,
	pub entries: Vec<Map<String , Value>>,
	pub next: Option<u64>,
}

#[schema( name = "LogDays" )]
pub struct LogDays {
	pub days: Vec<Map<String , Value>>,
	pub dropped: u64,
	/// config.yaml's logs settings, for the owner only; null for an instance admin.
	pub settings: Option<Map<String , Value>>,
	pub total_bytes: u64,
}

#[schema( name = "LoginLink" , doc = "A login link that can still be used. One per account at most." )]
pub struct LoginLink {
	pub created_at: Time,
	/// null when it never expires.
	pub expires_at: Option<Time>,
	pub last_used_at: Option<Time>,
	/// Sign-ins it allows. 0 when unlimited.
	pub max_uses: u64,
	pub unlimited: bool,
	/// Sign-ins so far.
	pub uses: u64,
}

#[schema]
pub struct MeInstance {
	pub id: String,
	/// The owner's name for it: for the owner only.
	#[field( omit )]
	pub name: Option<String>,
}

#[schema]
pub struct MeViewing {
	pub label: String,
	pub link_id: String,
	pub show_banner: bool,
}

#[schema( name = "Me" )]
pub struct Me {
	pub account_role: Role,
	/// server.announcement. Empty when there is none.
	pub announcement: String,
	/// Where to read the API reference as a page for people: config/api.md in app.repo, or
	/// /docs/api when there is no repo.
	#[field( feature = "openapi" )]
	pub api_doc_url: String,
	/// API keys only.
	#[field( omit , feature = "api_keys" )]
	pub api_key_id: Option<String>,
	/// API keys only.
	#[field( omit , feature = "api_keys" )]
	pub api_key_name: Option<String>,
	#[field( feature = "api_keys" )]
	pub api_keys_enabled: bool,
	pub auth: String,
	pub authenticated: bool,
	/// The optional parts of that contract this app has on now: viewer_role, account_expiry,
	/// key_minting, invite_links, key_sign_in, service_accounts, key_grants, error_codes,
	/// key_rotation, admin_sessions, owner_sign_in, user_theme, instances, instance_admin_sign_in,
	/// user_data_copy, view_links, user_data_mirror, account_transfer, account_move.
	pub capabilities: Vec<String>,
	/// Which version of the portal contract this app speaks: the Portal contract section of the
	/// webserver skills' SKILL.md.
	pub contract: u64,
	/// Browser sessions only.
	#[field( omit )]
	pub csrf_token: Option<String>,
	/// app.description. Empty when there is none.
	pub description: String,
	pub display_name: String,
	/// files.enabled: whether the Files screen and routes are on.
	#[field( feature = "files" )]
	pub files_enabled: bool,
	#[field( feature = "passwords" )]
	pub has_password: bool,
	#[field( feature = "invite_links" )]
	pub has_pin: bool,
	pub id: u64,
	/// The instance this credential belongs to. Absent in control.
	#[field( omit , nullable )]
	pub instance: Option<MeInstance>,
	/// Whether invite links are on.
	#[field( feature = "invite_links" )]
	pub invite_links_enabled: bool,
	pub is_owner: bool,
	/// API keys only: what this key may do.
	#[field( omit , feature = "api_keys" )]
	pub key: Option<MeKey>,
	/// person, or service for an account that only has API keys and is never signed into
	/// (ProjectPortal's own).
	#[field( one_of = [ "person" , "service" , "owner" ] )]
	pub kind: String,
	/// Your own live login link, or null.
	pub login_link: Option<LoginLink>,
	#[field( feature = "logs" )]
	pub logs_enabled: bool,
	#[field( feature = "logs" )]
	pub logs_ui_clicks: bool,
	#[field( one_of = [ "none" , "read_only" , "full" ] , feature = "maintenance" )]
	pub maintenance: String,
	/// API keys only: whether this key may make keys for other accounts.
	#[field( omit , feature = "api_keys" )]
	pub may_mint_keys: Option<bool>,
	/// Where to read the MCP tools as a page for people: config/mcp.md in app.repo, or /docs/mcp
	/// when there is no repo.
	#[field( feature = "mcp" )]
	pub mcp_doc_url: String,
	/// server.mcp: whether POST /mcp answers.
	#[field( feature = "mcp" )]
	pub mcp_enabled: bool,
	/// Where to read the MCP reference: config/mcp.json in app.repo, or /api/mcp.json when there is
	/// no repo. Only with server.mcp on.
	#[field( feature = "mcp" )]
	pub mcp_url: String,
	/// Where to read this API's reference: config/api.json in app.repo, or /api/api.json when there
	/// is no repo.
	#[field( feature = "openapi" )]
	pub openapi_url: String,
	/// Whether this is the owner's account: the same as is_owner, under portal contract v3's name.
	pub owner: bool,
	#[field( feature = "passwords" )]
	pub password_blocked: bool,
	#[field( feature = "passwords" )]
	pub passwords_enabled: bool,
	/// app.repo without a trailing / or .git: where the source lives. Empty when it is not set.
	pub repo: String,
	/// The effective role: never higher than an API key's own. A viewer may read, and change
	/// nothing.
	pub role: Role,
	/// c for the owner's control session, else the id of the instance this credential belongs to.
	pub scope: String,
	/// The keyboard shortcuts you changed, by action. Mod is Cmd on a Mac and Ctrl elsewhere.
	#[field( feature = "shortcuts" )]
	pub shortcuts: BTreeMap<String , String>,
	/// app.show_about: whether the menu has About.
	#[field( feature = "about" )]
	pub show_about: bool,
	/// The webserver skill this app was scaffolded from (go-webserver or python-webserver), from
	/// its .skill-origin.yaml. Absent when that is not known.
	#[field( omit )]
	pub skill: Option<String>,
	/// The skill's commit this app was scaffolded from or last upgraded to, from its
	/// .skill-origin.yaml. Absent when that is not known.
	#[field( omit )]
	pub skill_commit: Option<String>,
	/// The theme you use. Empty: the first.
	#[field( feature = "appearance" )]
	pub theme_id: String,
	/// Your themes (see the Theme schema): your own list, else the app's defaults, else null for
	/// the built-in ones.
	#[field( feature = "appearance" )]
	pub themes: Option<Vec<Theme>>,
	/// Which built-in themes that list has seen (see builtins on POST /api/account/themes).
	#[field( feature = "appearance" )]
	pub themes_builtins: i64,
	/// Whether you have your own list rather than following the defaults.
	#[field( feature = "appearance" )]
	pub themes_custom: bool,
	#[field( feature = "two_factor" )]
	pub two_factor: bool,
	#[field( feature = "two_factor" )]
	pub two_factor_enabled: bool,
	#[field( feature = "passwords" )]
	pub username: String,
	/// The running build. dev when none was stamped.
	pub version: String,
	/// Only for a browser opened through a view link: this account is being shown read-only to
	/// whoever holds the link.
	#[field( omit , nullable )]
	pub viewing: Option<MeViewing>,
	/// webhooks.enabled: whether webhooks are sent.
	#[field( feature = "webhooks" )]
	pub webhooks_enabled: bool,
}

#[schema( name = "MeKey" )]
pub struct MeKey {
	/// When the key stops working. Absent when it never does.
	#[field( omit )]
	pub expires_at: Option<Time>,
	pub id: String,
	/// Whether this key may make keys for other accounts.
	pub may_mint_keys: bool,
	/// Whether this key may make a login link for its own account.
	pub may_sign_in: bool,
	pub name: String,
	/// The key's own role. The role it acts with is the lower of this and the account's.
	#[field( one_of = [ "admin" , "user" , "viewer" ] )]
	pub role: Role,
}

#[schema( name = "Member" )]
pub struct Member {
	pub display_name: String,
	pub id: u64,
}

#[schema( name = "Mirror" , doc = "A mirror: from_user_id's data kept copied into to_user_id's, and back when two_way." )]
pub struct Mirror {
	pub created_at: Time,
	pub created_by: u64,
	pub from_user_id: u64,
	pub id: u64,
	pub last_error: String,
	pub last_report: Vec<MirrorPart>,
	pub last_sync_at: Option<Time>,
	pub not_mirrored: Vec<UserDataNotCopied>,
	pub on_name_clash: String,
	pub to_user_id: u64,
	pub two_way: bool,
}

#[schema( name = "MirrorPart" )]
pub struct MirrorPart {
	/// Two-way: records changed on both sides; the later change won.
	pub conflicts: u64,
	/// New records copied to the other side.
	pub copied: u64,
	/// Copies deleted because their record was.
	pub deleted: u64,
	pub name: String,
	/// Records left out: a name clash under skip, or one the part could not copy now.
	pub skipped: u64,
	/// Copies brought up to date.
	pub updated: u64,
}

#[schema( name = "NewAPIKey" )]
pub struct NewAPIKey {
	/// A short-lived key another key made for itself (POST /api/keys/self/mint), usually an agent
	/// on MCP.
	pub agent_key: bool,
	pub created_at: Time,
	/// The admin who made this key for its owner. Absent if the owner made it.
	#[field( omit )]
	pub created_by: Option<u64>,
	#[field( omit )]
	pub created_by_name: Option<String>,
	/// Shown in this response only, and never recoverable.
	pub credential: String,
	/// The key's owner. On the admin list only.
	#[field( omit )]
	pub display_name: Option<String>,
	pub expired: bool,
	#[field( omit )]
	pub expires_at: Option<Time>,
	pub id: String,
	#[field( omit )]
	pub last_used_at: Option<Time>,
	pub live: bool,
	/// Whether this key may make keys for other accounts. Only the owner, or an instance admin on
	/// their own key, switches it on.
	pub may_mint_keys: bool,
	/// Whether this key may make a login link for its own account.
	pub may_sign_in: bool,
	/// The key that made this one, or empty. Revoking that key revokes this one.
	pub minted_by_key: String,
	pub name: String,
	pub revoked: bool,
	#[field( omit )]
	pub revoked_at: Option<Time>,
	#[field( one_of = [ "admin" , "user" , "viewer" ] )]
	pub role: Role,
	pub user_id: u64,
}

#[schema( name = "PortalAccount" )]
pub struct PortalAccount {
	pub display_name: String,
	pub id: u64,
	/// Its live keys, newest first.
	pub keys: Vec<APIKey>,
	/// Whether it may sign you, the owner, in (owner_sign_in).
	pub signs_in_owner: bool,
}

#[schema( name = "PruneResult" )]
pub struct PruneResult {
	pub bytes_after: u64,
	pub bytes_before: u64,
	pub compressed: u64,
	pub deleted: u64,
}

#[schema( name = "Revoked" )]
pub struct Revoked {
	#[field( feature = "api_keys" )]
	pub api_keys: u64,
	pub login_links: u64,
	#[field( feature = "passwords" )]
	pub passwords: u64,
	pub sessions: u64,
}

#[schema( name = "RotatedKey" )]
pub struct RotatedKey {
	/// The key's new credential, shown in this response only. The old one stopped working.
	pub credential: String,
}

#[schema( name = "Session" )]
pub struct Session {
	pub created_at: Time,
	pub current: bool,
	pub expires_at: Time,
	pub id: String,
	#[field( omit )]
	pub ip: Option<String>,
	/// What the owner calls this address on the Logs screen. The owner's own list only.
	#[field( omit , feature = "logs" )]
	pub ip_name: Option<String>,
	/// The name you gave this device.
	#[field( omit )]
	pub label: Option<String>,
	#[field( omit )]
	pub last_seen_at: Option<Time>,
	#[field( omit )]
	pub user_agent: Option<String>,
}

#[schema( name = "SettingsResult" )]
pub struct SettingsResult {
	pub applied: Option<Vec<String>>,
	pub changes: Option<Vec<Map<String , Value>>>,
	pub restart: Option<Vec<String>>,
	pub scripts: Option<Vec<String>>,
	pub unchanged: Option<Vec<String>>,
	pub version: String,
}

#[schema]
pub struct SettingsSnapshotError {
	pub at: Time,
	pub message: String,
	pub origin: String,
}

#[schema]
pub struct SettingsSnapshotSectionKey {
	pub apply: String,
	pub default: Value,
	/// A path: change it in config.yaml, never here.
	pub file_only: bool,
	pub help: String,
	pub in_file: bool,
	pub key: String,
	pub locked: bool,
	pub name: String,
	pub pending_restart: bool,
	pub running: Value,
	#[field( rename = "type" )]
	pub kind: String,
	pub value: Value,
}

#[schema]
pub struct SettingsSnapshotSection {
	pub help: String,
	pub keys: Vec<SettingsSnapshotSectionKey>,
	pub name: String,
}

#[schema( name = "SettingsSnapshot" )]
pub struct SettingsSnapshot {
	pub error: Option<SettingsSnapshotError>,
	pub file: String,
	pub in_container: bool,
	pub secret_file: String,
	pub sections: Vec<SettingsSnapshotSection>,
	pub stale: bool,
	/// Send it back when saving: a changed file is refused with a 409.
	pub version: String,
	pub writable: bool,
}

#[schema]
pub struct SignInDone {
	pub ok: bool,
}

#[schema( name = "SignIn" , one_of , doc = "Either the sign-in finished, or a two-factor code is needed: send it with the challenge to /api/login/two-factor." )]
pub enum SignIn {
	Done( SignInDone ),
	NeedsCode( NeedsCode ),
}

#[schema]
pub struct ThemeButton {
	#[field( omit , one_of = [ "normal" , "upper" ] )]
	pub case: Option<String>,
	#[field( omit , one_of = [ "flat" , "raised" , "glossy" ] )]
	pub depth: Option<String>,
	#[field( omit , one_of = [ "square" , "soft" , "rounded" , "pill" ] )]
	pub shape: Option<String>,
	#[field( omit , one_of = [ "normal" , "medium" , "bold" ] )]
	pub weight: Option<String>,
}

#[schema]
pub struct ThemeDark {
	/// The main color: what you can press.
	pub accent: String,
	/// The page. Left out: the mode's own.
	#[field( omit )]
	pub background: Option<String>,
	/// Worked-out colors replaced by name: text, accent, accentFg, accentText, second, secondFg,
	/// secondText, link, navLink, background, surface, nested, chrome, bar (the bar across the
	/// top), barText, info, infoBorder, border, rowOdd and rowEven (alternating table rows), and
	/// for each button variant V (Secondary, Success, Danger, Warning, Info, Light, Dark) btnV,
	/// btnVFg and btnVText. Leaving one out puts the readable color back.
	#[field( omit )]
	pub overrides: Option<BTreeMap<String , String>>,
	/// Says where you are: active nav item, headings, info.
	pub second: String,
	/// Cards. Left out: the mode's own.
	#[field( omit )]
	pub surface: Option<String>,
}

#[schema]
pub struct ThemeLight {
	/// The main color: what you can press.
	pub accent: String,
	/// The page. Left out: the mode's own.
	#[field( omit )]
	pub background: Option<String>,
	/// Worked-out colors replaced by name: text, accent, accentFg, accentText, second, secondFg,
	/// secondText, link, navLink, background, surface, nested, chrome, bar (the bar across the
	/// top), barText, info, infoBorder, border, rowOdd and rowEven (alternating table rows), and
	/// for each button variant V (Secondary, Success, Danger, Warning, Info, Light, Dark) btnV,
	/// btnVFg and btnVText. Leaving one out puts the readable color back.
	#[field( omit )]
	pub overrides: Option<BTreeMap<String , String>>,
	/// Says where you are: active nav item, headings, info.
	pub second: String,
	/// Cards. Left out: the mode's own.
	#[field( omit )]
	pub surface: Option<String>,
}

#[schema( name = "Theme" , doc = "A color scheme on the Appearance screen. Colors are #rrggbb. Anything not given is worked out by static/js/theme.js at readable contrast." )]
pub struct Theme {
	/// The main color: what you can press.
	pub accent: String,
	/// The page. Left out: the mode's own.
	#[field( omit )]
	pub background: Option<String>,
	/// How the theme's buttons look. A choice left out is the default (rounded, normal, raised,
	/// normal).
	#[field( omit , nullable )]
	pub button: Option<ThemeButton>,
	/// A light theme's colors for dark mode, kept while it is light. Switching the theme to dark
	/// swaps them in. A light theme's light (or a dark theme's dark) is dropped.
	#[field( omit , nullable )]
	pub dark: Option<ThemeDark>,
	/// Lower-case letters, digits, - and _, up to 32.
	pub id: String,
	/// A dark theme's colors for light mode, kept while it is dark. Switching the theme to light
	/// swaps them in.
	#[field( omit , nullable )]
	pub light: Option<ThemeLight>,
	#[field( one_of = [ "light" , "dark" ] )]
	pub mode: String,
	/// 1 to 60 characters.
	pub name: String,
	/// Worked-out colors replaced by name: text, accent, accentFg, accentText, second, secondFg,
	/// secondText, link, navLink, background, surface, nested, chrome, bar (the bar across the
	/// top), barText, info, infoBorder, border, rowOdd and rowEven (alternating table rows), and
	/// for each button variant V (Secondary, Success, Danger, Warning, Info, Light, Dark) btnV,
	/// btnVFg and btnVText. Leaving one out puts the readable color back.
	#[field( omit )]
	pub overrides: Option<BTreeMap<String , String>>,
	/// Says where you are: active nav item, headings, info.
	pub second: String,
	/// Cards. Left out: the mode's own.
	#[field( omit )]
	pub surface: Option<String>,
}

#[schema( name = "TransferPart" )]
pub struct TransferPart {
	/// The bundle's names the account already had, at most 50; the counts cover the rest.
	pub clashes: Vec<String>,
	/// Records imported as new ones.
	pub imported: u64,
	/// Records whose items went into the account's record of the same name (on_name_clash merge).
	pub merged: u64,
	/// The part: a kind of record, as the app registered it.
	pub name: String,
	/// Records not imported: a name clash under skip, what the account already had of its own, or a
	/// file whose bytes the bundle does not hold.
	pub skipped: u64,
}

#[schema( name = "User" )]
pub struct User {
	pub created_at: Time,
	/// Switched off, or its expiry has passed.
	pub disabled: bool,
	pub display_name: String,
	/// Whether expires_at has passed.
	pub expired: bool,
	/// When the account stops working, or null for never.
	pub expires_at: Option<Time>,
	#[field( feature = "passwords" )]
	pub has_password: bool,
	pub id: u64,
	/// person; service for an account with API keys only (ProjectPortal's own); owner for the
	/// owner's own account in an instance.
	#[field( one_of = [ "person" , "service" , "owner" ] )]
	pub kind: String,
	/// The account's live login link, or null.
	pub login_link: Option<LoginLink>,
	pub owner: bool,
	#[field( feature = "passwords" )]
	pub password_blocked: bool,
	pub role: Role,
	#[field( feature = "two_factor" )]
	pub two_factor: bool,
	/// Empty until a password is set.
	#[field( feature = "passwords" )]
	pub username: String,
}

#[schema( name = "UserDataNotCopied" )]
pub struct UserDataNotCopied {
	pub name: String,
	pub reason: String,
}

#[schema( name = "UserDataPart" )]
pub struct UserDataPart {
	/// The source's names the target already had, at most 50; the counts cover the rest.
	pub clashes: Vec<String>,
	/// Records copied as new ones.
	pub copied: u64,
	/// Records whose items went into the target's record of the same name (on_name_clash merge).
	pub merged: u64,
	/// The part: a kind of record, as the app registered it.
	pub name: String,
	/// Records not copied: a name clash under skip, or what the target already had of its own.
	pub skipped: u64,
}

#[schema( name = "ViewLink" , doc = "A link that opens one account read-only, with no sign-in. The secret is shown once, when it is made." )]
pub struct ViewLink {
	/// Whether the view opens without the visitor pressing Open view.
	pub auto_open: bool,
	pub created_at: Time,
	/// Who made it: the account itself, or an admin.
	pub created_by: u64,
	/// null when it never expires.
	pub expires_at: Option<Time>,
	pub id: String,
	pub label: String,
	pub last_used_at: Option<Time>,
	/// Whether it still opens the account: not revoked, expired or used up.
	pub live: bool,
	/// Visits it allows. 0 when unlimited.
	pub max_uses: u64,
	pub revoked_at: Option<Time>,
	/// Whether the visitor sees a banner saying this is a read-only view.
	pub show_banner: bool,
	pub user_id: u64,
	/// Visits so far.
	pub uses: u64,
}

#[schema( name = "Webhook" )]
pub struct Webhook {
	pub created_at: Time,
	pub enabled: bool,
	pub events: Vec<String>,
	pub id: String,
	pub name: String,
	pub url: String,
}

#[schema( name = "WebhookDelivery" )]
pub struct WebhookDelivery {
	pub attempts: u64,
	pub created_at: Time,
	pub event: String,
	#[field( omit )]
	pub finished_at: Option<Time>,
	pub id: String,
	#[field( omit )]
	pub last_error: Option<String>,
	#[field( omit )]
	pub last_status: Option<u64>,
	pub next_attempt_at: Time,
	pub status: String,
}

