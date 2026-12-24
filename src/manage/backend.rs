//! The one interface every `manage` command is written against (CLI-19). The
//! running server's control socket and the database opened from the files both
//! implement it, so the two routes cannot disagree.

use serde::{ Deserialize , Serialize };

use crate::errors::Result;
use crate::models::social::import::{ Outcome , Post };
use crate::time::Time;

/// What a login link may do, as typed: uses and lifetime (AUTH-15). `None`
/// leaves the default; `max_uses` 0 is unlimited and `expires_in_minutes` 0
/// never expires.
#[derive( Debug , Clone , Copy , Default , PartialEq , Eq , Serialize , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct LinkAsk {
	pub max_uses: Option<i64>,
	pub expires_in_minutes: Option<i64>,
}

#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
pub struct UserRow {
	pub id: u64,
	pub display_name: String,
	pub role: String,
	pub disabled: bool,
	pub owner: bool,
	/// `person`, `service` or `owner` (an instance's seat).
	pub kind: String,
}

/// A login link just made. `credential` carries its scope and is shown once.
#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
pub struct LoginMade {
	pub user: UserRow,
	pub credential: String,
	/// `None`: any number of times.
	pub max_uses: Option<u32>,
	/// `None`: never expires.
	pub expires_at: Option<Time>,
}

/// What ending an account's access ended.
#[derive( Debug , Clone , Copy , Default , PartialEq , Eq , Serialize , Deserialize )]
pub struct Ended {
	pub sessions: u64,
	pub login_links: u64,
	pub api_keys: u64,
	pub passwords: u64,
}

#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
pub struct KeyRow {
	pub id: String,
	pub user_id: u64,
	pub display_name: String,
	pub name: String,
	pub role: String,
	/// `active`, `revoked` or `expired`.
	pub status: String,
	pub created_at: Option<Time>,
	pub expires_at: Option<Time>,
	pub last_used_at: Option<Time>,
}

/// A key just made. `credential` carries its scope and is shown once.
#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
pub struct KeyMade {
	pub key: KeyRow,
	pub credential: String,
}

#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
pub struct InviteMade {
	pub label: String,
	pub places: u32,
	pub expires_at: Option<Time>,
	pub credential: String,
}

#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
pub struct Health {
	pub project_name: String,
	pub app_dir: String,
}

#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct BackupAsk {
	/// A file, or a folder to write into; absolute, because the server's
	/// working directory is not the caller's.
	pub out: Option<String>,
	pub include_key: bool,
}

#[derive( Debug , Clone , Serialize , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct ImportAsk {
	pub user_id: u64,
	pub posts: Vec<Post>,
}

#[derive( Debug , Clone , Serialize , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct OpenPostsAsk {
	pub user_id: u64,
	/// Only counts them.
	pub dry_run: bool,
}

#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
pub struct PostsOpened {
	pub count: usize,
}

#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
pub struct InstanceRow {
	pub iid: String,
	pub name: String,
	pub status: String,
	pub address: String,
}

#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
pub struct BackupDone {
	pub path: String,
	pub bytes: u64,
	pub contains_key: bool,
	pub key_fingerprint: String,
	pub encrypt_at_rest: bool,
}

#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
#[serde( deny_unknown_fields )]
pub struct RestoreInstanceAsk {
	/// An absolute path the server can read: an export is far larger than a
	/// request may be (INST-38).
	pub from: String,
	/// The instance the export must be of.
	pub instance: Option<String>,
	/// The text of the `secret.key` the export was made with.
	pub key: Option<String>,
}

#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
pub struct InstanceRestoreDone {
	pub iid: String,
	pub set_aside: String,
	pub rekeyed: bool,
	pub was_archived: bool,
}

/// The operations of CLI-20. Which instance they act on was settled when the
/// backend was made. Every one runs the model functions the web routes run, as
/// the operator (AUTH-30).
pub trait Backend {
	/// Where the answers come from, for the line on stderr (CLI-13).
	fn route( &self ) -> String;
	fn health( &self ) -> Result<Health>;
	/// Every instance, whichever one was named.
	fn instances( &self ) -> Result<Vec<InstanceRow>>;
	/// Gives the named instance its own address; empty takes it away.
	fn set_address( &self , address: &str ) -> Result<InstanceRow>;
	fn users( &self ) -> Result<Vec<UserRow>>;
	fn create_user( &self , name: &str , role: &str , link: LinkAsk ) -> Result<LoginMade>;
	fn reissue_login( &self , user_id: u64 , link: LinkAsk ) -> Result<LoginMade>;
	fn set_disabled( &self , user_id: u64 , disabled: bool ) -> Result<UserRow>;
	fn revoke_access( &self , user_id: u64 ) -> Result<Ended>;
	fn reset_two_factor( &self , user_id: u64 ) -> Result<()>;
	fn delete_user( &self , user_id: u64 ) -> Result<Ended>;
	fn transfer_owner( &self , user_id: u64 ) -> Result<UserRow>;
	fn keys( &self , user_id: Option<u64> ) -> Result<Vec<KeyRow>>;
	/// `days`: `None` the server default, 0 never.
	fn create_key(
		&self,
		user_id: u64,
		name: &str,
		role: &str,
		days: Option<i64>,
	) -> Result<KeyMade>;
	fn portal_connect( &self , name: &str , days: i64 ) -> Result<KeyMade>;
	fn revoke_key( &self , key_id: &str ) -> Result<KeyRow>;
	fn delete_key( &self , key_id: &str ) -> Result<KeyRow>;
	fn create_invite( &self , user_id: u64 , label: &str , uses: i64 , days: i64 ) -> Result<InviteMade>;
	/// Posts an account made on another Mastodon server.
	fn import_posts( &self , ask: &ImportAsk ) -> Result<Vec<Outcome>>;
	/// Makes the followers-only posts it brought in public.
	fn open_posts( &self , ask: &OpenPostsAsk ) -> Result<PostsOpened>;
	fn backup( &self , ask: &BackupAsk ) -> Result<BackupDone>;
	fn restore_instance( &self , ask: &RestoreInstanceAsk ) -> Result<InstanceRestoreDone>;
}
