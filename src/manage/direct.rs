//! The operations themselves, run on the databases in this process. The
//! running server uses this for what arrives on the control socket, and
//! `manage` uses it on the files when no server runs, so a rule holds the same
//! way through either door (CLI-8, CLI-19). Everything is done as the operator
//! (AUTH-30), through the functions the web routes call.

use std::sync::Arc;

use super::archive;
use super::backend::{ Backend , Ended , Health , KeyMade , KeyRow , LinkAsk , LoginMade , UserRow };
use super::backend::{ BackupAsk , BackupDone , InstanceRestoreDone , InstanceRow , RestoreInstanceAsk };
use crate::config::{ Config , Layout };
use crate::db::{ CONTROL_MIGRATIONS , Options , Store , Tx };
use crate::encryption::Key;
use crate::errors::{ Result , conflict , invalid , not_found };
use crate::instances::{ CONTROL , Registry , Scope , Status , is_iid , operations };
use crate::models::credentials::{ self , Marks };
use crate::models::login_tokens::{ self , LinkOptions , LinkTtl };
use crate::models::users::NewUser;
use crate::models::{ By , Kind , Role , User , api_keys , owner , users };
use std::path::Path;

use super::backend::{ ImportAsk , InviteMade , OpenPostsAsk , PostsOpened };
use crate::models::invite_links::{ self , NewInviteLink };
use crate::models::social::import;
use crate::models::two_factor;

/// The databases of one deployment, and which instance an operation acts on.
pub struct Direct<'a> {
	registry: &'a Registry,
	layout: &'a Layout,
	key: &'a Key,
	/// The configuration as of this operation (CFG-17).
	config: Arc<Config>,
	/// `c`, an instance id, or empty for the only one (see [`Direct::enter`]).
	named: String,
	route: String,
}

impl<'a> Direct<'a> {
	pub fn new(
		registry: &'a Registry,
		layout: &'a Layout,
		key: &'a Key,
		config: Arc<Config>,
		named: &str,
		route: String,
	) -> Direct<'a> {
		Direct { registry , layout , key , config , named: named.to_string() , route }
	}

	/// The database an account operation works in. Left unnamed, it is the
	/// only active instance, or the owner's own (control) while there are none;
	/// with several it must be named.
	fn enter( &self ) -> Result<Scope> {
		match self.named.as_str() {
			CONTROL => Ok( self.registry.control() ),
			"" => match self.registry.active().as_slice() {
				[] => Ok( self.registry.control() ),
				[ only ] => self.enter_instance( &only.iid ),
				several => Err( invalid( format!(
					"this server has {} instances: name one with --instance <id>, or --instance c for the owner's own account",
					several.len()
				) )
				.into() ),
			},
			iid if is_iid( iid ) => self.enter_instance( iid ),
			_ => Err( invalid( "--instance must be an instance id, or c for the owner's own account" )
				.into() ),
		}
	}

	fn enter_instance( &self , iid: &str ) -> Result<Scope> {
		match self.registry.get( iid ).map( |row| row.status ) {
			None | Some( Status::Purged ) => Err( not_found( "no such instance" ).into() ),
			Some( Status::Archived ) => {
				Err( conflict( "this instance is archived: bring it back on the Instances screen" )
					.into() )
			}
			_ => self.registry.enter_named( iid ),
		}
	}

	fn control( &self ) -> Scope {
		self.registry.control()
	}

	fn link_options( &self , ask: LinkAsk ) -> Result<LinkOptions> {
		let auth = &self.config.auth;
		let ttl = LinkTtl {
			once_seconds: auth.login_token_ttl_seconds,
			multi_seconds: auth.multi_use_login_token_ttl_seconds,
		};
		LinkOptions::from_request( ask.max_uses , ask.expires_in_minutes , &ttl )
	}

	fn require_api_keys( &self ) -> Result<()> {
		if !self.config.auth.api_keys {
			return Err(
				conflict( "api keys are disabled on this server (auth.api_keys: false)" ).into()
			);
		}
		Ok( () )
	}
}

/// A link's credential as it leaves the server: with its scope (INST-14).
fn shown( scope: &Scope , credential: &str ) -> String {
	format!( "{}.{credential}" , scope.id )
}

fn no_user( id: u64 ) -> crate::errors::Refusal {
	not_found( format!( "no user with id {id}" ) )
}

fn user_row( tx: &Tx , user: &User ) -> Result<UserRow> {
	Ok( UserRow {
		id: user.id,
		display_name: user.display_name.clone(),
		role: user.role.as_str().to_string(),
		disabled: !user.is_live(),
		owner: owner::is_owner( tx , user )?,
		kind: match user.kind {
			Kind::Person => "person",
			Kind::Service => "service",
			Kind::Owner => "owner",
		}
		.to_string(),
	} )
}

fn key_row( key: &api_keys::ApiKey , display_name: &str ) -> KeyRow {
	let status = if key.is_revoked() {
		"revoked"
	} else if key.is_expired() {
		"expired"
	} else {
		"active"
	};
	KeyRow {
		id: key.id.clone(),
		user_id: key.user_id,
		display_name: display_name.to_string(),
		name: key.name.clone(),
		role: key.role.as_str().to_string(),
		status: status.to_string(),
		created_at: key.created_at,
		expires_at: key.expires_at,
		last_used_at: key.last_used_at,
	}
}

fn ended_row( ended: &credentials::Ended ) -> Ended {
	Ended {
		sessions: ended.sessions as u64,
		login_links: ended.login_links as u64,
		api_keys: ended.api_keys as u64,
		passwords: ended.passwords as u64,
	}
}

fn owner_of( tx: &Tx , user_id: u64 , name: &str ) -> Result<String> {
	Ok( users::get( tx , user_id )?.map_or_else( || name.to_string() , |user| user.display_name ) )
}

fn instance_row( row: crate::instances::Instance ) -> InstanceRow {
	InstanceRow {
		iid: row.iid,
		name: row.name,
		status: row.status.as_str().to_string(),
		address: row.address,
	}
}

impl Backend for Direct<'_> {
	fn route( &self ) -> String {
		self.route.clone()
	}

	fn health( &self ) -> Result<Health> {
		Ok( Health {
			project_name: crate::config::name().to_string(),
			app_dir: self.layout.app_dir.display().to_string(),
		} )
	}

	fn instances( &self ) -> Result<Vec<InstanceRow>> {
		Ok( self.registry.list().into_iter().map( instance_row ).collect() )
	}

	fn set_address( &self , address: &str ) -> Result<InstanceRow> {
		if !is_iid( &self.named ) {
			return Err( invalid( "name the instance with --instance <id>" ).into() );
		}
		operations::set_address( self.registry , &self.named , address ).map( instance_row )
	}

	fn users( &self ) -> Result<Vec<UserRow>> {
		let scope = self.enter()?;
		scope.store.read( |tx| users::list( tx )?.iter().map( |user| user_row( tx , user ) ).collect() )
	}

	fn create_user( &self , name: &str , role: &str , link: LinkAsk ) -> Result<LoginMade> {
		let role = Role::parse( role )
			.filter( |role| *role <= Role::Admin )
			.ok_or_else( || invalid( "role must be admin, user or viewer" ) )?;
		let options = self.link_options( link )?;
		let scope = self.enter()?;
		// bcrypt is slow: the link's secret is made before the write opens (DATA-33).
		let prepared = login_tokens::prepare();
		let by = By::Operator;
		let ( issued , row ) = scope.store.write( |tx| {
			let new = NewUser { display_name: name.to_string() , role , expires_at: None };
			let user = users::create( tx , &by , new )?;
			let issued = login_tokens::issue( tx , &user , prepared , &options , &Marks::default() )?;
			let row = user_row( tx , &user )?;
			Ok( ( issued , row ) )
		} )?;
		Ok( login_made( &scope , row , &issued ) )
	}

	fn reissue_login( &self , user_id: u64 , link: LinkAsk ) -> Result<LoginMade> {
		let options = self.link_options( link )?;
		let scope = self.enter()?;
		let prepared = login_tokens::prepare();
		let ( issued , row ) = scope.store.write( |tx| {
			let user = users::get( tx , user_id )?.ok_or_else( || no_user( user_id ) )?;
			if user.kind == Kind::Owner {
				return Err( login_tokens::owner_seat().into() );
			}
			let issued = login_tokens::reissue( tx , &By::Operator , user_id , prepared , &options )?;
			Ok( ( issued , user_row( tx , &user )? ) )
		} )?;
		Ok( login_made( &scope , row , &issued ) )
	}

	fn set_disabled( &self , user_id: u64 , disabled: bool ) -> Result<UserRow> {
		let scope = self.enter()?;
		scope.store.write( |tx| {
			users::get( tx , user_id )?.ok_or_else( || no_user( user_id ) )?;
			let change = users::set_disabled( tx , &By::Operator , user_id , disabled )?;
			user_row( tx , &change.after )
		} )
	}

	fn revoke_access( &self , user_id: u64 ) -> Result<Ended> {
		let scope = self.enter()?;
		scope.store.write( |tx| {
			users::get( tx , user_id )?.ok_or_else( || no_user( user_id ) )?;
			Ok( ended_row( &users::revoke_access( tx , &By::Operator , user_id )?.ended ) )
		} )
	}

	fn reset_two_factor( &self , user_id: u64 ) -> Result<()> {
		let scope = self.enter()?;
		scope.store.write( |tx| {
			users::get( tx , user_id )?.ok_or_else( || no_user( user_id ) )?;
			two_factor::reset( tx , &By::Operator , user_id )?;
			Ok( () )
		} )
	}

	fn delete_user( &self , user_id: u64 ) -> Result<Ended> {
		let scope = self.enter()?;
		let places = crate::models::user_data::Places::new( &scope.folder );
		scope.store.write( |tx| {
			let user = users::get( tx , user_id )?.ok_or_else( || no_user( user_id ) )?;
			// The ladder first: nothing below runs for an account that may not go.
			owner::guard( tx , &By::Operator , &user , owner::Act::Delete )?;
			crate::models::files::remove_account_files( tx , &places.files , user.id )?;
			Ok( ended_row( &users::delete( tx , &By::Operator , user_id )?.ended ) )
		} )
	}

	/// Ownership lives in `control.db` whichever instance was named (INST-24).
	fn transfer_owner( &self , user_id: u64 ) -> Result<UserRow> {
		let scope = self.control();
		scope.store.write( |tx| {
			let user = users::get( tx , user_id )?.ok_or_else( || no_user( user_id ) )?;
			owner::transfer( tx , user.id )?;
			let user = users::require( tx , user_id )?;
			user_row( tx , &user )
		} )
	}

	fn keys( &self , user_id: Option<u64> ) -> Result<Vec<KeyRow>> {
		let scope = self.enter()?;
		scope.store.read( |tx| {
			let mut keys = match user_id {
				Some( id ) => api_keys::list_for_user( tx , id )?,
				None => api_keys::list_all( tx )?,
			};
			keys.sort_by( |a , b| ( a.created_at , &a.id ).cmp( &( b.created_at , &b.id ) ) );
			let names: std::collections::HashMap<u64 , String> =
				users::list( tx )?.into_iter().map( |user| ( user.id , user.display_name ) ).collect();
			Ok( keys
				.iter()
				.map( |key| key_row( key , names.get( &key.user_id ).map_or( "" , String::as_str ) ) )
				.collect() )
		} )
	}

	fn create_key(
		&self,
		user_id: u64,
		name: &str,
		role: &str,
		days: Option<i64>,
	) -> Result<KeyMade> {
		// With the feature off the server ignores keys altogether: refuse
		// rather than make one that cannot be used.
		self.require_api_keys()?;
		let role = Role::parse_key_role( role )
			.filter( |role| role.is_known() )
			.ok_or_else( || invalid( "role must be admin, user or viewer" ) )?;
		let lifetime = api_keys::Lifetime::from_days( days )?;
		let scope = self.enter()?;
		let ttl = self.config.auth.api_key_ttl_seconds;
		let ( created , owner_name ) = scope.store.write( |tx| {
			users::get( tx , user_id )?.ok_or_else( || no_user( user_id ) )?;
			let new = api_keys::NewKey { name: name.to_string() , role , lifetime };
			let created = api_keys::create_for_user( tx , &By::Operator , user_id , ttl , new )?;
			let owner_name = owner_of( tx , user_id , "" )?;
			Ok( ( created , owner_name ) )
		} )?;
		Ok( KeyMade {
			key: key_row( &created.key , &owner_name ),
			credential: shown( &scope , &created.credential ),
		} )
	}

	fn portal_connect( &self , name: &str , days: i64 ) -> Result<KeyMade> {
		self.require_api_keys()?;
		if !self.config.auth.portal {
			return Err( conflict(
				"ProjectPortal is switched off on this server (auth.portal: false)",
			)
			.into() );
		}
		if !( 1..=365 ).contains( &days ) {
			return Err( invalid( "days must be 1-365" ).into() );
		}
		let scope = self.enter()?;
		let name = name.trim().to_string();
		let by = By::Operator;
		let ( created , account ) = scope.store.write( |tx| {
			let found = users::list( tx )?
				.into_iter()
				.find( |user| user.is_service() && user.display_name == name );
			let account = match found {
				Some( account ) => account,
				None => users::create_service( tx , &by , &name , false )?,
			};
			let created = api_keys::create_for_service(
				tx,
				&by,
				account.id,
				&account.display_name,
				true,
				days * 24 * 3600,
			)?;
			Ok( ( created , account ) )
		} )?;
		Ok( KeyMade {
			key: key_row( &created.key , &account.display_name ),
			credential: shown( &scope , &created.credential ),
		} )
	}

	fn revoke_key( &self , key_id: &str ) -> Result<KeyRow> {
		let scope = self.enter()?;
		scope.store.write( |tx| {
			api_keys::get_any( tx , key_id )?.ok_or_else( || no_key( key_id ) )?;
			let ended = api_keys::revoke( tx , &By::Operator , key_id )?;
			let name = owner_of( tx , ended.key.user_id , "" )?;
			Ok( key_row( &ended.key , &name ) )
		} )
	}

	/// A shell has no Undo, so the record goes at once (DATA-18).
	fn delete_key( &self , key_id: &str ) -> Result<KeyRow> {
		let scope = self.enter()?;
		scope.store.write( |tx| {
			let key = api_keys::get_any( tx , key_id )?.ok_or_else( || no_key( key_id ) )?;
			let name = owner_of( tx , key.user_id , "" )?;
			api_keys::delete_for_good( tx , key_id )?;
			Ok( key_row( &key , &name ) )
		} )
	}

	fn create_invite( &self , user_id: u64 , label: &str , uses: i64 , days: i64 ) -> Result<InviteMade> {
		let scope = self.enter()?;
		// Made as that admin: it stops working when they are disabled or demoted.
		let by = By::Account { id: user_id , key: String::new() };
		let created = scope.store.write( |tx| {
			users::get( tx , user_id )?.ok_or_else( || no_user( user_id ) )?;
			let new = NewInviteLink { label: label.to_string() , places: uses , days , role: None };
			invite_links::create( tx , &by , new )
		} )?;
		Ok( InviteMade {
			label: created.link.label.clone(),
			places: created.link.max_uses,
			expires_at: created.link.expires_at,
			credential: shown( &scope , &created.credential ),
		} )
	}

	fn import_posts( &self , ask: &ImportAsk ) -> Result<Vec<import::Outcome>> {
		let scope = self.enter()?;
		scope.store.read( |tx| users::get( tx , ask.user_id )?.ok_or_else( || no_user( ask.user_id ).into() ) )?;
		let limits = import::Limits {
			image: self.config.social.max_image_bytes.max( 0 ) as u64,
			video: self.config.social.max_video_bytes.max( 0 ) as u64,
			quota: self.config.files.quota_bytes_per_user.max( 0 ) as u64,
		};
		import::run( &scope.store , &crate::social::dirs( &scope ) , limits , ask.user_id , &ask.posts )
	}

	fn open_posts( &self , ask: &OpenPostsAsk ) -> Result<PostsOpened> {
		let scope = self.enter()?;
		scope.store.read( |tx| users::get( tx , ask.user_id )?.ok_or_else( || no_user( ask.user_id ).into() ) )?;
		Ok( PostsOpened { count: import::open_up( &scope.store , ask.user_id , ask.dry_run )? } )
	}

	fn backup( &self , ask: &BackupAsk ) -> Result<BackupDone> {
		archive::backup( self.registry , self.layout , self.key , ask )
	}

	fn restore_instance( &self , ask: &RestoreInstanceAsk ) -> Result<InstanceRestoreDone> {
		let from = Path::new( &ask.from );
		if !from.is_absolute() {
			return Err( invalid( "from must be an absolute path" ).into() );
		}
		if let Some( instance ) = ask.instance.as_deref()
			&& !is_iid( instance )
		{
			return Err( invalid( "instance must be an instance id" ).into() );
		}
		let old = ask
			.key
			.as_deref()
			.map( |text| {
				Key::parse( text ).map_err( |_| {
					invalid( "the key file does not hold a key: 64 hexadecimal characters" )
				} )
			} )
			.transpose()?;
		archive::restore_instance( self.registry , self.key , from , ask.instance.as_deref() , old )
	}
}

fn no_key( id: &str ) -> crate::errors::Refusal {
	not_found( format!( "no api key with id {id}" ) )
}

fn login_made( scope: &Scope , user: UserRow , issued: &login_tokens::Issued ) -> LoginMade {
	LoginMade {
		user,
		credential: shown( scope , &issued.credential ),
		max_uses: issued.link.allowed_uses(),
		expires_at: issued.link.expires_at,
	}
}

/// The databases opened from the files, for when no server runs.
pub struct Opened {
	pub registry: Registry,
	pub layout: Layout,
	pub key: Key,
	pub config: Arc<Config>,
}

impl Opened {
	/// Opens `control.db` and settles its owner (AUTH-25, CLI-12).
	pub fn open( layout: Layout , key: Key , config: Arc<Config> ) -> Result<Opened> {
		let options = Options {
			root: key.clone(),
			encrypt: config.server.encrypt_at_rest,
			migrations: CONTROL_MIGRATIONS,
		};
		let path = layout.control_database();
		let control = Arc::new( Store::open( &path , &options )? );
		control.write( owner::ensure_owner )?;
		let max_open = usize::try_from( config.instances.max_open ).unwrap_or( 1 );
		let registry = Registry::load(
			control,
			&layout.app_dir,
			key.clone(),
			config.server.encrypt_at_rest,
			max_open,
		)?;
		Ok( Opened { registry , layout , key , config } )
	}

	pub fn backend( &self , named: &str ) -> Direct<'_> {
		let route = format!(
			"database directly in {}{}",
			self.layout.app_dir.display(),
			super::scope_note( named )
		);
		Direct::new( &self.registry , &self.layout , &self.key , self.config.clone() , named , route )
	}
}
