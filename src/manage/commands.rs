//! Each command once (CLI-9), against [`Backend`]. What is printed on stdout
//! is the answer; links and keys go through `banner` so scripts find them
//! (OPS-18).

use std::io::Write;
use std::path::Path;

use anyhow::bail;

use super::Env;
use super::archive;
use super::args::{ self , Flags };
use super::backend::{ Backend , Ended , KeyRow , LoginMade , UserRow };
use super::backend::{ BackupAsk , OpenPostsAsk , RestoreInstanceAsk };
use crate::banner;
use crate::config::layout::{ self , Address };
use crate::encryption::Key;
use crate::errors::Result;
use crate::models::login_tokens::LoginToken;
use crate::time::Time;

const NAME_MAX: usize = 80;

/// Runs the account command `name`.
pub fn run( name: &str , flags: &Flags , backend: &dyn Backend , env: &Env ) -> Result<()> {
	let address = address_of( env );
	match name {
		"bootstrap-admin" => bootstrap_admin( flags , backend , &address ),
		"create-login" => create_login( flags , backend , &address ),
		"reissue-login" => reissue_login( flags , backend , &address ),
		"list-instances" => list_instances( backend ),
		"set-address" => set_address( flags , backend ),
		"list-users" => list_users( backend ),
		"set-disabled" => set_disabled( flags , backend ),
		"revoke-access" => revoke_access( flags , backend ),
		"reset-2fa" => reset_2fa( flags , backend ),
		"delete-user" => delete_user( flags , backend ),
		"transfer-owner" => transfer_owner( flags , backend ),
		"list-keys" => list_keys( flags , backend ),
		"create-key" => create_key( flags , backend , &address ),
		"portal-connect" => portal_connect( flags , backend , &address ),
		"revoke-key" => revoke_key( flags , backend ),
		"delete-key" => delete_key( flags , backend ),
		"create-invite" => create_invite( flags , backend , &address , env ),
		"import-posts" => super::import::run( flags , backend ),
		"open-posts" => open_posts( flags , backend ),
		"backup" => backup( flags , backend ),
		"restore-instance" => restore_instance( flags , backend , env.instance.as_deref() ),
		other => bail!( "unknown command `{other}`" ),
	}
}

/// Links point at the address the host reaches; inside the container that is
/// the published port (CFG-52).
fn address_of( env: &Env ) -> Address {
	if crate::config::IN_CONTAINER {
		layout::docker_address( &env.config )
	} else {
		layout::server_address( &env.config )
	}
}

fn role_word( row: &UserRow ) -> &str {
	&row.role
}

fn bootstrap_admin( flags: &Flags , backend: &dyn Backend , address: &Address ) -> Result<()> {
	let name = flags.text( "name" ).unwrap_or( "Admin" ).trim().to_string();
	check_name( &name )?;
	if !flags.is_on( "force" ) {
		let has_admin = backend
			.users()?
			.iter()
			.any( |user| user.role == "admin" && !user.disabled && user.kind != "service" );
		if has_admin {
			bail!( "an admin already exists: this makes the first one. Add --force to make another" );
		}
	}
	let made = backend.create_user( &name , "admin" , Default::default() )?;
	show_login( address , &format!( "admin #{} \"{}\"" , made.user.id , made.user.display_name ) , &made );
	Ok( () )
}

fn check_name( name: &str ) -> Result<()> {
	let length = name.chars().count();
	if length == 0 || length > NAME_MAX {
		bail!( "--name must be 1 to {NAME_MAX} characters" );
	}
	Ok( () )
}

fn create_login( flags: &Flags , backend: &dyn Backend , address: &Address ) -> Result<()> {
	let name = flags.required( "name" )?.trim().to_string();
	check_name( &name )?;
	let role = flags.text( "role" ).unwrap_or( "user" );
	if !matches!( role , "admin" | "user" | "viewer" ) {
		bail!( "--role must be admin, user or viewer" );
	}
	let made = backend.create_user( &name , role , args::link( flags )? )?;
	let label = format!( "{} #{} \"{}\"" , made.user.role , made.user.id , made.user.display_name );
	show_login( address , &label , &made );
	Ok( () )
}

fn reissue_login( flags: &Flags , backend: &dyn Backend , address: &Address ) -> Result<()> {
	let id = flags.user_id()?;
	let made = backend.reissue_login( id , args::link( flags )? )?;
	let label = format!( "{} #{} \"{}\"" , made.user.role , made.user.id , made.user.display_name );
	show_login( address , &label , &made );
	Ok( () )
}

/// The block `scripts/login.sh` looks for.
fn show_login( address: &Address , label: &str , made: &LoginMade ) {
	let link = LoginToken {
		unlimited: made.max_uses.is_none(),
		max_uses: made.max_uses.unwrap_or( 0 ),
		expires_at: made.expires_at,
		..LoginToken::default()
	};
	banner::login_link( address , label , &made.credential , &link );
}

fn list_instances( backend: &dyn Backend ) -> Result<()> {
	let instances = backend.instances()?;
	if instances.is_empty() {
		println!( "no instances" );
	}
	for row in &instances {
		println!( "{}" , format!( "{:<14} {:<30} {:<9} {}" , row.iid , row.name , row.status , row.address ).trim_end() );
	}
	Ok( () )
}

fn set_address( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	let address = match ( flags.text( "address" ) , flags.is_on( "clear" ) ) {
		( Some( address ) , false ) if !address.trim().is_empty() => address,
		( None , true ) => "",
		_ => bail!( "give --address <host name>, or --clear to take it away" ),
	};
	let row = backend.set_address( address )?;
	if row.address.is_empty() {
		println!( "{} has no address of its own" , row.name );
	} else {
		println!( "{} is at {}" , row.name , row.address );
	}
	Ok( () )
}

fn list_users( backend: &dyn Backend ) -> Result<()> {
	let users = backend.users()?;
	if users.is_empty() {
		println!( "no users" );
		return Ok( () );
	}
	for user in &users {
		let state = if user.disabled { "disabled" } else { "active" };
		let owner = if user.owner { ", owner" } else { "" };
		println!( "{:<6} {:<30} {:<8} {state}{owner}" , user.id , user.display_name , role_word( user ) );
	}
	Ok( () )
}

fn set_disabled( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	let id = flags.user_id()?;
	// `--enable` wins; `--disabled=false` is the old spelling (CLI-9).
	let disabled = if flags.is_on( "enable" ) {
		false
	} else {
		match flags.text( "disabled" ) {
			None => true,
			Some( word ) => match word {
				"1" | "t" | "T" | "TRUE" | "true" | "True" => true,
				"0" | "f" | "F" | "FALSE" | "false" | "False" => false,
				_ => bail!( "--disabled must be true or false, not `{word}`" ),
			},
		}
	};
	let user = backend.set_disabled( id , disabled )?;
	println!( "user #{} ({}) disabled={}" , user.id , user.display_name , user.disabled );
	Ok( () )
}

fn ended_words( ended: &Ended ) -> String {
	format!(
		"{} sessions, {} login links and {} API keys",
		ended.sessions , ended.login_links , ended.api_keys
	)
}

fn revoke_access( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	let id = flags.user_id()?;
	let ended = backend.revoke_access( id )?;
	println!( "user #{id}: ended {}" , ended_words( &ended ) );
	println!( "To let them back in: {} manage reissue-login --user-id {id}" , crate::config::slug() );
	Ok( () )
}

fn reset_2fa( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	let id = flags.user_id()?;
	backend.reset_two_factor( id )?;
	println!( "two-factor sign-in reset for user #{id}; they can set it up again" );
	Ok( () )
}

fn delete_user( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	let id = flags.user_id()?;
	if !flags.is_on( "yes" ) {
		bail!( "this deletes user #{id} and everything of theirs: add --yes to go ahead" );
	}
	let ended = backend.delete_user( id )?;
	println!( "user #{id} deleted, with {}" , ended_words( &ended ) );
	Ok( () )
}

fn transfer_owner( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	let id = flags.user_id()?;
	let user = backend.transfer_owner( id )?;
	println!( "user #{} ({}) is now the owner" , user.id , user.display_name );
	Ok( () )
}

fn when( time: Option<Time> ) -> String {
	time.map_or( "-".into() , banner::local )
}

fn list_keys( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	let user_id = flags.text( "user-id" ).map( |_| flags.user_id() ).transpose()?;
	let keys = backend.keys( user_id )?;
	if keys.is_empty() {
		println!( "no api keys" );
		return Ok( () );
	}
	println!(
		"{:<16} {:<24} {:<8} {:<24} {:<8} {:<17} EXPIRES",
		"KEY ID" , "NAME" , "ROLE" , "OWNER" , "STATUS" , "LAST USED"
	);
	for key in &keys {
		println!(
			"{:<16} {:<24} {:<8} {:<24} {:<8} {:<17} {}",
			key.id,
			key.name,
			key.role,
			format!( "#{} {}" , key.user_id , key.display_name ),
			key.status,
			when( key.last_used_at ),
			key.expires_at.map_or( "never".into() , banner::local )
		);
	}
	Ok( () )
}

fn key_label( key: &KeyRow ) -> String {
	format!(
		"{}-scoped \"{}\" for #{} \"{}\" (key id {})",
		key.role , key.name , key.user_id , key.display_name , key.id
	)
}

fn create_key( flags: &Flags , backend: &dyn Backend , address: &Address ) -> Result<()> {
	let id = flags.user_id()?;
	let name = flags.required( "name" )?.trim().to_string();
	let role = flags.text( "role" ).unwrap_or( "user" );
	if !matches!( role , "admin" | "user" | "viewer" ) {
		bail!( "--role must be admin, user or viewer" );
	}
	let days = flags.number( "days" )?;
	if days.is_some_and( |days| !( 0..=3650 ).contains( &days ) ) {
		bail!( "--days must be 0 (never) to 3650" );
	}
	let made = backend.create_key( id , &name , role , days )?;
	banner::api_key( address , &key_label( &made.key ) , &made.credential , made.key.expires_at );
	Ok( () )
}

fn portal_connect( flags: &Flags , backend: &dyn Backend , address: &Address ) -> Result<()> {
	let name = flags.text( "name" ).unwrap_or( "ProjectPortal" ).trim().to_string();
	check_name( &name )?;
	let days = flags.number( "days" )?.unwrap_or( 365 );
	if !( 1..=365 ).contains( &days ) {
		bail!( "--days must be 1 to 365" );
	}
	let made = backend.portal_connect( &name , days )?;
	let label =
		format!( "ProjectPortal connection \"{}\" (key id {})" , made.key.display_name , made.key.id );
	banner::api_key( address , &label , &made.credential , made.key.expires_at );
	Ok( () )
}

fn revoke_key( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	let id = flags.required( "key-id" )?;
	let key = backend.revoke_key( id )?;
	println!( "key {} revoked (\"{}\", user #{})" , key.id , key.name , key.user_id );
	Ok( () )
}

fn delete_key( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	let id = flags.required( "key-id" )?;
	let key = backend.delete_key( id )?;
	println!( "key {} deleted (\"{}\", user #{})" , key.id , key.name , key.user_id );
	Ok( () )
}

fn create_invite( flags: &Flags , backend: &dyn Backend , address: &Address , env: &Env ) -> Result<()> {
	let id = flags.user_id()?;
	let label = flags.required( "label" )?.trim().to_string();
	let uses = flags.number( "uses" )?.unwrap_or( 10 );
	let days = flags.number( "days" )?.unwrap_or( 30 );
	if !( 1..=1000 ).contains( &uses ) {
		bail!( "--uses must be 1 to 1000" );
	}
	if !( 1..=365 ).contains( &days ) {
		bail!( "--days must be 1 to 365" );
	}
	let made = backend.create_invite( id , &label , uses , days )?;
	if !env.config.auth.invite_links {
		eprintln!(
			"[manage] note: auth.invite_links is false, so this link does nothing until it is on"
		);
	}
	banner::invite_link( address , &made.label , &made.credential , made.expires_at );
	Ok( () )
}

fn open_posts( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	let ask = OpenPostsAsk { user_id: flags.user_id()? , dry_run: !flags.is_on( "yes" ) };
	let count = backend.open_posts( &ask )?.count;
	if ask.dry_run {
		println!( "{count} imported followers-only posts would become public: add --yes to go ahead" );
	} else {
		println!( "{count} imported followers-only posts are now public" );
	}
	Ok( () )
}

fn backup( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	// The server's folder is not this one: a relative path means here.
	let out = match flags.text( "out" ) {
		Some( out ) => {
			let path = Path::new( out );
			let full = if path.is_absolute() {
				path.to_path_buf()
			} else {
				std::env::current_dir()?.join( path )
			};
			Some( full.display().to_string() )
		}
		None => None,
	};
	let done = backend.backup( &BackupAsk { out , include_key: flags.is_on( "include-key" ) } )?;
	println!( "backup written: {} ({} bytes)" , done.path , done.bytes );
	if done.contains_key {
		println!( "It holds secret.key: keep it as private as the key itself." );
	} else if done.encrypt_at_rest {
		println!(
			"It does not hold secret.key (fingerprint {}): keep a copy of the key apart, or the data cannot be read.",
			done.key_fingerprint
		);
	}
	Ok( () )
}

fn key_from_file( path: Option<&str> ) -> Result<Option<Key>> {
	path.map( |path| crate::config::secret::read( Path::new( path ) ) ).transpose()
}

fn restore_instance( flags: &Flags , backend: &dyn Backend , instance: Option<&str> ) -> Result<()> {
	let from = flags.required( "from" )?;
	if !flags.is_on( "yes" ) {
		bail!( "this replaces the instance's data with the export: add --yes to go ahead" );
	}
	if instance == Some( crate::instances::CONTROL ) {
		bail!( "--instance must be the instance id the export is of, not c" );
	}
	let from = std::fs::canonicalize( from )
		.map_err( |err| anyhow::anyhow!( "cannot read the export {from}: {err}" ) )?;
	let key = key_from_file( flags.text( "key-file" ) )?.map( |key| key.to_hex() );
	let done = backend.restore_instance( &RestoreInstanceAsk {
		from: from.display().to_string(),
		instance: instance.map( str::to_string ),
		key,
	} )?;
	println!( "instance {} restored from {}" , done.iid , from.display() );
	println!( "The data it had is kept in {}" , done.set_aside );
	println!(
		"Links, keys and sessions are what the export held: any revoked since it was made work again."
	);
	if done.rekeyed {
		println!( "The export was made with another key; it was re-sealed with this server's key." );
	}
	if done.was_archived {
		println!( "The instance was archived: it is back and active." );
	}
	Ok( () )
}

/// `restore`: needs the server stopped (BAK-7).
pub fn restore( env: &Env , flags: &Flags ) -> Result<()> {
	let from = flags.required( "from" )?;
	if !flags.is_on( "yes" ) {
		bail!( "this replaces ALL data with the backup: add --yes to go ahead" );
	}
	stopped( env )?;
	let started = crate::config::start( archive::finish_rotation )?;
	let old = key_from_file( flags.text( "key-file" ) )?;
	let done = archive::restore(
		&started.layout,
		&started.key,
		started.live.current().server.encrypt_at_rest,
		Path::new( from ),
		old,
	)?;
	println!( "restored the backup made {}" , banner::local( done.made_at ) );
	for path in &done.set_aside {
		println!( "The data it replaced is kept in {}" , path.display() );
	}
	if let Some( copy ) = &done.config_copy {
		println!( "The backup's config.yaml is kept beside it as {}" , copy.display() );
	}
	if done.rekeyed {
		println!( "The backup was made with another key; its data was re-sealed with this one." );
	}
	for problem in &done.log_problems {
		eprintln!( "[manage] log: {problem}" );
	}
	println!( "Start the server again." );
	Ok( () )
}

/// `rotate-key` (CRYPTO-25). With `--new-key-file` the container's caller
/// swaps the key in, and running it again finishes a cut-short rotation
/// (CRYPTO-30), so the usual finish-or-refuse step is left out.
pub fn rotate_key( env: &Env , flags: &Flags ) -> Result<()> {
	if !flags.is_on( "yes" ) {
		bail!( "this re-seals every record, file and log with a new key: add --yes to go ahead" );
	}
	stopped( env )?;
	let new_file = flags.text( "new-key-file" );
	let pending = env.layout.rotation_pending();
	let ( layout , key , encrypt ) = match new_file {
		Some( _ ) => {
			let key = crate::config::secret::read( &env.location.secret_file )?;
			( env.layout.clone() , key , env.config.server.encrypt_at_rest )
		}
		None => {
			let started = crate::config::start( archive::finish_rotation )?;
			let finished = pending;
			if finished {
				println!(
					"That finished the rotation that was cut short. Run this again to rotate once more."
				);
				return Ok( () );
			}
			( started.layout , started.key , started.live.current().server.encrypt_at_rest )
		}
	};
	let done = archive::rotate( &layout , &key , encrypt , new_file.map( Path::new ) )?;
	if pending && new_file.is_some() {
		println!( "finished the rotation to key {} that was cut short" , done.new_fingerprint );
	} else {
		println!(
			"rotated {} databases and {} log files: key {} is now {}",
			done.databases , done.log_files , done.old_fingerprint , done.new_fingerprint
		);
	}
	match ( &done.retired , done.data_only ) {
		( _ , true ) => println!( "Now swap the key file for the new one, then start the server." ),
		( Some( path ) , _ ) => println!( "The old key is kept in {}" , path.display() ),
		_ => {}
	}
	std::io::stdout().flush()?;
	Ok( () )
}

/// Refuses while a server holds the databases (CLI-19).
fn stopped( env: &Env ) -> Result<()> {
	if archive::server_is_running( &env.layout ) {
		bail!( "the server is running -- stop it first" );
	}
	Ok( () )
}
