use macros::{ route , schema };

use super::account::own_session_only;
use super::sign_in::{ answer , audit_as , code_guarded , finish , guesses , how };
use super::types::*;
use crate::db::USERS;
use crate::encryption;
use crate::errors::Result;
use crate::errors::not_found;
use crate::http::Ctx;
use crate::instances::Scope;
use crate::models::passwords::{ self as model , Login };
use crate::models::sessions::SignIn as Entered;
use crate::models::{ User , users };
use crate::{ pages , security };
use serde_json::json;

use crate::logs::Kind;

use crate::models::two_factor;

/// The instance a password form is for: the one the `instance_hint` cookie
/// names, else the one whose address this is, else the only one there is
/// (INST-19).
fn hinted_scope( c: &Ctx ) -> Option<Scope> {
	let own = || c.app.instances.at_address( &c.host() ).map( |row| row.iid );
	let hint = pages::hint( c ).or_else( own ).or_else( || {
		let mut active = c.app.instances.active();
		( active.len() == 1 ).then( || active.remove( 0 ).iid )
	} )?;
	c.app.instances.enter( &hint ).ok().flatten()
}

/// The salt an unknown instance shows: what a real one would look like, and
/// the same every time for the same name (INST-19).
fn stand_in_salt( c: &Ctx , scope: &str ) -> String {
	let key = c.app.root_key().subkey( "fake-salt" ).to_hex();
	let mac = encryption::hmac_sha256( key.as_bytes() , scope.as_bytes() );
	encryption::base64url( &mac[ ..16 ] )
}

#[schema]
pub struct SetPasswordIn {
	#[field( omit )]
	pub code: Option<String>,
	pub password_digest: String,
	pub username: String,
}

#[schema]
pub struct SetPasswordOut {
	pub has_password: bool,
	pub ok: bool,
}

#[route(
	"POST /api/account/password",
	summary = "Set or clear your password",
	tag = "Account",
	access = SESSION_ONLY,
	feature = "passwords",
	errors = [ 409 ],
)]
fn set_password( c: &Ctx , input: SetPasswordIn ) -> Result<SetPasswordOut> {
	// An instance whose owner switched passwords off answers as if there were none (INST-32).
	if c.overrides().passwords_off {
		return Err( not_found( "not found" ).into() );
	}
	own_session_only( c )?;
	let ( user_id , keep ) = {
		let actor = c.actor()?;
		( actor.user.id , actor.session().map( |session| session.id.clone() ) )
	};
	let scope = c.scope()?;
	let clearing = input.password_digest.is_empty();
	// bcrypt is slow: done before the write (DATA-33).
	let hash = if clearing { String::new() } else { model::hash_digest( &input.password_digest )? };
	let two_factor_on = c.config().auth.two_factor;
	let work = |tx: &crate::db::Tx| -> Result<()> {
		// A change needs a code when two-factor is on (AUTH-43).
		two_factor::require_code( tx , user_id , two_factor_on , input.code.as_deref() )?;
		if clearing {
			tx.update::<User>( USERS , user_id , |user| {
				model::remove_from( user );
				Ok( () )
			} )?;
			crate::models::sessions::revoke_others( tx , user_id , keep.as_deref() )?;
			return Ok( () );
		}
		model::set( tx , user_id , &input.username , hash.clone() , keep.as_deref() )?;
		Ok( () )
	};
	code_guarded( &scope , user_id , work )?;
	let message = if clearing { "password removed" } else { "password changed" };
	c.audit( Kind::Auth , message , json!( {} ) );
	Ok( SetPasswordOut { has_password: !clearing , ok: true } )
}

#[schema]
pub struct GetLoginOptionsOut {
	pub passwords: bool,
	#[field( omit )]
	pub salt: Option<String>,
	#[field( feature = "two_factor" )]
	pub two_factor: bool,
}

#[route(
	"GET /api/login/options",
	summary = "What sign-in offers",
	tag = "Sign-in",
	access = PUBLIC,
	feature = "passwords",
	no_switch,
)]
fn get_login_options( c: &Ctx ) -> Result<GetLoginOptionsOut> {
	let config = c.config();
	let mut out = GetLoginOptionsOut {
		passwords: config.auth.passwords,
		salt: None,
		two_factor: config.auth.two_factor,
	};
	if !config.auth.passwords {
		return Ok( out );
	}
	// A live instance shows its own salt; an unknown one, or one without
	// passwords, shows a stand-in, so the two look alike (INST-19).
	let live = hinted_scope( c ).filter( |scope| !scope.instance.auth_overrides.passwords_off );
	out.salt = Some( match live {
		Some( scope ) => match scope.store.read( model::salt )? {
			Some( salt ) => salt,
			None => scope.store.write( model::ensure_salt )?,
		},
		None => stand_in_salt( c , &pages::hint( c ).unwrap_or_default() ),
	} );
	Ok( out )
}

#[schema]
pub struct PasswordLoginIn {
	pub password_digest: String,
	pub username: String,
}

#[route(
	"POST /api/login/password",
	summary = "Sign in with a password",
	tag = "Sign-in",
	access = PUBLIC,
	feature = "passwords",
)]
fn password_login( c: &Ctx , input: PasswordLoginIn ) -> Result<SignIn> {
	let config = c.config();
	// With no instance to look in, the control database stands in and the
	// password is refused after the same work (AUTH-44, INST-19).
	let found = hinted_scope( c );
	let usable = found.as_ref().is_some_and( |scope| !scope.instance.auth_overrides.passwords_off );
	let scope = c.bind( found.unwrap_or_else( || c.app.instances.control() ) );
	let guard = guesses( if usable { &scope.id } else { "" } );
	let policy = security::policy( &config );
	let address = c.ip.to_string();
	let login = Login {
		username: &input.username,
		digest: &input.password_digest,
		address: &address,
		replacing: None,
		enabled: config.auth.passwords && usable,
	};
	let entered = match model::login( &scope.store , &policy , &guard.passwords , &login ) {
		Ok( entered ) => entered,
		Err( err ) => {
			let refused =
				crate::errors::as_refusal( &err ).is_some_and( |r| r.message == "invalid_login" );
			if refused {
				audit_as( c , &scope , None , true , "password refused" , json!( {} ) );
			}
			return Err( err );
		}
	};
	let who = match &entered {
		Entered::Session( created ) => {
			scope.store.read( |tx| users::get( tx , created.session.user_id ) )?
		}
		Entered::Challenge( _ ) => None,
	};
	let ( message , detail ) =
		how( &scope , &entered , "signed in with a password" , "password accepted, waiting for a code" );
	audit_as( c , &scope , who.as_ref() , false , &message , detail );
	Ok( answer( finish( c , &scope , &entered )? ) )
}

#[schema]
pub struct SetPasswordAccessIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	#[field( error = "allowed must be true or false" )]
	pub allowed: bool,
}

#[schema]
pub struct SetPasswordAccessOut {
	pub ok: bool,
	pub password_blocked: bool,
}

#[route(
	"POST /api/owner/users/{user_id}/password-access",
	summary = "Allow or block an account's password",
	tag = "Owner",
	access = SESSION_ONLY,
	role = INSTANCE_ADMIN,
	feature = "passwords",
)]
fn set_password_access( c: &Ctx , input: SetPasswordAccessIn ) -> Result<SetPasswordAccessOut> {
	let by = c.actor()?.by();
	let blocked = !input.allowed;
	c.store()?.write( |tx| model::set_blocked( tx , &by , input.user_id , blocked ) )?;
	c.audit(
		Kind::Admin,
		"password access set",
		json!( { "user_id": input.user_id , "allowed": input.allowed } ),
	);
	Ok( SetPasswordAccessOut { ok: true , password_blocked: blocked } )
}
