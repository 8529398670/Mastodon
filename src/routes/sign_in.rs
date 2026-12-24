use macros::{ route , schema };

use super::types::*;
use crate::errors::Result;
use crate::errors::invalid;
use crate::http::Ctx;
use crate::instances::Scope;
use crate::models::sessions::{ self , SignIn as Entered };
use crate::models::{ User , login_tokens , users };
use crate::security;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{ Arc , LazyLock , Mutex };

use crate::models::attempts::AttemptGuard;

use crate::models::passwords::PasswordGuards;

/// The limits on wrong guesses of one instance. Each instance has its own, so
/// a typed name or a user id in one never counts against another (AUTH-44,
/// AUTH-51, AUTH-37). They live in memory only (AUTH-54).
pub( super ) struct Guesses {
	pub passwords: PasswordGuards,
	pub two_factor: AttemptGuard,
	pub pin: AttemptGuard,
}

static GUESSES: LazyLock<Mutex<HashMap<String , Arc<Guesses>>>> =
	LazyLock::new( || Mutex::new( HashMap::new() ) );

/// The guess limits of the instance with this id.
pub( super ) fn guesses( scope_id: &str ) -> Arc<Guesses> {
	let mut all = GUESSES.lock().unwrap_or_else( |p| p.into_inner() );
	all.entry( scope_id.to_string() )
		.or_insert_with( || {
			Arc::new( Guesses {
				passwords: PasswordGuards::new(),
				two_factor: AttemptGuard::for_guesses(),
				pin: AttemptGuard::for_guesses(),
			} )
		} )
		.clone()
}

/// Runs a write that may check a two-factor code under the account's guess
/// limit (AUTH-51); without two-factor it is a plain write. Both arms are in
/// the unpruned template, so the second is unreachable there.
#[allow( unreachable_code )]
pub( super ) fn code_guarded<R>(
	scope: &Scope,
	user_id: u64,
	work: impl FnOnce( &crate::db::Tx ) -> Result<R>,
) -> Result<R> {
	return crate::models::two_factor::guarded(
		&scope.store,
		&guesses( &scope.id ).two_factor,
		user_id,
		work,
	);
}

/// A credential for the browser or a caller: its scope, a dot, then the
/// credential (AUTH-5).
pub( super ) fn whole( scope: &Scope , credential: &str ) -> String {
	format!( "{}.{credential}" , scope.id )
}

/// Gives the browser what the first factor led to. A session replaces the one
/// the browser held, in whichever instance that was (AUTH-10). A challenge
/// answers the string to send back with the code, with the scope on it.
pub( super ) fn finish( c: &Ctx , scope: &Scope , entered: &Entered ) -> Result<Option<String>> {
	match entered {
		Entered::Session( created ) => {
			security::end_cookie_session( &c.app , &c.headers )?;
			c.set_session_cookie( &whole( scope , &created.credential ) );
			record_client( c , scope , &created.session.id );
			Ok( None )
		}
		Entered::Challenge( issued ) => Ok( Some( whole( scope , &issued.credential ) ) ),
	}
}

/// Notes where a new session came from (AUTH-13). The session works without it.
pub( super ) fn record_client( c: &Ctx , scope: &Scope , session_id: &str ) {
	let ip = c.ip.to_string();
	let _ = scope.store.write( |tx| sessions::record_client( tx , session_id , &ip , c.user_agent() ) );
}

/// How a sign-in went, for the log: the message and its detail. A session
/// opened through a link an admin reissued says who (AUTH-19).
pub( super ) fn how(
	scope: &Scope,
	entered: &Entered,
	signed: &str,
	waiting: &str,
) -> ( String , serde_json::Value ) {
	let issuer = |id: u64| -> Option<String> {
		if id == 0 {
			return None;
		}
		scope.store.read( |tx| users::get( tx , id ) ).ok().flatten().map( |user| user.display_name )
	};
	match entered {
		Entered::Session( created ) => match issuer( created.session.issued_by ) {
			Some( name ) if signed == "signed in with a login link" => (
				format!( "signed in with a link issued by {name}" ),
				json!( { "issued_by": created.session.issued_by } ),
			),
			Some( name ) => (
				format!( "{signed}, through a link issued by {name}" ),
				json!( { "issued_by": created.session.issued_by } ),
			),
			None => ( signed.to_string() , json!( {} ) ),
		},
		Entered::Challenge( _ ) => ( waiting.to_string() , json!( {} ) ),
	}
}

/// Writes an entry about someone who has no session yet (the actor is `user`,
/// or nobody). Sign-in is Auth; `warn` is for refusals (LOG-6).
pub( super ) fn audit_as(
	c: &Ctx,
	scope: &Scope,
	user: Option<&User>,
	warn: bool,
	message: &str,
	detail: serde_json::Value,
) {
	use crate::logs::{ Actor , Entry , Kind , Level };

	let actor = match user {
		Some( user ) => Actor {
			user_id: user.id,
			name: user.display_name.clone(),
			role: user.role.to_string(),
			method: "session".into(),
			key_id: String::new(),
			key_name: String::new(),
		},
		None => Actor::anonymous(),
	};
	let level = if warn { Level::Warn } else { Level::Info };
	let entry = Entry::new( Kind::Auth , level , message )
		.with_request_id( &c.id )
		.with_actor( actor )
		.with_origin( c.ip.to_string() , c.user_agent() )
		.with_detail( detail.clone() );
	c.app.log( scope , entry );
}

/// The answer to a sign-in step: done, or a code is asked for.
pub( super ) fn answer( challenge: Option<String> ) -> SignIn {
	match challenge {
		Some( challenge ) => SignIn::NeedsCode( NeedsCode { challenge , two_factor: true } ),
		None => SignIn::Done( SignInDone { ok: true } ),
	}
}

#[schema]
pub struct RedeemLoginLinkIn {
	pub credential: String,
}

#[route(
	"POST /api/login",
	summary = "Redeem a login link",
	tag = "Sign-in",
	access = PUBLIC,
)]
fn redeem_login_link( c: &Ctx , input: RedeemLoginLinkIn ) -> Result<SignIn> {
	let Some( ( scope , credential ) ) = security::open_scope( &c.app , &input.credential )? else {
		return Err( invalid( "invalid login link" ).into() );
	};
	let scope = c.bind( scope );
	let policy = security::policy( &c.config() );
	let redeemed = match login_tokens::redeem( &scope.store , &policy , credential , None ) {
		Ok( redeemed ) => redeemed,
		Err( err ) => {
			audit_as( c , &scope , None , true , "login link refused" , json!( {} ) );
			return Err( err );
		}
	};
	let ( message , detail ) = how(
		&scope,
		&redeemed.sign_in,
		"signed in with a login link",
		"login link accepted, waiting for a code",
	);
	audit_as( c , &scope , Some( &redeemed.user ) , false , &message , detail );
	Ok( answer( finish( c , &scope , &redeemed.sign_in )? ) )
}
