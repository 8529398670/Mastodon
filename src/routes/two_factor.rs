use macros::{ route , schema };

use super::account::own_session_only;
use super::sign_in::{ audit_as , finish , guesses , how };
use crate::errors::Result;
use crate::errors::{ as_refusal , invalid };
use crate::http::Ctx;
use crate::models::sessions::SignIn as Entered;
use crate::models::two_factor as model;
use crate::security;
use serde_json::json;

use crate::logs::Kind;

#[schema]
pub struct ConfirmTwoFactorIn {
	pub code: String,
}

#[schema]
pub struct ConfirmTwoFactorOut {
	pub recovery_codes: Vec<String>,
}

#[route(
	"POST /api/account/two-factor/confirm",
	summary = "Turn two-factor on",
	tag = "Account",
	access = SESSION_ONLY,
	feature = "two_factor",
	errors = [ 409 ],
)]
fn confirm_two_factor( c: &Ctx , input: ConfirmTwoFactorIn ) -> Result<ConfirmTwoFactorOut> {
	own_session_only( c )?;
	let user_id = c.user_id()?;
	let keep = c.actor()?.session().map( |session| session.id.clone() );
	let scope = c.scope()?;
	let codes = model::setup_confirm(
		&scope.store,
		&guesses( &scope.id ).two_factor,
		user_id,
		&input.code,
		keep.as_deref(),
	)?;
	c.audit( Kind::Auth , "two-factor sign-in turned on" , json!( {} ) );
	Ok( ConfirmTwoFactorOut { recovery_codes: codes } )
}

#[schema]
pub struct DisableTwoFactorIn {
	pub code: String,
}

#[schema]
pub struct DisableTwoFactorOut {
	pub ok: bool,
}

#[route(
	"POST /api/account/two-factor/disable",
	summary = "Turn two-factor off",
	tag = "Account",
	access = SESSION_ONLY,
	feature = "two_factor",
	errors = [ 409 ],
)]
fn disable_two_factor( c: &Ctx , input: DisableTwoFactorIn ) -> Result<DisableTwoFactorOut> {
	own_session_only( c )?;
	let user_id = c.user_id()?;
	let scope = c.scope()?;
	model::disable( &scope.store , &guesses( &scope.id ).two_factor , user_id , &input.code )?;
	c.audit( Kind::Auth , "two-factor sign-in turned off" , json!( {} ) );
	Ok( DisableTwoFactorOut { ok: true } )
}

#[schema]
pub struct StartTwoFactorOut {
	pub secret: String,
}

#[route(
	"POST /api/account/two-factor/start",
	summary = "Begin two-factor setup",
	tag = "Account",
	access = SESSION_ONLY,
	feature = "two_factor",
	errors = [ 409 ],
)]
fn start_two_factor( c: &Ctx ) -> Result<StartTwoFactorOut> {
	own_session_only( c )?;
	let user_id = c.user_id()?;
	let setup = c.store()?.write( |tx| model::setup_start( tx , user_id ) )?;
	Ok( StartTwoFactorOut { secret: setup.secret } )
}

#[schema]
pub struct FinishSignInIn {
	pub challenge: String,
	pub code: String,
}

#[schema]
pub struct FinishSignInOut {
	pub ok: bool,
}

#[route(
	"POST /api/login/two-factor",
	summary = "Finish a sign-in with a code",
	tag = "Sign-in",
	access = PUBLIC,
	feature = "two_factor",
	no_switch,
)]
fn finish_sign_in( c: &Ctx , input: FinishSignInIn ) -> Result<FinishSignInOut> {
	let Some( ( scope , credential ) ) = security::open_scope( &c.app , &input.challenge )? else {
		return Err( invalid( "challenge_invalid" ).into() );
	};
	let scope = c.bind( scope );
	let policy = security::policy( &c.config() );
	let guard = guesses( &scope.id );
	let signed = match model::complete_sign_in(
		&scope.store,
		&policy,
		&guard.two_factor,
		credential,
		&input.code,
		None,
	) {
		Ok( signed ) => signed,
		Err( err ) => {
			if as_refusal( &err ).is_some_and( |refusal| refusal.message == "two_factor_wrong" ) {
				audit_as( c , &scope , None , true , "wrong two-factor code" , json!( {} ) );
			}
			return Err( err );
		}
	};
	let by = if signed.used_recovery_code {
		"signed in with a recovery code"
	} else {
		"signed in with a two-factor code"
	};
	let entered = Entered::Session( signed.created );
	let ( message , detail ) = how( &scope , &entered , by , "" );
	audit_as( c , &scope , Some( &signed.user ) , false , &message , detail );
	finish( c , &scope , &entered )?;
	Ok( FinishSignInOut { ok: true } )
}
