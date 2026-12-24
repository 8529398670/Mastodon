//! Refusals: the answers of 4xx and 503 (HTTP-17). A function that says no
//! returns one as its error; any other error is a failure on our side, a 500
//! that says only `internal error` and is logged with the request id.

use serde_json::{ Map , Value , json };

pub use anyhow::{ Context , Error , Result };

/// The closed list of codes a client branches on.
pub mod code {
	pub const NOT_AUTHENTICATED: &str = "not_authenticated";
	pub const NOT_ADMIN: &str = "not_admin";
	pub const VIEW_ONLY: &str = "view_only";
	pub const SESSION_ONLY: &str = "session_only";
	pub const OWNER_REQUIRED: &str = "owner_required";
	pub const OWNER_PROTECTED: &str = "owner_protected";
	pub const KEY_MINTING_OFF: &str = "key_minting_off";
	pub const SERVICE_ACCOUNT: &str = "service_account";
	pub const NOT_FOUND: &str = "not_found";
	pub const INVALID: &str = "invalid";
	pub const CONFLICT: &str = "conflict";
	pub const RATE_LIMITED: &str = "rate_limited";
	pub const FORBIDDEN: &str = "forbidden";
	pub const MAINTENANCE: &str = "maintenance";
	// Instances (INST).
	pub const OWNER_SEAT: &str = "owner_seat";
	pub const INSTANCE_FULL: &str = "instance_full";
	pub const INSTANCE_QUOTA: &str = "instance_quota";
	pub const INSTANCE_OFFLINE: &str = "instance_offline";
	pub const INSTANCE_PURGED: &str = "instance_purged";
	pub const TWO_FACTOR_NEEDED: &str = "two_factor_needed";
	// Moving an account (AUTH-80).
	pub const BAD_BUNDLE: &str = "bad_bundle";
	pub const FORMAT_UNSUPPORTED: &str = "format_unsupported";
	pub const APP_MISMATCH: &str = "app_mismatch";
	pub const UNKNOWN_PART: &str = "unknown_part";
	pub const TOO_LARGE: &str = "too_large";
}

/// An answer that is not a success, as the caller gets it.
#[derive( Debug , Clone , thiserror::Error )]
#[error( "{message}" )]
pub struct Refusal {
	pub status: u16,
	pub message: String,
	pub code: Option<&'static str>,
	pub field: Option<String>,
	/// Other members of the body, beside `error` and `code`.
	pub extra: Map<String , Value>,
	pub retry_after: Option<u64>,
	/// The request itself is wrong, rather than a value in it.
	pub malformed: bool,
}

/// A refusal with the code its status implies.
pub fn refuse( status: u16 , message: impl Into<String> ) -> Refusal {
	Refusal {
		status,
		message: message.into(),
		code: None,
		field: None,
		extra: Map::new(),
		retry_after: None,
		malformed: false,
	}
}

pub fn invalid( message: impl Into<String> ) -> Refusal {
	refuse( 400 , message )
}

/// A 400 about one request field.
pub fn invalid_field( field: &str , message: impl Into<String> ) -> Refusal {
	refuse( 400 , message ).field( field )
}

pub fn forbidden( code: &'static str , message: impl Into<String> ) -> Refusal {
	refuse( 403 , message ).code( code )
}

pub fn not_found( message: impl Into<String> ) -> Refusal {
	refuse( 404 , message )
}

pub fn conflict( message: impl Into<String> ) -> Refusal {
	refuse( 409 , message )
}

impl Refusal {
	pub fn code( mut self , code: &'static str ) -> Refusal {
		self.code = Some( code );
		self
	}

	pub fn field( mut self , field: &str ) -> Refusal {
		self.field = Some( field.to_string() );
		self
	}

	/// Adds a member to the body: the piece a 409 expects next, say.
	pub fn with( mut self , name: &str , value: impl Into<Value> ) -> Refusal {
		self.extra.insert( name.to_string() , value.into() );
		self
	}

	pub fn retry_after( mut self , seconds: u64 ) -> Refusal {
		self.retry_after = Some( seconds );
		self
	}

	/// The code sent: the one given, or what the status says by itself.
	pub fn sent_code( &self ) -> Option<&'static str> {
		self.code.or( match self.status {
			401 => Some( code::NOT_AUTHENTICATED ),
			403 => Some( code::FORBIDDEN ),
			404 => Some( code::NOT_FOUND ),
			409 => Some( code::CONFLICT ),
			429 => Some( code::RATE_LIMITED ),
			400..500 => Some( code::INVALID ),
			_ => None,
		} )
	}

	pub fn body( &self ) -> Value {
		let mut body = self.extra.clone();
		body.insert( "error".into() , json!( self.message ) );
		if let Some( code ) = self.sent_code() {
			body.insert( "code".into() , json!( code ) );
		}
		if let Some( field ) = &self.field {
			body.insert( "field".into() , json!( field ) );
		}
		Value::Object( body )
	}
}

/// The refusal inside an error, however much context was added on the way up.
pub fn as_refusal( err: &Error ) -> Option<&Refusal> {
	err.downcast_ref::<Refusal>()
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn body_carries_the_code_its_status_implies() {
		assert_eq!( refuse( 409 , "x" ).body() , json!( { "error": "x" , "code": "conflict" } ) );
		assert_eq!( refuse( 413 , "x" ).body()[ "code" ] , "invalid" );
		assert_eq!( refuse( 503 , "x" ).body() , json!( { "error": "x" } ) );
		assert_eq!(
			invalid_field( "name" , "name is required" ).with( "n" , 3 ).body(),
			json!( { "error": "name is required" , "code": "invalid" , "field": "name" , "n": 3 } )
		);
	}

	#[test]
	fn refusal_survives_added_context() {
		let err = Err::<() , _>( refuse( 404 , "gone" ) ).context( "while looking" ).unwrap_err();
		assert_eq!( as_refusal( &err ).unwrap().status , 404 );
	}
}
