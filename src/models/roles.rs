//! The ladder's rungs (OVR-7).

use serde::{ Deserialize , Deserializer , Serialize };
use serde_json::Value;

use crate::apidoc::{ ApiType , Builder , words };

/// What an account or a key may do. The order is the rank.
#[derive( Debug , Clone , Copy , PartialEq , Eq , PartialOrd , Ord , Hash , Default , Serialize )]
#[serde( rename_all = "snake_case" )]
pub enum Role {
	/// A stored role this build does not know. It ranks below everything.
	#[default]
	Unknown,
	Viewer,
	User,
	Admin,
	InstanceAdmin,
}

impl Role {
	pub fn as_str( self ) -> &'static str {
		match self {
			Role::Unknown => "unknown",
			Role::Viewer => "viewer",
			Role::User => "user",
			Role::Admin => "admin",
			Role::InstanceAdmin => "instance_admin",
		}
	}

	pub fn parse( text: &str ) -> Option<Role> {
		match text {
			"viewer" => Some( Role::Viewer ),
			"user" => Some( Role::User ),
			"admin" => Some( Role::Admin ),
			"instance_admin" => Some( Role::InstanceAdmin ),
			_ => None,
		}
	}

	pub fn is_admin( self ) -> bool {
		self >= Role::Admin
	}

	/// A role a key may carry: never `instance_admin` (INST-25).
	pub fn parse_key_role( text: &str ) -> Option<Role> {
		Role::parse( text ).filter( |role| *role <= Role::Admin )
	}

	/// The role of an account a person may be given at creation or by the role
	/// route; `instance_admin` is allowed here and checked by the caller.
	pub fn is_known( self ) -> bool {
		self != Role::Unknown
	}

	/// The role a key acts with: the lower of its account's and its own, and
	/// a viewer's when its own does not read (KEY-6).
	pub fn narrowed_to( self , key: Role ) -> Role {
		self.min( key.max( Role::Viewer ) )
	}
}

impl std::fmt::Display for Role {
	fn fmt( &self , f: &mut std::fmt::Formatter<'_> ) -> std::fmt::Result {
		f.write_str( self.as_str() )
	}
}

impl<'de> Deserialize<'de> for Role {
	fn deserialize<D: Deserializer<'de>>( deserializer: D ) -> Result<Role , D::Error> {
		let text = Option::<String>::deserialize( deserializer )?.unwrap_or_default();
		Ok( Role::parse( &text ).unwrap_or_default() )
	}
}

/// In the reference a role is any of the four. A field that takes fewer says
/// so with `one_of`.
impl ApiType for Role {
	fn schema( _: &mut Builder ) -> Value {
		words( &[ "instance_admin" , "admin" , "user" , "viewer" ] )
	}
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn a_key_acts_with_the_lower_role() {
		assert_eq!( Role::Admin.narrowed_to( Role::User ) , Role::User );
		assert_eq!( Role::User.narrowed_to( Role::Admin ) , Role::User );
		assert_eq!( Role::InstanceAdmin.narrowed_to( Role::Admin ) , Role::Admin );
	}

	#[test]
	fn an_unreadable_key_role_acts_as_viewer() {
		assert_eq!( Role::Admin.narrowed_to( Role::Unknown ) , Role::Viewer );
	}

	#[test]
	fn keys_never_carry_instance_admin() {
		assert_eq!( Role::parse_key_role( "admin" ) , Some( Role::Admin ) );
		assert_eq!( Role::parse_key_role( "instance_admin" ) , None );
		assert_eq!( Role::parse_key_role( "root" ) , None );
	}

	#[test]
	fn an_unknown_stored_role_ranks_below_viewer() {
		let role: Role = serde_json::from_str( "\"owner\"" ).unwrap();
		assert!( role < Role::Viewer );
	}
}
