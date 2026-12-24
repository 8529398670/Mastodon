//! `manage`'s side of the socket: every operation is one request (CLI-19,
//! CLI-20). On a platform without unix sockets nothing ever answers, so
//! `manage` goes to the files.

use std::path::{ Path , PathBuf };

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::errors::Result;
use crate::manage::backend::*;
use crate::models::social::import::Outcome;

/// Asking a live server to do it.
pub struct Client {
	socket: PathBuf,
	/// `c`, an instance id, or empty.
	named: String,
}

/// A client for the server on `socket`, if one answers a real `GET
/// /v1/health`: a socket file left by a killed process counts as no server.
pub fn dial( socket: &Path , named: &str ) -> Option<Client> {
	if !super::SUPPORTED || socket.as_os_str().len() > super::MAX_PATH_CHARS {
		return None;
	}
	let client = Client { socket: socket.to_path_buf() , named: named.to_string() };
	client.health().ok()?;
	Some( client )
}

impl Client {
	fn call<T: DeserializeOwned>(
		&self,
		method: &str,
		target: &str,
		body: Option<&dyn ErasedBody>,
		long: bool,
	) -> Result<T> {
		let body = body.map( |body| body.encode() ).transpose()?;
		let ( status , answer ) = self.exchange( method , target , body.as_deref() , long )?;
		if status / 100 != 2 {
			let message = serde_json::from_slice::<serde_json::Value>( &answer )
				.ok()
				.and_then( |value| value.get( "error" )?.as_str().map( str::to_string ) )
				.unwrap_or_else( || format!( "the server answered {status}" ) );
			return Err( anyhow::anyhow!( message ) );
		}
		serde_json::from_slice( &answer )
			.map_err( |err| anyhow::anyhow!( "the server's answer does not read: {err}" ) )
	}

	#[cfg( unix )]
	fn exchange(
		&self,
		method: &str,
		target: &str,
		body: Option<&[ u8 ]>,
		long: bool,
	) -> Result<( u16 , Vec<u8> )> {
		use std::os::unix::net::UnixStream;
		use std::time::Duration;

		// Calls take 10 seconds; a backup or a restore takes as long as the data is big.
		let patience = Duration::from_secs( if long { 30 * 60 } else { 10 } );
		let mut stream = UnixStream::connect( &self.socket )?;
		stream.set_read_timeout( Some( patience ) )?;
		stream.set_write_timeout( Some( patience ) )?;
		Ok( super::http::exchange( &mut stream , method , target , &self.named , body )? )
	}

	#[cfg( not( unix ) )]
	fn exchange(
		&self,
		_method: &str,
		_target: &str,
		_body: Option<&[ u8 ]>,
		_long: bool,
	) -> Result<( u16 , Vec<u8> )> {
		anyhow::bail!( "this platform has no control socket" )
	}

	fn get<T: DeserializeOwned>( &self , target: &str ) -> Result<T> {
		self.call( "GET" , target , None , false )
	}

	fn post<T: DeserializeOwned>( &self , target: &str , body: &impl Serialize ) -> Result<T> {
		self.call( "POST" , target , Some( body ) , false )
	}
}

/// A body of any type, behind one reference.
trait ErasedBody {
	fn encode( &self ) -> Result<Vec<u8>>;
}

impl<T: Serialize> ErasedBody for T {
	fn encode( &self ) -> Result<Vec<u8>> {
		Ok( serde_json::to_vec( self )? )
	}
}

/// What the server sends back for an operation with nothing to return.
#[derive( serde::Deserialize )]
struct Done {}

#[derive( Serialize )]
struct Nothing {}

/// The wire shapes of the requests, serialized from what the commands hold.
mod ask {
	use serde::Serialize;

	#[derive( Serialize )]
	pub struct NewUser<'a> {
		pub display_name: &'a str,
		pub role: &'a str,
		pub max_uses: Option<i64>,
		pub expires_in_minutes: Option<i64>,
	}

	#[derive( Serialize )]
	pub struct Disabled {
		pub disabled: bool,
	}

	#[derive( Serialize )]
	pub struct Owner {
		pub user_id: u64,
	}

	#[derive( Serialize )]
	pub struct NewKey<'a> {
		pub user_id: u64,
		pub name: &'a str,
		pub role: &'a str,
		pub days: Option<i64>,
	}

	#[derive( Serialize )]
	pub struct Portal<'a> {
		pub name: &'a str,
		pub days: i64,
	}

	#[derive( Serialize )]
	pub struct Invite<'a> {
		pub user_id: u64,
		pub label: &'a str,
		pub uses: i64,
		pub days: i64,
	}
}

impl Backend for Client {
	fn route( &self ) -> String {
		format!(
			"running server via {}{}",
			self.socket.display(),
			crate::manage::scope_note( &self.named )
		)
	}

	fn health( &self ) -> Result<Health> {
		self.get( "/v1/health" )
	}

	fn instances( &self ) -> Result<Vec<InstanceRow>> {
		self.get( "/v1/instances" )
	}

	fn set_address( &self , address: &str ) -> Result<InstanceRow> {
		self.post( "/v1/instances/address" , &serde_json::json!( { "address": address } ) )
	}

	fn users( &self ) -> Result<Vec<UserRow>> {
		self.get( "/v1/users" )
	}

	fn create_user( &self , name: &str , role: &str , link: LinkAsk ) -> Result<LoginMade> {
		let body = ask::NewUser {
			display_name: name,
			role,
			max_uses: link.max_uses,
			expires_in_minutes: link.expires_in_minutes,
		};
		self.post( "/v1/users" , &body )
	}

	fn reissue_login( &self , user_id: u64 , link: LinkAsk ) -> Result<LoginMade> {
		self.post( &format!( "/v1/users/{user_id}/login-token" ) , &link )
	}

	fn set_disabled( &self , user_id: u64 , disabled: bool ) -> Result<UserRow> {
		self.post( &format!( "/v1/users/{user_id}/disabled" ) , &ask::Disabled { disabled } )
	}

	fn revoke_access( &self , user_id: u64 ) -> Result<Ended> {
		self.post( &format!( "/v1/users/{user_id}/revoke-access" ) , &Nothing {} )
	}

	fn reset_two_factor( &self , user_id: u64 ) -> Result<()> {
		let _: Done = self.post( &format!( "/v1/users/{user_id}/reset-two-factor" ) , &Nothing {} )?;
		Ok( () )
	}

	fn delete_user( &self , user_id: u64 ) -> Result<Ended> {
		self.post( &format!( "/v1/users/{user_id}/delete" ) , &Nothing {} )
	}

	fn transfer_owner( &self , user_id: u64 ) -> Result<UserRow> {
		self.post( "/v1/owner" , &ask::Owner { user_id } )
	}

	fn keys( &self , user_id: Option<u64> ) -> Result<Vec<KeyRow>> {
		match user_id {
			Some( id ) => self.get( &format!( "/v1/api-keys?user_id={id}" ) ),
			None => self.get( "/v1/api-keys" ),
		}
	}

	fn create_key(
		&self,
		user_id: u64,
		name: &str,
		role: &str,
		days: Option<i64>,
	) -> Result<KeyMade> {
		self.post( "/v1/api-keys" , &ask::NewKey { user_id , name , role , days } )
	}

	fn portal_connect( &self , name: &str , days: i64 ) -> Result<KeyMade> {
		self.post( "/v1/portal-connect" , &ask::Portal { name , days } )
	}

	fn revoke_key( &self , key_id: &str ) -> Result<KeyRow> {
		self.post( &format!( "/v1/api-keys/{key_id}/revoke" ) , &Nothing {} )
	}

	fn delete_key( &self , key_id: &str ) -> Result<KeyRow> {
		self.post( &format!( "/v1/api-keys/{key_id}/delete" ) , &Nothing {} )
	}

	fn create_invite( &self , user_id: u64 , label: &str , uses: i64 , days: i64 ) -> Result<InviteMade> {
		self.post( "/v1/invite-links" , &ask::Invite { user_id , label , uses , days } )
	}

	fn import_posts( &self , ask: &ImportAsk ) -> Result<Vec<Outcome>> {
		self.call( "POST" , super::http::IMPORT , Some( ask ) , true )
	}

	fn open_posts( &self , ask: &OpenPostsAsk ) -> Result<PostsOpened> {
		self.call( "POST" , "/v1/posts/open" , Some( ask ) , true )
	}

	fn backup( &self , ask: &BackupAsk ) -> Result<BackupDone> {
		self.call( "POST" , "/v1/backup" , Some( ask ) , true )
	}

	fn restore_instance( &self , ask: &RestoreInstanceAsk ) -> Result<InstanceRestoreDone> {
		self.call( "POST" , "/v1/instances/restore" , Some( ask ) , true )
	}
}
