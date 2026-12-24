//! Asking another server for something. Every call goes through here, and so
//! through the same checks: the server may be talked to, its address is no
//! private one, and the answer is neither too long nor too slow.

use std::sync::{ Arc , OnceLock };
use std::time::{ Duration , Instant };

use futures_util::StreamExt;
use serde_json::Value;

use super::{ host_of , id_of , keys , servers };
use crate::app::App;
use crate::errors::{ Refusal , Result , not_found , refuse };
use crate::instances::Scope;
use crate::models::social::{ Env , Mode };
use crate::models::webhooks::{ PublicOnly , cause_of , check_url };
use crate::social;

const ACCEPT: &str =
	"application/activity+json, application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\"";
const TIMEOUT: Duration = Duration::from_secs( 10 );
const MOST_REDIRECTS: usize = 3;
const MOST_JSON: u64 = 1 << 20;
/// All that one request here may spend on asking elsewhere.
const PATIENCE: Duration = Duration::from_secs( 15 );

/// A client that dials public addresses only and follows no redirects.
pub fn http( allow_private: bool ) -> Result<reqwest::Client> {
	static CLIENTS: [ OnceLock<reqwest::Client>; 2 ] = [ OnceLock::new() , OnceLock::new() ];
	let own = &CLIENTS[ usize::from( allow_private ) ];
	if let Some( client ) = own.get() {
		return Ok( client.clone() );
	}
	let made = reqwest::Client::builder()
		.no_proxy()
		.redirect( reqwest::redirect::Policy::none() )
		.timeout( TIMEOUT )
		.pool_idle_timeout( Duration::from_secs( 30 ) )
		.dns_resolver( Arc::new( PublicOnly { allow_private } ) )
		.build()?;
	Ok( own.get_or_init( || made ).clone() )
}

pub fn agent( env: &Env ) -> String {
	format!( "{}/{} (+{}/)" , super::objects::SOFTWARE , env!( "CARGO_PKG_VERSION" ) , env.origin )
}

/// The home instance, asking on its own behalf.
pub struct Remote<'a> {
	pub app: &'a App,
	pub scope: &'a Scope,
	pub env: Env,
	/// Servers on this machine count too, over http.
	pub for_tests: bool,
	until: Instant,
}

pub struct Got {
	pub status: u16,
	pub kind: String,
	pub url: String,
	pub bytes: Vec<u8>,
}

fn unreachable( host: &str , why: impl std::fmt::Display ) -> Refusal {
	refuse( 502 , format!( "{host} could not be reached: {why}" ) )
}

impl<'a> Remote<'a> {
	/// `None` while this server talks to no other.
	pub fn new( app: &'a App , scope: &'a Scope ) -> Result<Option<Remote<'a>>> {
		let env = scope.store.read( |tx| social::env( app , scope , tx , "" ) )?;
		Ok( env.federates().then( || Remote {
			app,
			scope,
			env,
			for_tests: app.config().federation.allow_private_targets,
			until: Instant::now() + PATIENCE,
		} ) )
	}

	pub fn mode( &self ) -> Mode {
		self.env.mode
	}

	pub fn host( &self , address: &str ) -> Option<String> {
		host_of( address , self.for_tests )
	}

	pub fn is_here( &self , address: &str ) -> bool {
		self.host( address ).is_some_and( |host| host == self.env.domain )
	}

	pub fn may_talk( &self , host: &str ) -> Result<bool> {
		self.scope.store.read( |tx| servers::may_talk( tx , self.env.mode , host ) )
	}

	/// The server an address is on, if it may be talked to.
	pub fn check( &self , address: &str ) -> Result<String> {
		let host = self.host( address ).ok_or_else( || refuse( 422 , "that is not an address on another server" ) )?;
		if host == self.env.domain {
			return Err( refuse( 422 , "that address is on this server" ).into() );
		}
		if !self.may_talk( &host )? {
			return Err( refuse( 403 , format!( "this server does not talk to {host}" ) ).into() );
		}
		Ok( host )
	}

	/// One GET, with its redirects. `guarded` asks only servers that may be
	/// talked to, and signs; a picture may be anywhere and is fetched plainly.
	pub fn get( &self , address: &str , accept: &str , guarded: bool , most: u64 ) -> Result<Got> {
		let http = http( self.for_tests )?;
		let mut url = address.to_string();
		for _ in 0..=MOST_REDIRECTS {
			if guarded {
				self.check( &url )?;
			}
			check_url( &url , self.for_tests )?;
			let parsed = url::Url::parse( &url ).map_err( |_| refuse( 422 , "that is not an address" ) )?;
			let host = parsed.host_str().unwrap_or_default().to_string();
			let left = self.until.saturating_duration_since( Instant::now() );
			if left.is_zero() {
				return Err( unreachable( &host , "it took too long" ).into() );
			}
			let mut request =
				http.get( parsed.clone() ).timeout( left.min( TIMEOUT ) ).header( "user-agent" , agent( &self.env ) ).header( "accept" , accept );
			if guarded {
				let actor = format!( "{}/actor" , self.env.origin );
				let signer = keys::signer( &self.scope.store , keys::SERVER , &actor )?;
				for ( name , value ) in signer.sign( "GET" , &parsed , None )? {
					request = request.header( name , value );
				}
			}
			let got = tokio::runtime::Handle::current().block_on( read( request , most ) );
			let ( status , kind , next , bytes ) = got.map_err( |why| unreachable( &host , why ) )?;
			if ( 300..400 ).contains( &status )
				&& let Some( next ) = next
			{
				url = parsed.join( &next ).map_err( |_| unreachable( &host , "a bad redirect" ) )?.to_string();
				continue;
			}
			return Ok( Got { status , kind , url , bytes } );
		}
		Err( refuse( 502 , "that address only leads to others" ).into() )
	}

	/// A document of the protocol, and the address it was at in the end.
	pub fn document( &self , address: &str ) -> Result<( Value , String )> {
		let got = self.get( address , ACCEPT , true , MOST_JSON )?;
		match got.status {
			200 => {}
			404 | 410 => return Err( not_found( "Record not found" ).into() ),
			status => {
				let host = self.host( address ).unwrap_or_default();
				return Err( refuse( 502 , format!( "{host} answered {status}" ) ).into() );
			}
		}
		// A file someone uploaded there is not something the server says.
		let kind = got.kind.to_lowercase();
		let is_ours = kind.starts_with( "application/activity+json" )
			|| ( kind.starts_with( "application/ld+json" ) && kind.contains( "https://www.w3.org/ns/activitystreams" ) );
		if !is_ours {
			return Err( not_found( "Record not found" ).into() );
		}
		let value = serde_json::from_slice::<Value>( &got.bytes )
			.ok()
			.filter( Value::is_object )
			.ok_or_else( || refuse( 502 , "the answer could not be read" ) )?;
		Ok( ( value , got.url ) )
	}

	/// A thing by its address, which has to be the address it gives itself:
	/// one server cannot speak for another.
	pub fn object( &self , address: &str ) -> Result<Value> {
		let mut address = address.split( '#' ).next().unwrap_or_default().to_string();
		for _ in 0..2 {
			let ( value , at ) = self.document( &address )?;
			let own = id_of( &value ).unwrap_or_default().to_string();
			if own == address || own == at {
				return Ok( value );
			}
			address = own;
		}
		Err( not_found( "Record not found" ).into() )
	}
}

type Read = ( u16 , String , Option<String> , Vec<u8> );

async fn read( request: reqwest::RequestBuilder , most: u64 ) -> Result<Read , String> {
	let response = request.send().await.map_err( cause_of )?;
	let header = |name: &str| {
		response.headers().get( name ).and_then( |value| value.to_str().ok() ).map( ToString::to_string )
	};
	let ( status , kind ) = ( response.status().as_u16() , header( "content-type" ).unwrap_or_default() );
	let next = header( "location" );
	if response.content_length().is_some_and( |length| length > most ) {
		return Err( "the answer is too long".into() );
	}
	let mut bytes = Vec::new();
	let mut stream = response.bytes_stream();
	while let Some( piece ) = stream.next().await {
		bytes.extend_from_slice( &piece.map_err( cause_of )? );
		if bytes.len() as u64 > most {
			return Err( "the answer is too long".into() );
		}
	}
	Ok( ( status , kind , next , bytes ) )
}
