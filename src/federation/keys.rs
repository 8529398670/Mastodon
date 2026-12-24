//! The keys this server and the accounts on it sign with. A key is made the
//! first time it is needed, and its private half is sealed.

use std::collections::HashMap;
use std::sync::{ Arc , LazyLock , Mutex };

use aws_lc_rs::encoding::{ AsDer , Pkcs8V1Der , PublicKeyX509Der };
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{ KeyPair , RsaKeyPair };
use serde::{ Deserialize , Serialize };

use super::signature::{ Signer , to_pem };
use crate::db::{ FED_KEYS , SealedField , Store , Tx };
use crate::encryption::{ base64 , from_base64 };
use crate::errors::Result;

const PURPOSE: &str = "federation";
pub const SEALED_FIELD: SealedField = SealedField { bucket: FED_KEYS , field: "private" , purpose: PURPOSE };

/// The id the server's own key is kept under.
pub const SERVER: u64 = 0;

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
struct Stored {
	/// PKCS#8, sealed.
	private: String,
	/// PEM.
	public: String,
}

/// An account's key, made if there is none. It is made outside of any
/// transaction: that takes a moment.
fn stored( store: &Store , id: u64 ) -> Result<Stored> {
	if let Some( own ) = store.read( |tx| tx.get::<Stored>( FED_KEYS , id ) )? {
		return Ok( own );
	}
	let failed = |_| anyhow::anyhow!( "a signing key could not be made" );
	let pair = RsaKeyPair::generate( KeySize::Rsa2048 ).map_err( failed )?;
	let private: Pkcs8V1Der = pair.as_der().map_err( failed )?;
	let public: PublicKeyX509Der = pair.public_key().as_der().map_err( failed )?;
	store.write( |tx| {
		if let Some( own ) = tx.get::<Stored>( FED_KEYS , id )? {
			return Ok( own );
		}
		let own = Stored {
			private: tx.key( PURPOSE ).seal_text( &base64( private.as_ref() ) ),
			public: to_pem( public.as_ref() ),
		};
		tx.put( FED_KEYS , id , &own )?;
		Ok( own )
	} )
}

/// The public half of a key that was made already.
pub fn known_pem( tx: &Tx , id: u64 ) -> Result<Option<String>> {
	Ok( tx.get::<Stored>( FED_KEYS , id )?.map( |own| own.public ) )
}

pub fn public_pem( store: &Store , id: u64 ) -> Result<String> {
	Ok( stored( store , id )?.public )
}

/// Opened keys, by their public half: reading one takes longer than signing.
static OPENED: LazyLock<Mutex<HashMap<String , Arc<Signer>>>> = LazyLock::new( Mutex::default );
const MOST_OPENED: usize = 256;

pub fn signer( store: &Store , id: u64 , actor: &str ) -> Result<Arc<Signer>> {
	let own = stored( store , id )?;
	let mut opened = OPENED.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
	let name = format!( "{actor} {}" , own.public );
	if let Some( found ) = opened.get( &name ) {
		return Ok( found.clone() );
	}
	let private = store
		.key( PURPOSE )
		.open_text( &own.private )
		.ok()
		.and_then( |text| from_base64( &text ) )
		.ok_or_else( || anyhow::anyhow!( "a signing key could not be read" ) )?;
	let pair = RsaKeyPair::from_pkcs8( &private ).map_err( |_| anyhow::anyhow!( "a signing key is damaged" ) )?;
	let signer = Arc::new( Signer { key_id: format!( "{actor}#main-key" ) , pair } );
	if opened.len() >= MOST_OPENED {
		opened.clear();
	}
	opened.insert( name , signer.clone() );
	Ok( signer )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::credentials::test_support::store;

	#[test]
	fn a_key_is_made_once_and_kept_sealed() {
		let ( _folder , store ) = store();
		let pem = public_pem( &store , 7 ).unwrap();
		assert!( pem.starts_with( "-----BEGIN PUBLIC KEY-----\nMII" ) );
		assert_eq!( public_pem( &store , 7 ).unwrap() , pem );
		assert_ne!( public_pem( &store , SERVER ).unwrap() , pem );
		let signer = signer( &store , 7 , "https://a.example/users/x" ).unwrap();
		assert_eq!( signer.key_id , "https://a.example/users/x#main-key" );
		let kept: Stored = store.read( |tx| tx.get( FED_KEYS , 7_u64 ) ).unwrap().unwrap();
		assert!( from_base64( &kept.private ).is_none_or( |bytes| RsaKeyPair::from_pkcs8( &bytes ).is_err() ) );
	}
}
