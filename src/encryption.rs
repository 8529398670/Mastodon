//! Every cryptographic primitive the server uses (spec 07). Nothing else
//! imports one, so "how does this app handle secrets" is a one-file question.

use base64::Engine;
use base64::engine::general_purpose::{ STANDARD , URL_SAFE_NO_PAD };
use blake2::digest::consts::U32;
use blake2::digest::{ KeyInit , Mac };
use blake2::{ Blake2bMac , Digest };
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{ Aead , Payload };
use hmac::Hmac;
use sha1::Sha1;
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// Bytes a sealed value adds to its plaintext: the nonce and the tag.
pub const SEAL_OVERHEAD: usize = NONCE_BYTES + 16;

const NONCE_BYTES: usize = 24;
const BCRYPT_COST: u32 = if cfg!( test ) { 4 } else { 12 };

/// The one answer for anything that does not open: a wrong key, a wrong
/// place, a changed byte (CRYPTO-15).
#[derive( Debug , Clone , Copy , PartialEq , Eq , thiserror::Error )]
#[error( "malformed or tampered data" )]
pub struct Tampered;

/// A `secret.key`, or a key derived from one, that is not 64 hex digits.
#[derive( Debug , Clone , Copy , PartialEq , Eq , thiserror::Error )]
#[error( "the key must be 64 hexadecimal characters" )]
pub struct BadKey;

/// A 32-byte key: `secret.key`, an instance's root, a purpose's subkey, or a
/// file's own.
#[derive( Clone , PartialEq , Eq )]
pub struct Key( [ u8; 32 ] );

impl std::fmt::Debug for Key {
	fn fmt( &self , f: &mut std::fmt::Formatter<'_> ) -> std::fmt::Result {
		f.write_str( "Key(..)" )
	}
}

impl Key {
	pub fn random() -> Key {
		Key( random_bytes() )
	}

	/// Reads the 64 hex digits of a key file, whitespace around them allowed.
	pub fn parse( text: &str ) -> Result<Key , BadKey> {
		let mut bytes = [ 0; 32 ];
		hex::decode_to_slice( text.trim() , &mut bytes ).map_err( |_| BadKey )?;
		Ok( Key( bytes ) )
	}

	/// The key as 64 lowercase hex digits.
	pub fn to_hex( &self ) -> String {
		hex::encode( self.0 )
	}

	/// The key for one purpose (CRYPTO-19, CRYPTO-20). A new purpose has to be
	/// added to the spec's table and to key rotation.
	pub fn subkey( &self , purpose: &str ) -> Key {
		let mut mac = <Blake2bMac<U32> as KeyInit>::new_from_slice( &self.0 )
			.expect( "BLAKE2b takes a 32-byte key" );
		Mac::update( &mut mac , b"webserver subkey v1: " );
		Mac::update( &mut mac , purpose.as_bytes() );
		Key( mac.finalize().into_bytes().into() )
	}

	/// An instance's root key, which stands where `secret.key` does for
	/// everything in that instance (INST-11).
	pub fn instance_root( &self , iid: &str ) -> Key {
		self.subkey( &format!( "instance:{iid}" ) )
	}

	/// Says which key a backup needs without giving it away (CRYPTO-24).
	pub fn fingerprint( &self ) -> String {
		sha256_hex( format!( "key-fingerprint-v1:{}" , self.to_hex() ).as_bytes() )[ ..16 ].to_string()
	}

	/// Seals a value to `bound`: nonce, ciphertext, tag (CRYPTO-14).
	pub fn seal( &self , plain: &[ u8 ] , bound: &[ u8 ] ) -> Vec<u8> {
		let nonce: [ u8; NONCE_BYTES ] = random_bytes();
		let sealed = self
			.cipher()
			.encrypt( &nonce.into() , Payload { msg: plain , aad: bound } )
			.expect( "sealing a value in memory cannot fail" );
		let mut out = Vec::with_capacity( NONCE_BYTES + sealed.len() );
		out.extend_from_slice( &nonce );
		out.extend_from_slice( &sealed );
		out
	}

	pub fn open( &self , sealed: &[ u8 ] , bound: &[ u8 ] ) -> Result<Vec<u8> , Tampered> {
		if sealed.len() < SEAL_OVERHEAD {
			return Err( Tampered );
		}
		let ( nonce , body ) = sealed.split_at( NONCE_BYTES );
		let nonce: [ u8; NONCE_BYTES ] = nonce.try_into().map_err( |_| Tampered )?;
		self.cipher()
			.decrypt( &nonce.into() , Payload { msg: body , aad: bound } )
			.map_err( |_| Tampered )
	}

	/// Seals text for a record's field or a cookie: base64url, no bound.
	pub fn seal_text( &self , plain: &str ) -> String {
		base64url( &self.seal( plain.as_bytes() , b"" ) )
	}

	pub fn open_text( &self , sealed: &str ) -> Result<String , Tampered> {
		let bytes = from_base64url( sealed ).ok_or( Tampered )?;
		String::from_utf8( self.open( &bytes , b"" )? ).map_err( |_| Tampered )
	}

	fn cipher( &self ) -> XChaCha20Poly1305 {
		<XChaCha20Poly1305 as chacha20poly1305::KeyInit>::new( &self.0.into() )
	}
}

/// Bytes from the operating system's generator. Without them nothing here is
/// safe, so a failure ends the process (CRYPTO-1).
pub fn random_bytes<const N: usize>() -> [ u8; N ] {
	let mut bytes = [ 0; N ];
	if let Err( err ) = getrandom::fill( &mut bytes ) {
		eprintln!( "fatal: the operating system gave no random bytes: {err}" );
		std::process::abort();
	}
	bytes
}

/// A random token of `N` bytes in base64url (CRYPTO-2).
pub fn random_token<const N: usize>() -> String {
	base64url( &random_bytes::<N>() )
}

pub fn base64url( bytes: &[ u8 ] ) -> String {
	URL_SAFE_NO_PAD.encode( bytes )
}

pub fn from_base64url( text: &str ) -> Option<Vec<u8>> {
	URL_SAFE_NO_PAD.decode( text ).ok()
}

/// Standard base64 with padding: a sealed activity-log line.
pub fn base64( bytes: &[ u8 ] ) -> String {
	STANDARD.encode( bytes )
}

pub fn from_base64( text: &str ) -> Option<Vec<u8>> {
	STANDARD.decode( text ).ok()
}

pub fn sha256_hex( bytes: &[ u8 ] ) -> String {
	hex::encode( Sha256::digest( bytes ) )
}

/// The stored form of a random secret (CRYPTO-5): the hash of its text.
pub fn hash_token( secret: &str ) -> String {
	sha256_hex( secret.as_bytes() )
}

pub fn token_matches( secret: &str , stored_hash: &str ) -> bool {
	same( &hash_token( secret ) , stored_hash )
}

/// Compares in constant time. Only the lengths show (CRYPTO-7).
pub fn same( left: &str , right: &str ) -> bool {
	left.as_bytes().ct_eq( right.as_bytes() ).into()
}

/// bcrypt, for a secret a person chose or one checked once per sign-in. Slow:
/// never inside a write transaction (DATA-33).
pub fn bcrypt_hash( secret: &str ) -> String {
	bcrypt::hash( secret , BCRYPT_COST ).expect( "bcrypt takes any secret shorter than 72 bytes" )
}

pub fn bcrypt_matches( secret: &str , hash: &str ) -> bool {
	bcrypt::verify( secret , hash ).unwrap_or( false )
}

/// Spends the time of a real bcrypt check when there is no record to check
/// against, so an unknown id answers as slowly as a wrong secret.
pub fn bcrypt_dummy( secret: &str ) {
	static HASH: std::sync::LazyLock<String> = std::sync::LazyLock::new( || bcrypt_hash( "dummy" ) );
	let _ = bcrypt_matches( secret , &HASH );
}

pub fn hmac_sha256( key: &[ u8 ] , message: &[ u8 ] ) -> [ u8; 32 ] {
	let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice( key ).expect( "HMAC takes any key" );
	Mac::update( &mut mac , message );
	mac.finalize().into_bytes().into()
}

/// The signature header of a webhook delivery (CRYPTO-8).
pub fn sign_webhook( secret: &str , unix_seconds: i64 , body: &[ u8 ] ) -> String {
	let mut message = format!( "{unix_seconds}." ).into_bytes();
	message.extend_from_slice( body );
	format!( "t={unix_seconds},v1={}" , hex::encode( hmac_sha256( secret.as_bytes() , &message ) ) )
}

/// Seconds one TOTP code lasts.
pub const TOTP_STEP_SECONDS: i64 = 30;

/// A new TOTP secret: 20 random bytes in base32.
pub fn totp_secret() -> String {
	data_encoding::BASE32_NOPAD.encode( &random_bytes::<20>() )
}

/// The six digits an authenticator shows at `step` (RFC 6238, HMAC-SHA1).
/// `None` when the secret is not base32.
pub fn totp_code( secret: &str , step: i64 ) -> Option<String> {
	let key = data_encoding::BASE32_NOPAD.decode( secret.as_bytes() ).ok()?;
	let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice( &key ).ok()?;
	Mac::update( &mut mac , &step.to_be_bytes() );
	let digest = mac.finalize().into_bytes();
	let offset = ( digest[ 19 ] & 0x0f ) as usize;
	let word = u32::from_be_bytes( digest[ offset..offset + 4 ].try_into().ok()? );
	Some( format!( "{:06}" , ( word & 0x7fff_ffff ) % 1_000_000 ) )
}

/// The step `code` belongs to: now, or one step either side, and later than
/// `last_step`, so a code works once (CRYPTO-32).
pub fn totp_match( secret: &str , code: &str , unix_seconds: i64 , last_step: i64 ) -> Option<i64> {
	let now = unix_seconds.div_euclid( TOTP_STEP_SECONDS );
	( now - 1..=now + 1 )
		.filter( |step| *step > last_step )
		.find( |step| totp_code( secret , *step ).is_some_and( |expected| same( &expected , code ) ) )
}

/// A recovery code as it is shown: four groups of four.
pub fn recovery_code() -> String {
	let text = data_encoding::BASE32_NOPAD.encode( &random_bytes::<10>() );
	[ &text[ ..4 ] , &text[ 4..8 ] , &text[ 8..12 ] , &text[ 12.. ] ].join( "-" )
}

/// The stored form of a recovery code, however it was typed (CRYPTO-33).
pub fn hash_recovery_code( typed: &str ) -> String {
	let normal: String =
		typed.chars().filter( char::is_ascii_alphanumeric ).map( |c| c.to_ascii_uppercase() ).collect();
	hash_token( &normal )
}

#[cfg( test )]
mod tests {
	use super::*;

	fn counting_key() -> Key {
		Key( std::array::from_fn( |i| i as u8 ) )
	}

	#[test]
	fn subkey_matches_the_shared_vector() {
		assert_eq!(
			counting_key().subkey( "db" ).to_hex(),
			"5e724771cefe68145ad1684f85845a31bd5bf8cdeb61a78bd6a1bde0656139fd"
		);
	}

	#[test]
	fn sealed_value_opens_only_where_it_was_sealed() {
		let key = Key::random();
		let sealed = key.seal( b"hello" , b"users\0a" );
		assert_eq!( sealed.len() , 5 + SEAL_OVERHEAD );
		assert_eq!( key.open( &sealed , b"users\0a" ).unwrap() , b"hello" );
		assert_eq!( key.open( &sealed , b"users\0b" ) , Err( Tampered ) );
		assert_eq!( Key::random().open( &sealed , b"users\0a" ) , Err( Tampered ) );
		let mut changed = sealed.clone();
		changed[ 30 ] ^= 1;
		assert_eq!( key.open( &changed , b"users\0a" ) , Err( Tampered ) );
		assert_eq!( key.open( &sealed[ ..39 ] , b"users\0a" ) , Err( Tampered ) );
	}

	#[test]
	fn key_text_is_strict() {
		let key = Key::random();
		assert_eq!( Key::parse( &format!( " {}\n" , key.to_hex().to_uppercase() ) ) , Ok( key ) );
		assert_eq!( Key::parse( "" ) , Err( BadKey ) );
		assert_eq!( Key::parse( &"g".repeat( 64 ) ) , Err( BadKey ) );
		assert_eq!( Key::parse( &"a".repeat( 63 ) ) , Err( BadKey ) );
	}

	#[test]
	fn token_sizes() {
		assert_eq!( random_token::<12>().len() , 16 );
		assert_eq!( random_token::<32>().len() , 43 );
		assert!( from_base64url( "a=" ).is_none() );
	}

	#[test]
	fn bcrypt_verifies_either_prefix() {
		let hash = bcrypt_hash( "secret" );
		assert!( bcrypt_matches( "secret" , &hash ) );
		assert!( bcrypt_matches( "secret" , &hash.replacen( "$2b$" , "$2a$" , 1 ) ) );
		assert!( !bcrypt_matches( "other" , &hash ) );
	}

	#[test]
	fn totp_matches_rfc_6238() {
		// The RFC's SHA-1 vectors, cut to six digits.
		let secret = data_encoding::BASE32_NOPAD.encode( b"12345678901234567890" );
		assert_eq!( totp_code( &secret , 59 / 30 ).unwrap() , "287082" );
		assert_eq!( totp_code( &secret , 1_111_111_109 / 30 ).unwrap() , "081804" );
		assert_eq!( totp_code( &secret , 20_000_000_000 / 30 ).unwrap() , "353130" );
	}

	#[test]
	fn totp_code_works_once_and_one_step_either_side() {
		let secret = totp_secret();
		let code = totp_code( &secret , 100 ).unwrap();
		assert_eq!( totp_match( &secret , &code , 101 * 30 , 0 ) , Some( 100 ) );
		assert_eq!( totp_match( &secret , &code , 99 * 30 , 0 ) , Some( 100 ) );
		assert_eq!( totp_match( &secret , &code , 102 * 30 , 0 ) , None );
		assert_eq!( totp_match( &secret , &code , 100 * 30 , 100 ) , None );
	}

	#[test]
	fn recovery_code_is_read_however_it_is_typed() {
		let code = recovery_code();
		assert_eq!( code.len() , 19 );
		let typed = code.to_lowercase().replace( '-' , " " );
		assert_eq!( hash_recovery_code( &code ) , hash_recovery_code( &typed ) );
	}
}
