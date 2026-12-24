//! Signed requests. Two ways are read, since servers use both: the draft that
//! Mastodon made common (`Signature: keyId=...`), and the standard it became
//! (RFC 9421, `Signature-Input`). What this server sends uses the draft, which
//! every server understands.

use axum::http::HeaderMap;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
	RSA_PKCS1_2048_8192_SHA256 , RSA_PKCS1_SHA256 , RsaKeyPair , UnparsedPublicKey,
};
use sha2::{ Digest , Sha256 };

use crate::encryption::{ base64 , from_base64 , same };
use crate::errors::{ Refusal , Result , refuse };
use crate::time::Time;

/// How old a signature may be, and how far ahead another server's clock.
const OLDEST_SECONDS: i64 = 12 * 3600;
const AHEAD_SECONDS: i64 = 3600;

/// A request as it arrived.
pub struct Request<'r> {
	pub method: &'r str,
	/// As it was sent, without the query.
	pub path: &'r str,
	pub query: &'r str,
	pub headers: &'r HeaderMap,
	pub body: &'r [ u8 ],
	/// What this server is called, and its address.
	pub domain: &'r str,
	pub origin: &'r str,
}

/// What a request claims: who signed it, what was signed, and the signature.
#[derive( Debug )]
pub struct Claim {
	pub key_id: String,
	signed: Vec<u8>,
	signature: Vec<u8>,
}

fn bad( why: &str ) -> Refusal {
	refuse( 401 , format!( "the request's signature was not accepted: {why}" ) )
}

impl Request<'_> {
	pub fn is_signed( &self ) -> bool {
		self.headers.contains_key( "signature" )
	}

	fn header( &self , name: &str ) -> Option<String> {
		let values: Option<Vec<&str>> =
			self.headers.get_all( name ).iter().map( |value| value.to_str().ok() ).collect();
		values.filter( |values| !values.is_empty() ).map( |values| {
			values.iter().map( |value| value.trim() ).collect::<Vec<_>>().join( ", " )
		} )
	}

	fn target( &self ) -> String {
		if self.query.is_empty() { self.path.to_string() } else { format!( "{}?{}" , self.path , self.query ) }
	}

	/// Reads the signature and checks everything about it but the key: that it
	/// covers this request, for this server, now.
	pub fn claim( &self ) -> Result<Claim , Refusal> {
		if self.headers.contains_key( "signature-input" ) { self.standard() } else { self.draft() }
	}

	fn check_time( &self , at: Option<i64> ) -> Result<() , Refusal> {
		let age = Time::now().unix() - at.ok_or_else( || bad( "it has no time" ) )?;
		if ( -AHEAD_SECONDS..=OLDEST_SECONDS ).contains( &age ) { Ok( () ) } else { Err( bad( "it is too old" ) ) }
	}

	fn check_host( &self ) -> Result<() , Refusal> {
		let host = self.header( "host" ).unwrap_or_default();
		if host.eq_ignore_ascii_case( self.domain ) { Ok( () ) } else { Err( bad( "it is for another server" ) ) }
	}

	fn draft( &self ) -> Result<Claim , Refusal> {
		let sent = self.header( "signature" ).ok_or_else( || bad( "there is none" ) )?;
		let parts = parameters( &sent , ',' );
		let part = |name: &str| parts.iter().find( |( own , _ )| own == name ).map( |( _ , value )| value.as_str() );
		if part( "algorithm" ).is_some_and( |own| !matches!( own.to_lowercase().as_str() , "rsa-sha256" | "hs2019" ) ) {
			return Err( bad( "its algorithm is not known" ) );
		}
		let covered: Vec<String> =
			part( "headers" ).unwrap_or( "date" ).split_whitespace().map( str::to_lowercase ).collect();
		let covers = |name: &str| covered.iter().any( |own| own == name );
		if !covers( "(request-target)" ) || !covers( "host" ) {
			return Err( bad( "it does not cover the address" ) );
		}
		self.check_host()?;
		if covers( "date" ) {
			let date = self.header( "date" ).and_then( |date| httpdate::parse_http_date( &date ).ok() );
			let at = date.and_then( |at| at.duration_since( std::time::UNIX_EPOCH ).ok() );
			self.check_time( at.map( |at| at.as_secs() as i64 ) )?;
		} else if covers( "(created)" ) {
			self.check_time( part( "created" ).and_then( |at| at.parse().ok() ) )?;
		} else {
			return Err( bad( "it does not cover the time" ) );
		}
		if part( "expires" ).and_then( |at| at.parse::<f64>().ok() ).is_some_and( |at| ( at as i64 ) < Time::now().unix() ) {
			return Err( bad( "it has run out" ) );
		}
		if self.method == "POST" {
			if !covers( "digest" ) {
				return Err( bad( "it does not cover the body" ) );
			}
			self.check_digest()?;
		}
		let mut lines = Vec::new();
		for name in &covered {
			let value = match name.as_str() {
				"(request-target)" => format!( "{} {}" , self.method.to_lowercase() , self.target() ),
				"(created)" | "(expires)" => {
					part( name.trim_matches( [ '(' , ')' ] ) ).ok_or_else( || bad( "a part is missing" ) )?.to_string()
				}
				_ => self.header( name ).ok_or_else( || bad( "a header it covers is missing" ) )?,
			};
			lines.push( format!( "{name}: {value}" ) );
		}
		Ok( Claim {
			key_id: part( "keyId" ).unwrap_or_default().to_string(),
			signed: lines.join( "\n" ).into_bytes(),
			signature: part( "signature" ).and_then( from_base64 ).ok_or_else( || bad( "it cannot be read" ) )?,
		} )
	}

	/// The `Digest` header, against the body.
	fn check_digest( &self ) -> Result<() , Refusal> {
		let sent = self.header( "digest" ).unwrap_or_default();
		let own = base64( &Sha256::digest( self.body ) );
		let is_same = sent.split( ',' ).filter_map( |one| one.trim().split_once( '=' ) ).any( |( kind , value )| {
			kind.eq_ignore_ascii_case( "sha-256" ) && same( value , &own )
		} );
		if is_same { Ok( () ) } else { Err( bad( "the body is not what was signed" ) ) }
	}

	/// The `Content-Digest` header, against the body.
	fn check_content_digest( &self ) -> Result<() , Refusal> {
		let sent = self.header( "content-digest" ).unwrap_or_default();
		let own = format!( ":{}:" , base64( &Sha256::digest( self.body ) ) );
		let is_same = sent
			.split( ',' )
			.filter_map( |one| one.trim().split_once( '=' ) )
			.any( |( kind , value )| kind.eq_ignore_ascii_case( "sha-256" ) && same( value , &own ) );
		if is_same { Ok( () ) } else { Err( bad( "the body is not what was signed" ) ) }
	}

	fn standard( &self ) -> Result<Claim , Refusal> {
		let unreadable = || bad( "it cannot be read" );
		let inputs = self.header( "signature-input" ).ok_or_else( unreadable )?;
		let ( label , input ) = members( &inputs ).into_iter().next().ok_or_else( unreadable )?;
		let signatures = self.header( "signature" ).ok_or_else( unreadable )?;
		let signature = members( &signatures )
			.into_iter()
			.find( |( own , _ )| own == &label )
			.and_then( |( _ , value )| from_base64( value.trim().trim_matches( ':' ) ) )
			.ok_or_else( unreadable )?;

		let ( list , rest ) = input
			.strip_prefix( '(' )
			.and_then( |rest| rest.split_once( ')' ) )
			.ok_or_else( unreadable )?;
		let covered: Vec<&str> = list
			.split_whitespace()
			.map( |item| item.strip_prefix( '"' ).and_then( |item| item.strip_suffix( '"' ) ) )
			.collect::<Option<_>>()
			.ok_or_else( || bad( "it covers something not known here" ) )?;
		let parts = parameters( rest.trim_start_matches( ';' ) , ';' );
		let part = |name: &str| parts.iter().find( |( own , _ )| own == name ).map( |( _ , value )| value.as_str() );
		if part( "alg" ).is_some_and( |own| own != "rsa-v1_5-sha256" ) {
			return Err( bad( "its algorithm is not known" ) );
		}
		self.check_time( part( "created" ).and_then( |at| at.parse().ok() ) )?;
		if part( "expires" ).and_then( |at| at.parse::<i64>().ok() ).is_some_and( |at| at < Time::now().unix() ) {
			return Err( bad( "it has run out" ) );
		}
		let covers = |name: &str| covered.contains( &name );
		let whole = covers( "@target-uri" )
			|| ( ( covers( "@authority" ) || covers( "host" ) )
				&& ( covers( "@request-target" ) || ( covers( "@path" ) && ( self.query.is_empty() || covers( "@query" ) ) ) ) );
		if !covers( "@method" ) || !whole {
			return Err( bad( "it does not cover the address" ) );
		}
		self.check_host()?;
		if self.method == "POST" {
			if !covers( "content-digest" ) {
				return Err( bad( "it does not cover the body" ) );
			}
			self.check_content_digest()?;
		}
		let mut lines = Vec::new();
		for name in covered {
			let value = match name {
				"@method" => self.method.to_string(),
				"@target-uri" => format!( "{}{}" , self.origin , self.target() ),
				"@authority" => self.domain.to_lowercase(),
				"@scheme" => self.origin.split( ':' ).next().unwrap_or_default().to_string(),
				"@request-target" => self.target(),
				"@path" => self.path.to_string(),
				"@query" => format!( "?{}" , self.query ),
				_ if name.starts_with( '@' ) => return Err( bad( "it covers something not known here" ) ),
				_ => self.header( name ).ok_or_else( || bad( "a header it covers is missing" ) )?,
			};
			lines.push( format!( "\"{name}\": {value}" ) );
		}
		lines.push( format!( "\"@signature-params\": {input}" ) );
		Ok( Claim {
			key_id: part( "keyid" ).unwrap_or_default().to_string(),
			signed: lines.join( "\n" ).into_bytes(),
			signature,
		} )
	}
}

impl Claim {
	/// Whether the holder of this key signed it. A key shorter than 2048 bits
	/// never did.
	pub fn is_by( &self , public_pem: &str ) -> bool {
		let Some( key ) = from_pem( public_pem ) else { return false };
		UnparsedPublicKey::new( &RSA_PKCS1_2048_8192_SHA256 , key ).verify( &self.signed , &self.signature ).is_ok()
	}
}

/// Cuts at a character that is not inside quotes.
fn cut( text: &str , at: char ) -> Vec<&str> {
	let mut parts = Vec::new();
	let ( mut from , mut quoted , mut depth ) = ( 0 , false , 0_i32 );
	for ( index , c ) in text.char_indices() {
		match c {
			'"' => quoted = !quoted,
			'(' if !quoted => depth += 1,
			')' if !quoted => depth -= 1,
			_ if c == at && !quoted && depth <= 0 => {
				parts.push( &text[ from..index ] );
				from = index + c.len_utf8();
			}
			_ => {}
		}
	}
	parts.push( &text[ from.. ] );
	parts
}

/// `name="value"` pairs.
fn parameters( text: &str , between: char ) -> Vec<( String , String )> {
	cut( text , between )
		.into_iter()
		.filter_map( |part| part.trim().split_once( '=' ) )
		.map( |( name , value )| ( name.trim().to_string() , value.trim().trim_matches( '"' ).to_string() ) )
		.collect()
}

/// The members of a dictionary header, by name.
fn members( text: &str ) -> Vec<( String , String )> {
	cut( text , ',' )
		.into_iter()
		.filter_map( |part| part.trim().split_once( '=' ) )
		.map( |( name , value )| ( name.trim().to_string() , value.trim().to_string() ) )
		.collect()
}

/// The bytes in a PEM block.
pub fn from_pem( pem: &str ) -> Option<Vec<u8>> {
	let body: String =
		pem.lines().map( str::trim ).filter( |line| !line.is_empty() && !line.starts_with( "-----" ) ).collect();
	from_base64( &body ).filter( |key| !key.is_empty() )
}

pub fn to_pem( der: &[ u8 ] ) -> String {
	let body = base64( der );
	let lines: Vec<&str> =
		body.as_bytes().chunks( 64 ).filter_map( |line| std::str::from_utf8( line ).ok() ).collect();
	format!( "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n" , lines.join( "\n" ) )
}

/// A key to sign with, and the address others find its public half at.
pub struct Signer {
	pub key_id: String,
	pub pair: RsaKeyPair,
}

impl Signer {
	fn signature( &self , text: &str ) -> Result<String> {
		let mut signature = vec![ 0; self.pair.public_modulus_len() ];
		self.pair
			.sign( &RSA_PKCS1_SHA256 , &SystemRandom::new() , text.as_bytes() , &mut signature )
			.map_err( |_| anyhow::anyhow!( "a request could not be signed" ) )?;
		Ok( base64( &signature ) )
	}

	/// The headers that sign a request to `url`.
	pub fn sign( &self , method: &str , url: &url::Url , body: Option<&[ u8 ]> ) -> Result<Vec<( &'static str , String )>> {
		let host = match ( url.host_str().unwrap_or_default() , url.port() ) {
			( host , Some( port ) ) => format!( "{host}:{port}" ),
			( host , None ) => host.to_string(),
		};
		let target = match url.query() {
			Some( query ) => format!( "{}?{query}" , url.path() ),
			None => url.path().to_string(),
		};
		let date = httpdate::fmt_http_date( std::time::SystemTime::now() );
		let mut names = "(request-target) host date".to_string();
		let mut text = format!( "(request-target): {} {target}\nhost: {host}\ndate: {date}" , method.to_lowercase() );
		let mut headers = vec![ ( "date" , date ) ];
		if let Some( body ) = body {
			let digest = format!( "SHA-256={}" , base64( &Sha256::digest( body ) ) );
			names.push_str( " digest content-type" );
			text.push_str( &format!( "\ndigest: {digest}\ncontent-type: {}" , super::KIND ) );
			headers.push( ( "digest" , digest ) );
			headers.push( ( "content-type" , super::KIND.to_string() ) );
		}
		let signature = self.signature( &text )?;
		headers.push( (
			"signature",
			format!(
				"keyId=\"{}\",algorithm=\"rsa-sha256\",headers=\"{names}\",signature=\"{signature}\"",
				self.key_id
			),
		) );
		Ok( headers )
	}

	#[cfg( test )]
	pub fn public_der( &self ) -> &[ u8 ] {
		use aws_lc_rs::signature::KeyPair;
		self.pair.public_key().as_ref()
	}
}

#[cfg( test )]
mod tests {
	use axum::http::{ HeaderName , HeaderValue };

	use super::*;

	fn signer() -> Signer {
		let pair = RsaKeyPair::generate( aws_lc_rs::rsa::KeySize::Rsa2048 ).unwrap();
		Signer { key_id: "https://there.example/users/a#main-key".into() , pair }
	}

	fn headers( list: &[ ( &str , String ) ] ) -> HeaderMap {
		list.iter()
			.map( |( name , value )| {
				( HeaderName::from_bytes( name.as_bytes() ).unwrap() , HeaderValue::from_str( value ).unwrap() )
			} )
			.collect()
	}

	fn request<'r>( method: &'r str , path: &'r str , headers: &'r HeaderMap , body: &'r [ u8 ] ) -> Request<'r> {
		Request {
			method,
			path,
			query: "",
			headers,
			body,
			domain: "here.example",
			origin: "https://here.example",
		}
	}

	#[test]
	fn what_is_signed_here_is_read_here() {
		let signer = signer();
		let pem = to_pem( signer.public_der() );
		let url = url::Url::parse( "https://here.example/inbox" ).unwrap();
		let mut sent = signer.sign( "POST" , &url , Some( b"{}" ) ).unwrap();
		sent.push( ( "host" , "here.example".into() ) );
		let sent = headers( &sent );
		let claim = request( "POST" , "/inbox" , &sent , b"{}" ).claim().unwrap();
		assert_eq!( claim.key_id , signer.key_id );
		assert!( claim.is_by( &pem ) );
		assert!( !claim.is_by( &to_pem( super::tests::signer().public_der() ) ) );
		assert!( !claim.is_by( "" ) && !claim.is_by( "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----" ) );

		// Another body, address or method is not what was signed.
		assert!( request( "POST" , "/inbox" , &sent , b"{ }" ).claim().is_err() );
		assert!( !request( "POST" , "/users/x/inbox" , &sent , b"{}" ).claim().unwrap().is_by( &pem ) );
		let elsewhere = Request { domain: "other.example" , ..request( "POST" , "/inbox" , &sent , b"{}" ) };
		assert!( elsewhere.claim().is_err() );
	}

	#[test]
	fn a_signature_has_to_cover_what_matters_and_be_new() {
		let signer = signer();
		let make = |names: &str , date: &str| {
			headers( &[
				( "host" , "here.example".into() ),
				( "date" , date.into() ),
				( "digest" , format!( "SHA-256={}" , base64( &Sha256::digest( b"{}" ) ) ) ),
				( "signature" , format!( "keyId=\"{}\",headers=\"{names}\",signature=\"AAAA\"" , signer.key_id ) ),
			] )
		};
		let now = httpdate::fmt_http_date( std::time::SystemTime::now() );
		let old = httpdate::fmt_http_date( std::time::SystemTime::now() - std::time::Duration::from_secs( 13 * 3600 ) );
		let ahead = httpdate::fmt_http_date( std::time::SystemTime::now() + std::time::Duration::from_secs( 2 * 3600 ) );
		let whole = "(request-target) host date digest";
		let is_good = |names: &str , date: &str| {
			let sent = make( names , date );
			request( "POST" , "/inbox" , &sent , b"{}" ).claim().is_ok()
		};
		assert!( is_good( whole , &now ) );
		for names in [ "" , "date" , "(request-target) host date" , "host date digest" , "(request-target) date digest" , "(request-target) host digest" , "(request-target) host date digest missing" ] {
			assert!( !is_good( names , &now ) , "{names}" );
		}
		assert!( !is_good( whole , &old ) && !is_good( whole , &ahead ) && !is_good( whole , "yesterday" ) );
	}

	#[test]
	fn the_standard_way_is_read_too() {
		let signer = signer();
		let pem = to_pem( signer.public_der() );
		let digest = format!( "sha-256=:{}:" , base64( &Sha256::digest( b"{}" ) ) );
		let make = |covered: &str , created: i64 , digest: &str| {
			let input = format!( "({covered});created={created};keyid=\"{}\"" , signer.key_id );
			let mut lines = Vec::new();
			for name in covered.split( ' ' ) {
				let value = match name {
					"\"@method\"" => "POST",
					"\"@target-uri\"" => "https://here.example/inbox",
					_ => digest,
				};
				lines.push( format!( "{name}: {value}" ) );
			}
			lines.push( format!( "\"@signature-params\": {input}" ) );
			let signature = signer.signature( &lines.join( "\n" ) ).unwrap();
			headers( &[
				( "host" , "here.example".into() ),
				( "content-digest" , digest.into() ),
				( "signature-input" , format!( "sig1={input}" ) ),
				( "signature" , format!( "sig1=:{signature}:" ) ),
			] )
		};
		let whole = "\"@method\" \"@target-uri\" \"content-digest\"";
		let now = Time::now().unix();
		let sent = make( whole , now , &digest );
		let claim = request( "POST" , "/inbox" , &sent , b"{}" ).claim().unwrap();
		assert!( claim.is_by( &pem ) );
		assert_eq!( claim.key_id , signer.key_id );
		assert!( request( "POST" , "/inbox" , &sent , b"[]" ).claim().is_err() );
		assert!( !request( "POST" , "/other" , &sent , b"{}" ).claim().unwrap().is_by( &pem ) );
		for sent in [
			make( "\"@method\" \"@target-uri\"" , now , &digest ),
			make( "\"@method\" \"content-digest\"" , now , &digest ),
			make( "\"@target-uri\" \"content-digest\"" , now , &digest ),
			make( whole , now - 13 * 3600 , &digest ),
		] {
			assert!( request( "POST" , "/inbox" , &sent , b"{}" ).claim().is_err() );
		}
	}
}
