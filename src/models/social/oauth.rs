//! Apps someone signs in to: the app itself, the short-lived code it is given,
//! and the token it keeps (RFC 6749, RFC 7636).
//!
//! A token is not an API key. It works for the app API alone, for what its
//! scopes say, and dies with its account, or with the API key whose login link
//! opened the session that allowed it.

use serde::{ Deserialize , Serialize };

use crate::db::{ OAUTH_APPS , OAUTH_CODES , OAUTH_TOKENS , Tx };
use crate::encryption::{ self , random_token };
use crate::errors::{ Refusal , Result , not_found , refuse };
use crate::models::{ User , api_keys , users };
use crate::time::Time;

/// Where an app that cannot be sent back to has the code shown instead.
pub const OUT_OF_BAND: &str = "urn:ietf:wg:oauth:2.0:oob";
const CODE_SECONDS: i64 = 300;
/// How often a token in use is written to.
const TOUCH_SECONDS: i64 = 15 * 60;
/// An app nobody ever signed in to is dropped after this.
const UNUSED_APP_DAYS: i64 = 7;

/// Every scope there is. One that is not here is refused.
pub const SCOPES: &[ &str ] = &[
	"read",
	"read:accounts",
	"read:blocks",
	"read:bookmarks",
	"read:favourites",
	"read:filters",
	"read:follows",
	"read:lists",
	"read:mutes",
	"read:notifications",
	"read:search",
	"read:statuses",
	"write",
	"write:accounts",
	"write:blocks",
	"write:bookmarks",
	"write:conversations",
	"write:favourites",
	"write:filters",
	"write:follows",
	"write:lists",
	"write:media",
	"write:mutes",
	"write:notifications",
	"write:reports",
	"write:statuses",
	"follow",
	"push",
	"profile",
];

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct OauthApp {
	/// Also its `client_id`, with the instance in front.
	pub id: String,
	pub secret_hash: String,
	pub name: String,
	pub website: String,
	pub redirect_uris: Vec<String>,
	pub scopes: Vec<String>,
	pub created_at: Option<Time>,
	pub used: bool,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
struct Code {
	app_id: String,
	user_id: u64,
	redirect_uri: String,
	scopes: Vec<String>,
	/// The S256 challenge, or empty.
	challenge: String,
	expires_at: Option<Time>,
	minted_by_key: String,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Token {
	pub id: String,
	pub secret_hash: String,
	pub app_id: String,
	pub app_name: String,
	pub app_website: String,
	/// 0 for a token of the app itself, which reads only what is public.
	pub user_id: u64,
	pub scopes: Vec<String>,
	pub created_at: Option<Time>,
	pub last_used_at: Option<Time>,
	/// The API key whose login link opened the session that let the app in, or
	/// empty. The token works only while that key does (KEY-22).
	pub minted_by_key: String,
}

impl Token {
	/// Whether it may do what needs `wanted`: `write` covers
	/// `write:statuses`, and the old `follow` covers follows, blocks and
	/// mutes.
	pub fn allows( &self , wanted: &str ) -> bool {
		covers( &self.scopes , wanted )
	}
}

fn covers( granted: &[ String ] , wanted: &str ) -> bool {
	let broad = wanted.split( ':' ).next().unwrap_or( wanted );
	let by_follow = matches!(
		wanted.split_once( ':' ).map( |( _ , what )| what ),
		Some( "follows" | "blocks" | "mutes" )
	);
	granted
		.iter()
		.any( |own| own == wanted || own == broad || ( own == "follow" && by_follow ) )
}

/// Reads a scope string. An unknown word is refused; none means `read`.
pub fn parse_scopes( text: &str ) -> Result<Vec<String> , Refusal> {
	let mut scopes: Vec<String> = Vec::new();
	for word in text.split( [ ' ' , '+' , ',' ] ).filter( |word| !word.is_empty() ) {
		// Apps made for the server's own admin API ask for these too. They are
		// left out rather than refused, so the app still works.
		if word.starts_with( "admin:" ) {
			continue;
		}
		if !SCOPES.contains( &word ) {
			return Err( refuse( 400 , "The requested scope is invalid, unknown, or malformed." ) );
		}
		if !scopes.iter().any( |own| own == word ) {
			scopes.push( word.to_string() );
		}
	}
	if scopes.is_empty() {
		scopes.push( "read".into() );
	}
	Ok( scopes )
}

/// A redirect goes to a web page over https, to this machine, or to an app's
/// own scheme. Never to something that runs in the page.
fn redirect_fits( uri: &str ) -> bool {
	if uri == OUT_OF_BAND {
		return true;
	}
	let Ok( parsed ) = url::Url::parse( uri ) else { return false };
	if uri.len() > 2000 || parsed.fragment().is_some() {
		return false;
	}
	match parsed.scheme() {
		"https" => parsed.host().is_some(),
		"http" => matches!( parsed.host_str() , Some( "localhost" | "127.0.0.1" | "[::1]" ) ),
		"javascript" | "data" | "vbscript" | "file" | "blob" | "about" | "view-source" | "ws"
		| "wss" | "ftp" => false,
		_ => true,
	}
}

/// Registers an app. Answers it with its secret, shown once.
pub fn register(
	tx: &Tx,
	name: &str,
	website: &str,
	redirect_uris: Vec<String>,
	scopes: Vec<String>,
) -> Result<( OauthApp , String )> {
	let name = name.trim();
	if name.is_empty() || name.chars().count() > 60 {
		return Err( refuse( 422 , "Validation failed: Name can't be blank or over 60 characters" ).into() );
	}
	if redirect_uris.is_empty()
		|| redirect_uris.len() > 20
		|| !redirect_uris.iter().all( |uri| redirect_fits( uri ) )
	{
		return Err( refuse( 422 , "Validation failed: Redirect URI must be an absolute URI." ).into() );
	}
	let is_page = |text: &str| {
		text.len() <= 2000
			&& url::Url::parse( text ).is_ok_and( |url| matches!( url.scheme() , "https" | "http" ) )
	};
	let secret = random_token::<32>();
	let app = OauthApp {
		id: random_token::<12>(),
		secret_hash: encryption::hash_token( &secret ),
		name: name.to_string(),
		website: if is_page( website ) { website.to_string() } else { String::new() },
		redirect_uris,
		scopes,
		created_at: Some( Time::now() ),
		used: false,
	};
	tx.put( OAUTH_APPS , &app.id , &app )?;
	Ok( ( app , secret ) )
}

pub fn app( tx: &Tx , id: &str ) -> Result<Option<OauthApp>> {
	tx.get( OAUTH_APPS , id )
}

/// What the consent screen is about, once everything in it holds.
pub struct Asked {
	pub app: OauthApp,
	pub redirect_uri: String,
	pub scopes: Vec<String>,
	pub challenge: String,
}

pub struct AskedIn<'a> {
	pub response_type: &'a str,
	pub client_id: &'a str,
	pub redirect_uri: &'a str,
	pub scope: &'a str,
	pub challenge: &'a str,
	pub challenge_method: &'a str,
}

/// Checks what an app asks for. Nothing here is sent back to the app: until
/// the redirect address is known to be its own, there is nowhere safe to.
pub fn check( tx: &Tx , asked: &AskedIn ) -> Result<Asked> {
	let app = app( tx , asked.client_id )?.ok_or_else( || {
		refuse( 400 , "This app is not known here. Remove it in the app and add it again." )
	} )?;
	if !app.redirect_uris.iter().any( |own| own == asked.redirect_uri ) {
		return Err( refuse( 400 , "The app asked to go back to an address it did not register." ).into() );
	}
	if asked.response_type != "code" {
		return Err( refuse( 400 , "This server only supports the code response type." ).into() );
	}
	let scopes = parse_scopes( asked.scope )?;
	if !scopes.iter().all( |scope| covers( &app.scopes , scope ) ) {
		return Err( refuse( 400 , "The app asked for more than it registered for." ).into() );
	}
	if !asked.challenge.is_empty()
		&& ( asked.challenge_method != "S256" || asked.challenge.len() != 43 )
	{
		return Err( refuse( 400 , "The app's code challenge must be S256." ).into() );
	}
	Ok( Asked {
		app,
		redirect_uri: asked.redirect_uri.to_string(),
		scopes,
		challenge: asked.challenge.to_string(),
	} )
}

/// The person said yes: a code for the app, good once and for five minutes.
/// `minted_by_key` is the key behind their session, or empty.
pub fn grant( tx: &Tx , asked: &Asked , user_id: u64 , minted_by_key: &str ) -> Result<String> {
	let code = random_token::<32>();
	let record = Code {
		app_id: asked.app.id.clone(),
		user_id,
		redirect_uri: asked.redirect_uri.clone(),
		scopes: asked.scopes.clone(),
		challenge: asked.challenge.clone(),
		expires_at: Some( Time::now().plus_seconds( CODE_SECONDS ) ),
		minted_by_key: minted_by_key.to_string(),
	};
	tx.put( OAUTH_CODES , encryption::hash_token( &code ) , &record )?;
	tx.update::<OauthApp>( OAUTH_APPS , &asked.app.id , |app| {
		app.used = true;
		Ok( () )
	} )?;
	Ok( code )
}

fn bad_grant() -> Refusal {
	refuse(
		400,
		"The provided authorization grant is invalid, expired, revoked, or does not match.",
	)
	.with( "error" , "invalid_grant" )
}

pub fn bad_client() -> Refusal {
	refuse( 401 , "Client authentication failed: unknown client or wrong secret." )
}

/// The app that holds this id and secret.
pub fn authenticate_app( tx: &Tx , id: &str , secret: &str ) -> Result<OauthApp> {
	let found = app( tx , id )?;
	let hash = found.as_ref().map_or_else( || encryption::hash_token( "" ) , |app| app.secret_hash.clone() );
	let fits = encryption::token_matches( secret , &hash );
	found.filter( |_| fits ).ok_or_else( || bad_client().into() )
}

/// Trades a code for a token. The code is spent whatever comes of it, so the
/// caller commits even when this answers a refusal inside `Ok`.
pub fn redeem(
	tx: &Tx,
	app: &OauthApp,
	code: &str,
	redirect_uri: &str,
	verifier: &str,
) -> Result<Result<( Token , String ) , Refusal>> {
	let key = encryption::hash_token( code );
	let Some( record ) = tx.get::<Code>( OAUTH_CODES , &key )? else { return Ok( Err( bad_grant() ) ) };
	tx.delete( OAUTH_CODES , &key )?;
	let verified = if record.challenge.is_empty() {
		verifier.is_empty()
	} else {
		let digest = <sha2::Sha256 as sha2::Digest>::digest( verifier.as_bytes() );
		encryption::same( &encryption::base64url( &digest ) , &record.challenge )
	};
	let fits = record.app_id == app.id
		&& record.redirect_uri == redirect_uri
		&& record.expires_at.is_some_and( |at| !at.is_past() )
		&& verified;
	if !fits {
		return Ok( Err( bad_grant() ) );
	}
	if !key_is_live( tx , &record.minted_by_key )? {
		return Ok( Err( bad_grant() ) );
	}
	Ok( Ok( issue( tx , app , record.user_id , record.scopes , &record.minted_by_key )? ) )
}

/// Whether the key behind a sign-in still works. No key is no limit.
fn key_is_live( tx: &Tx , key_id: &str ) -> Result<bool> {
	if key_id.is_empty() {
		return Ok( true );
	}
	match api_keys::get( tx , key_id )? {
		Some( key ) => api_keys::is_live( tx , &key ),
		None => Ok( false ),
	}
}

/// Ends the app sign-ins a key's sessions allowed (KEY-22), and the codes not
/// yet traded. Answers how many apps were signed out.
pub fn end_made_by_key( tx: &Tx , key_id: &str ) -> Result<usize> {
	tx.delete_where::<Code>( OAUTH_CODES , |code| code.minted_by_key == key_id )?;
	Ok( tx.delete_where::<Token>( OAUTH_TOKENS , |token| token.minted_by_key == key_id )? )
}

/// A token for an account, or with no user for the app itself.
pub fn issue(
	tx: &Tx,
	app: &OauthApp,
	user_id: u64,
	scopes: Vec<String>,
	minted_by_key: &str,
) -> Result<( Token , String )> {
	let secret = random_token::<32>();
	let token = Token {
		id: random_token::<12>(),
		secret_hash: encryption::hash_token( &secret ),
		app_id: app.id.clone(),
		app_name: app.name.clone(),
		app_website: app.website.clone(),
		user_id,
		scopes,
		created_at: Some( Time::now() ),
		last_used_at: None,
		minted_by_key: minted_by_key.to_string(),
	};
	tx.put( OAUTH_TOKENS , &token.id , &token )?;
	let whole = format!( "{}.{secret}" , token.id );
	Ok( ( token , whole ) )
}

/// The token behind `<id>.<secret>`, and its account if that still works. A
/// token of the app itself has none.
pub fn authenticate( tx: &Tx , credential: &str ) -> Result<Option<( Token , Option<User> )>> {
	let Some( ( id , secret ) ) = credential.split_once( '.' ) else { return Ok( None ) };
	let Some( token ) = tx.get::<Token>( OAUTH_TOKENS , id )? else { return Ok( None ) };
	if !encryption::token_matches( secret , &token.secret_hash ) {
		return Ok( None );
	}
	if token.user_id == 0 {
		return Ok( Some( ( token , None ) ) );
	}
	if !key_is_live( tx , &token.minted_by_key )? {
		return Ok( None );
	}
	let user = users::get( tx , token.user_id )?.filter( User::is_live );
	Ok( user.map( |user| ( token , Some( user ) ) ) )
}

pub fn needs_touch( token: &Token ) -> bool {
	token.last_used_at.is_none_or( |at| Time::now().seconds_since( at ) >= TOUCH_SECONDS )
}

pub fn touch( tx: &Tx , id: &str ) -> Result<()> {
	tx.update::<Token>( OAUTH_TOKENS , id , |token| {
		token.last_used_at = Some( Time::now() );
		Ok( () )
	} )?;
	Ok( () )
}

/// The apps an account is signed in to, newest first.
pub fn of_user( tx: &Tx , user_id: u64 ) -> Result<Vec<Token>> {
	let mut tokens: Vec<Token> =
		tx.list::<Token>( OAUTH_TOKENS )?.into_iter().filter( |token| token.user_id == user_id ).collect();
	tokens.sort_by( |a , b| b.created_at.cmp( &a.created_at ) );
	Ok( tokens )
}

/// Signs one app out.
pub fn revoke( tx: &Tx , user_id: u64 , id: &str ) -> Result<()> {
	tx.get::<Token>( OAUTH_TOKENS , id )?
		.filter( |token| token.user_id == user_id )
		.ok_or_else( || not_found( "no such app" ) )?;
	tx.delete( OAUTH_TOKENS , id )?;
	Ok( () )
}

/// An app gives its own token back. Answers nothing about whether there was
/// one (RFC 7009).
pub fn give_back( tx: &Tx , app: &OauthApp , credential: &str ) -> Result<()> {
	if let Some( ( token , _ ) ) = authenticate( tx , credential )?
		&& token.app_id == app.id
	{
		tx.delete( OAUTH_TOKENS , &token.id )?;
	}
	Ok( () )
}

/// Drops what has run out: codes, tokens of accounts that are gone, and apps
/// nobody signed in to.
pub fn purge( tx: &Tx ) -> Result<usize> {
	let mut removed = tx.delete_where::<Code>( OAUTH_CODES , |code| {
		code.expires_at.is_none_or( Time::is_past )
	} )?;
	let users: std::collections::HashSet<u64> =
		users::list( tx )?.into_iter().map( |user| user.id ).collect();
	removed += tx.delete_where::<Token>( OAUTH_TOKENS , |token| {
		let old = token
			.last_used_at
			.or( token.created_at )
			.is_none_or( |at| at.plus_days( UNUSED_APP_DAYS ).is_past() );
		if token.user_id == 0 { old } else { !users.contains( &token.user_id ) }
	} )?;
	removed += tx.delete_where::<OauthApp>( OAUTH_APPS , |app| {
		!app.used && app.created_at.is_none_or( |at| at.plus_days( UNUSED_APP_DAYS ).is_past() )
	} )?;
	Ok( removed )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::Role;
	use crate::models::credentials::test_support::{ account , store };

	const BACK: &str = "https://app.example/back";

	fn scopes( text: &str ) -> Vec<String> {
		parse_scopes( text ).unwrap()
	}

	fn challenge( verifier: &str ) -> String {
		encryption::base64url( &<sha2::Sha256 as sha2::Digest>::digest( verifier.as_bytes() ) )
	}

	#[test]
	fn a_scope_covers_what_is_under_it_and_nothing_else() {
		let token = |text| Token { scopes: scopes( text ) , ..Token::default() };
		assert!( token( "read" ).allows( "read:statuses" ) );
		assert!( !token( "read" ).allows( "write:statuses" ) );
		assert!( !token( "read:statuses" ).allows( "read" ) );
		assert!( !token( "read:statuses" ).allows( "read:accounts" ) );
		assert!( token( "follow" ).allows( "write:follows" ) );
		assert!( token( "follow" ).allows( "read:blocks" ) );
		assert!( !token( "follow" ).allows( "write:statuses" ) );
		assert!( parse_scopes( "read everything" ).is_err() );
		assert_eq!( scopes( "read admin:read" ) , [ "read" ] );
		assert_eq!( scopes( "" ) , [ "read" ] );
	}

	#[test]
	fn a_redirect_cannot_run_in_the_page() {
		for good in [ BACK , "myapp://callback" , OUT_OF_BAND , "http://localhost:3000/x" ] {
			assert!( redirect_fits( good ) , "{good}" );
		}
		for bad in [ "javascript:alert(1)" , "data:text/html,x" , "http://app.example/" , "/x" , "" , "https://a/#b" ] {
			assert!( !redirect_fits( bad ) , "{bad}" );
		}
	}

	#[test]
	fn a_code_works_once_for_its_app_with_its_verifier() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let register = |name: &str| {
			store.write( |tx| register( tx , name , "" , vec![ BACK.into() ] , scopes( "read write" ) ) ).unwrap()
		};
		let ( ( app , secret ) , ( other , _ ) ) = ( register( "One" ) , register( "Two" ) );
		let verifier = "v".repeat( 50 );
		let code = || {
			store
				.write( |tx| {
					let challenge = challenge( &verifier );
					let asked = check( tx , &AskedIn {
						response_type: "code",
						client_id: &app.id,
						redirect_uri: BACK,
						scope: "read",
						challenge: &challenge,
						challenge_method: "S256",
					} )?;
					grant( tx , &asked , ann.id , "" )
				} )
				.unwrap()
		};
		let redeem = |app: &OauthApp , code: &str , back: &str , verifier: &str| {
			store.write( |tx| redeem( tx , app , code , back , verifier ) ).unwrap()
		};
		assert!( redeem( &other , &code() , BACK , &verifier ).is_err() );
		assert!( redeem( &app , &code() , "https://app.example/other" , &verifier ).is_err() );
		assert!( redeem( &app , &code() , BACK , "wrong" ).is_err() );
		assert!( redeem( &app , &code() , BACK , "" ).is_err() );
		let good = code();
		let ( token , whole ) = redeem( &app , &good , BACK , &verifier ).unwrap();
		assert_eq!( token.user_id , ann.id );
		assert!( redeem( &app , &good , BACK , &verifier ).is_err() , "a code works once" );

		let who = |whole: &str| store.read( |tx| authenticate( tx , whole ) ).unwrap();
		assert_eq!( who( &whole ).unwrap().1.unwrap().id , ann.id );
		assert!( who( &format!( "{}.nope" , token.id ) ).is_none() );
		assert!( store.read( |tx| authenticate_app( tx , &app.id , &secret ) ).is_ok() );
		assert!( store.read( |tx| authenticate_app( tx , &app.id , "nope" ) ).is_err() );
		store.write( |tx| give_back( tx , &other , &whole ) ).unwrap();
		assert!( who( &whole ).is_some() , "only its own app gives a token back" );
		store.write( |tx| revoke( tx , ann.id , &token.id ) ).unwrap();
		assert!( who( &whole ).is_none() );
	}

	#[test]
	fn an_app_let_in_through_a_key_ends_with_the_key() {
		use crate::models::credentials::{ self , test_support::by };
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::Admin );
		let ( app , _ ) =
			store.write( |tx| register( tx , "One" , "" , vec![ BACK.into() ] , scopes( "read" ) ) ).unwrap();
		let key = store
			.write( |tx| {
				api_keys::create_own(
					tx,
					&by( &ann ),
					3600,
					api_keys::NewKey {
						name: "k".into(),
						role: Role::Admin,
						lifetime: api_keys::Lifetime::Default,
					},
				)
			} )
			.unwrap()
			.key;
		let code = || {
			store
				.write( |tx| {
					let asked = check( tx , &AskedIn {
						response_type: "code",
						client_id: &app.id,
						redirect_uri: BACK,
						scope: "read",
						challenge: "",
						challenge_method: "",
					} )?;
					grant( tx , &asked , ann.id , &key.id )
				} )
				.unwrap()
		};
		let redeem = |code: &str| store.write( |tx| redeem( tx , &app , code , BACK , "" ) ).unwrap();
		let works = |whole: &str| store.read( |tx| authenticate( tx , whole ) ).unwrap().is_some();
		let ( token , whole ) = redeem( &code() ).unwrap();
		assert_eq!( token.minted_by_key , key.id );
		assert!( works( &whole ) );
		let ( _ , own ) =
			store.write( |tx| issue( tx , &app , ann.id , scopes( "read" ) , "" ) ).unwrap();
		let waiting = code();
		store.write( |tx| credentials::void_made_by( tx , &[ key.id.clone() ] ) ).unwrap();
		assert!( !works( &whole ) );
		assert!( redeem( &waiting ).is_err() , "a code from before does not outlive the key" );
		assert!( works( &own ) , "apps let in without the key stay" );
	}

	#[test]
	fn an_app_asks_only_for_what_it_registered() {
		let ( _folder , store ) = store();
		let ( app , _ ) =
			store.write( |tx| register( tx , "One" , "" , vec![ BACK.into() ] , scopes( "read" ) ) ).unwrap();
		let ask = |redirect_uri: &str , scope: &str , method: &str| {
			let challenge = if method.is_empty() { String::new() } else { challenge( "x" ) };
			store
				.read( |tx| {
					check( tx , &AskedIn {
						response_type: "code",
						client_id: &app.id,
						redirect_uri,
						scope,
						challenge: &challenge,
						challenge_method: method,
					} )
				} )
				.is_ok()
		};
		assert!( ask( BACK , "read:accounts" , "" ) );
		assert!( !ask( BACK , "write" , "" ) );
		assert!( !ask( "https://evil.example/" , "read" , "" ) );
		assert!( !ask( BACK , "read" , "plain" ) );
	}
}
