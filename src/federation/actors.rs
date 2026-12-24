//! The people of other servers: finding them, and keeping what their server
//! says about them.

use serde_json::Value;

use super::client::Remote;
use super::signature::{ Request , from_pem };
use super::{ id_of , is_a , many , objects , servers , text_of };
use crate::db::{ SOCIAL_URIS , Tx };
use crate::errors::{ Refusal , Result , not_found , refuse };
use crate::models::social::accounts::{ self , Account , Field };
use crate::models::social::{ Cx , media , new_id , text };
use crate::social;
use crate::time::Time;

pub const TYPES: &[ &str ] = &[ "Person" , "Service" , "Application" , "Group" , "Organization" ];
/// Asked for again when someone looks and it is older than this.
const FRESH_SECONDS: i64 = 24 * 3600;
/// A key that does not fit is asked for again, but not more often than this.
const KEY_SECONDS: i64 = 300;
const MAX_NAME: usize = 200;
const MAX_NOTE: usize = 20_000;
const MAX_FIELDS: usize = 20;

fn unusable( why: &str ) -> Refusal {
	refuse( 422 , format!( "that account cannot be used here: {why}" ) )
}

fn is_fresh( account: &Account , seconds: i64 ) -> bool {
	account.fetched_at.is_some_and( |at| Time::now().seconds_since( at ) < seconds )
}

/// Someone by their address, from here if that is recent, else from there.
pub fn at( remote: &Remote , address: &str ) -> Result<Account> {
	let known = remote.scope.store.read( |tx| accounts::by_uri( tx , address ) )?;
	if let Some( known ) = &known
		&& ( known.gone || is_fresh( known , FRESH_SECONDS ) )
	{
		return Ok( known.clone() );
	}
	match ( fetch( remote , address ) , known ) {
		( Err( _ ) , Some( known ) ) => Ok( known ),
		( fetched , _ ) => fetched,
	}
}

pub fn fetch( remote: &Remote , address: &str ) -> Result<Account> {
	let value = remote.object( address )?;
	// A key kept at an address of its own names its owner.
	if !is_a( &value , TYPES )
		&& let Some( owner ) = value.get( "owner" ).and_then( Value::as_str )
	{
		return keep( remote , &remote.object( owner )? );
	}
	keep( remote , &value )
}

/// What WebFinger says about `name@domain`.
struct Finger {
	name: String,
	domain: String,
	uri: String,
}

fn finger( remote: &Remote , domain: &str , name: &str ) -> Result<Finger> {
	let origin = social::origin_of( domain , remote.for_tests );
	let mut url = url::Url::parse( &format!( "{origin}/.well-known/webfinger" ) )
		.map_err( |_| refuse( 422 , "that is not a server" ) )?;
	url.query_pairs_mut().append_pair( "resource" , &format!( "acct:{name}@{domain}" ) );
	let got = remote.get( url.as_str() , "application/jrd+json, application/json" , true , 256 << 10 )?;
	let value: Value = Some( got )
		.filter( |got| got.status == 200 )
		.and_then( |got| serde_json::from_slice( &got.bytes ).ok() )
		.ok_or_else( || not_found( "Record not found" ) )?;
	let subject = text_of( &value , "subject" ).trim_start_matches( "acct:" );
	let ( own , at ) = subject.split_once( '@' ).unwrap_or( ( name , domain ) );
	let uri = many( value.get( "links" ) )
		.into_iter()
		.find( |link| {
			let kind = text_of( link , "type" );
			text_of( link , "rel" ) == "self"
				&& ( kind.starts_with( "application/activity+json" ) || kind.starts_with( "application/ld+json" ) )
		} )
		.map( |link| text_of( link , "href" ).to_string() )
		.ok_or_else( || not_found( "Record not found" ) )?;
	Ok( Finger { name: own.to_string() , domain: servers::clean( at )? , uri } )
}

/// Someone by the name people write.
pub fn by_name( remote: &Remote , name: &str , domain: &str ) -> Result<Account> {
	let domain = servers::clean( domain )?;
	if let Some( known ) = remote.scope.store.read( |tx| accounts::by_name( tx , name , &domain ) )?
		&& ( known.gone || is_fresh( &known , FRESH_SECONDS ) )
	{
		return Ok( known );
	}
	at( remote , &finger( remote , &domain , name )?.uri )
}

/// The domain in someone's name. It may be another than the server's own, but
/// only if that domain agrees.
fn domain_of( remote: &Remote , name: &str , host: &str , uri: &str ) -> String {
	let agreed = || -> Result<Option<String>> {
		let own = finger( remote , host , name )?;
		if own.uri != uri || !own.name.eq_ignore_ascii_case( name ) || own.domain == host {
			return Ok( None );
		}
		let back = finger( remote , &own.domain , name )?;
		let is_agreed = back.uri == uri && back.domain == own.domain && own.domain != remote.env.domain;
		Ok( is_agreed.then_some( own.domain ) )
	};
	agreed().ok().flatten().unwrap_or_else( || host.to_string() )
}

fn is_name( name: &str ) -> bool {
	!name.is_empty()
		&& name.len() <= 100
		&& name.chars().all( |c| c.is_alphanumeric() || matches!( c , '_' | '-' | '.' | ':' ) )
}

fn short( text: &str , most: usize ) -> String {
	text.trim().chars().take( most ).collect()
}

/// The address of a picture given as an `Image`, or as a list of them.
fn picture_of<'v>( remote: &Remote , value: &'v Value , name: &str ) -> Option<&'v str> {
	let first = many( value.get( name ) ).into_iter().next()?;
	let url = first.get( "url" ).and_then( |url| url.as_str().or_else( || url.get( "href" )?.as_str() ) ).or( first.as_str() )?;
	remote.host( url ).map( |_| url )
}

fn keep_picture( cx: &Cx , account: u64 , old: u64 , url: Option<&str> ) -> Result<u64> {
	let had = media::get( cx.tx , old )?;
	if had.as_ref().map( |had| had.remote_url.as_str() ) == url {
		return Ok( old );
	}
	media::detach( cx.tx , old )?;
	match url {
		Some( url ) => Ok( media::remote( cx.tx , account , url , "image" , "" , account )?.id ),
		None => Ok( 0 ),
	}
}

/// Keeps what a server says about one of its people. `value` has to have come
/// from that server, or be signed by the person it is about.
pub fn keep( remote: &Remote , value: &Value ) -> Result<Account> {
	let uri = id_of( value ).ok_or_else( || unusable( "it has no address" ) )?;
	let host = remote.check( uri )?;
	let name = text_of( value , "preferredUsername" );
	if !is_a( value , TYPES ) || !is_name( name ) {
		return Err( unusable( "it is not a person" ).into() );
	}
	let inbox = text_of( value , "inbox" );
	remote.check( inbox )?;
	let shared = value.get( "endpoints" ).map_or( "" , |own| text_of( own , "sharedInbox" ) );
	let shared = if remote.check( shared ).is_ok() { shared } else { "" };
	let key = value.get( "publicKey" ).and_then( |key| many( Some( key ) ).into_iter().next() );
	let key = key
		.filter( |key| {
			text_of( key , "owner" ) == uri
				&& id_of( key ).and_then( |id| remote.host( id ) ).as_deref() == Some( host.as_str() )
				&& from_pem( text_of( key , "publicKeyPem" ) ).is_some()
		} )
		.ok_or_else( || unusable( "it has no key" ) )?;

	let known = remote.scope.store.read( |tx| accounts::by_uri( tx , uri ) )?;
	let domain = match &known {
		Some( known ) => known.domain.clone(),
		None => domain_of( remote , name , &host , uri ),
	};
	if !remote.may_talk( &domain )? {
		return Err( refuse( 403 , format!( "this server does not talk to {domain}" ) ).into() );
	}
	let fields = many( value.get( "attachment" ) )
		.into_iter()
		.filter( |field| is_a( field , &[ "PropertyValue" ] ) )
		.take( MAX_FIELDS )
		.map( |field| Field {
			name: short( text_of( field , "name" ) , MAX_NAME ),
			value: text::clean_html( &short( text_of( field , "value" ) , 2000 ) ),
		} )
		.collect::<Vec<_>>();
	let ( avatar , header ) = ( picture_of( remote , value , "icon" ) , picture_of( remote , value , "image" ) );
	let url = many( value.get( "url" ) ).into_iter().find_map( |url| url.as_str().or_else( || url.get( "href" )?.as_str() ) );
	// A page that is not on the web is not linked to.
	let url = url.filter( |url| remote.host( url ).is_some() ).unwrap_or( uri );

	social::write( remote.app , remote.scope , "" , |cx| {
		let found = accounts::by_uri( cx.tx , uri )?;
		let is_new = found.is_none();
		let mut own = found.unwrap_or_else( || Account {
			id: new_id(),
			username: name.to_string(),
			domain: domain.clone(),
			uri: uri.to_string(),
			created_at: Some( published( value ) ),
			..Account::default()
		} );
		if own.gone {
			return Err( not_found( "Record not found" ).into() );
		}
		if is_new && let Some( former ) = accounts::by_name( cx.tx , name , &domain )? {
			// The server gave the name to someone else.
			accounts::update( cx.tx , former.id , |former| {
				former.gone = true;
				Ok( () )
			} )?;
		}
		own.display_name = short( &text::plain( text_of( value , "name" ) ) , MAX_NAME );
		own.note = text::clean_html( &short( text_of( value , "summary" ) , MAX_NOTE ) );
		own.fields = fields;
		own.locked = value.get( "manuallyApprovesFollowers" ).and_then( Value::as_bool ).unwrap_or( false );
		own.discoverable = value.get( "discoverable" ).and_then( Value::as_bool ).unwrap_or( false );
		own.hidden_from_search = !value.get( "indexable" ).and_then( Value::as_bool ).unwrap_or( false );
		own.bot = is_a( value , &[ "Service" , "Application" ] );
		own.url = url.to_string();
		own.inbox = inbox.to_string();
		own.shared_inbox = shared.to_string();
		own.followers_uri = value.get( "followers" ).and_then( id_of ).unwrap_or_default().to_string();
		own.key_id = id_of( key ).unwrap_or_default().to_string();
		own.public_key = text_of( key , "publicKeyPem" ).to_string();
		own.fetched_at = Some( Time::now() );
		own.avatar = keep_picture( cx , own.id , own.avatar , avatar )?;
		own.header = keep_picture( cx , own.id , own.header , header )?;
		if is_new {
			accounts::put_new( cx.tx , &own )?;
		} else {
			accounts::put( cx.tx , &own )?;
		}
		if !own.key_id.starts_with( &own.uri ) && !cx.tx.has( SOCIAL_URIS , &own.key_id )? {
			cx.tx.put( SOCIAL_URIS , &own.key_id , &own.id )?;
		}
		Ok( own )
	} )
}

/// When something says it was made. Never later than now.
pub fn published( value: &Value ) -> Time {
	let now = Time::now();
	Time::parse( text_of( value , "published" ) ).filter( |at| at.unix() > 0 ).map_or( now , |at| at.min( now ) )
}

fn by_key( tx: &Tx , key_id: &str ) -> Result<Option<Account>> {
	let owner = key_id.split( '#' ).next().unwrap_or_default();
	let found = match accounts::by_uri( tx , owner )? {
		Some( found ) => Some( found ),
		None => accounts::by_uri( tx , key_id )?,
	};
	Ok( found.filter( |found| found.key_id == key_id ) )
}

/// Who signed a request. The server is checked before anything is asked of
/// it, and a key that no longer fits is asked for once more.
pub fn signer( remote: &Remote , request: &Request ) -> Result<Account> {
	let refused = |why: &str| refuse( 401 , format!( "the request's signature was not accepted: {why}" ) );
	let claim = request.claim()?;
	let host = remote.check( &claim.key_id )?;
	let known = remote.scope.store.read( |tx| by_key( tx , &claim.key_id ) )?;
	if let Some( known ) = known {
		if !known.is_shown() {
			return Err( refuse( 403 , "that account is not welcome here" ).into() );
		}
		if claim.is_by( &known.public_key ) {
			return Ok( known );
		}
		if is_fresh( &known , KEY_SECONDS ) {
			return Err( refused( "it does not fit the key" ).into() );
		}
	}
	let found = fetch( remote , &claim.key_id )?;
	let is_theirs = found.key_id == claim.key_id && remote.host( &found.uri ).as_deref() == Some( host.as_str() );
	if !is_theirs || !claim.is_by( &found.public_key ) {
		return Err( refused( "it does not fit the key" ).into() );
	}
	if !found.is_shown() {
		return Err( refuse( 403 , "that account is not welcome here" ).into() );
	}
	Ok( found )
}

/// Whether a post or an activity is about someone here.
pub fn names_someone_here( cx: &Cx , value: &Value ) -> Result<bool> {
	let named = [ "to" , "cc" ].into_iter().flat_map( |name| many( value.get( name ) ) );
	let tagged = many( value.get( "tag" ) ).into_iter().filter_map( |tag| tag.get( "href" ) );
	for address in named.chain( tagged ).filter_map( id_of ) {
		if objects::local_account( cx , address )?.is_some_and( |account| account.is_shown() ) {
			return Ok( true );
		}
	}
	Ok( false )
}
