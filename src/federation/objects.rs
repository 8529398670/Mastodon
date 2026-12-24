//! What this server says about itself, its accounts and their posts, in the
//! words of ActivityPub.

use serde_json::{ Map , Value , json };

use super::PUBLIC;
use crate::errors::Result;
use crate::models::social::entities::{ account_uri , content , iso , media_url , mentioned , status_uri , status_url };
use crate::models::social::text::{ self , profile_url , tag_url };
use crate::models::social::{ Account , Cx , Status , Visibility , accounts , media , statuses };

/// What this server is called in lists of servers. Not `mastodon`: it is not
/// that program.
pub const SOFTWARE: &str = "standalone-social";

pub fn context() -> Value {
	json!( [
		"https://www.w3.org/ns/activitystreams",
		"https://w3id.org/security/v1",
		{
			"manuallyApprovesFollowers": "as:manuallyApprovesFollowers",
			"sensitive": "as:sensitive",
			"Hashtag": "as:Hashtag",
			"toot": "http://joinmastodon.org/ns#",
			"discoverable": "toot:discoverable",
			"featured": { "@id": "toot:featured" , "@type": "@id" },
			"focalPoint": { "@container": "@list" , "@id": "toot:focalPoint" },
			"blurhash": "toot:blurhash",
			"votersCount": "toot:votersCount",
			"schema": "http://schema.org#",
			"PropertyValue": "schema:PropertyValue",
			"value": "schema:value"
		}
	] )
}

/// Adds the context to something sent or shown on its own.
pub fn alone( mut value: Value ) -> Value {
	if let Some( own ) = value.as_object_mut() {
		own.insert( "@context".into() , context() );
	}
	value
}

pub fn server_uri( cx: &Cx ) -> String {
	format!( "{}/actor" , cx.env.origin )
}

fn key( owner: &str , pem: &str ) -> Value {
	json!( { "id": format!( "{owner}#main-key" ) , "owner": owner , "publicKeyPem": pem } )
}

/// The server itself, for requests nobody in particular makes.
pub fn server( cx: &Cx , pem: &str ) -> Value {
	let uri = server_uri( cx );
	json!( {
		"id": uri,
		"type": "Application",
		"preferredUsername": cx.env.domain,
		"name": cx.env.domain,
		"inbox": format!( "{uri}/inbox" ),
		"outbox": format!( "{uri}/outbox" ),
		"url": format!( "{}/" , cx.env.origin ),
		"manuallyApprovesFollowers": true,
		"endpoints": { "sharedInbox": format!( "{}/inbox" , cx.env.origin ) },
		"publicKey": key( &uri , pem ),
	} )
}

fn picture( cx: &Cx , id: u64 ) -> Result<Value> {
	let Some( own ) = media::get( cx.tx , id )? else { return Ok( Value::Null ) };
	Ok( json!( { "type": "Image" , "mediaType": own.content_type , "url": media_url( cx , &own , false ) } ) )
}

pub fn actor( cx: &Cx , account: &Account , pem: &str ) -> Result<Value> {
	let uri = account_uri( cx , account );
	let html = |text: &str| text::to_html( cx.env , text , &[] );
	let fields: Vec<Value> = account
		.fields
		.iter()
		.map( |field| {
			let value = html( &field.value );
			let value = value.strip_prefix( "<p>" ).and_then( |value| value.strip_suffix( "</p>" ) ).unwrap_or( &value );
			json!( { "type": "PropertyValue" , "name": field.name , "value": value } )
		} )
		.collect();
	let mut own = json!( {
		"id": uri,
		"type": if account.bot { "Service" } else { "Person" },
		"preferredUsername": account.username,
		"name": account.shown_name(),
		"summary": html( &account.note ),
		"url": profile_url( cx.env , account ),
		"inbox": format!( "{uri}/inbox" ),
		"outbox": format!( "{uri}/outbox" ),
		"followers": followers_uri( cx , account ),
		"following": format!( "{uri}/following" ),
		"featured": format!( "{uri}/collections/featured" ),
		"manuallyApprovesFollowers": account.locked,
		"discoverable": account.discoverable,
		"indexable": !account.hidden_from_search,
		"published": account.created_at.map( iso ),
		"attachment": fields,
		"endpoints": { "sharedInbox": format!( "{}/inbox" , cx.env.origin ) },
		"publicKey": key( &uri , pem ),
	} );
	for ( name , id ) in [ ( "icon" , account.avatar ) , ( "image" , account.header ) ] {
		let picture = if id == 0 { Value::Null } else { picture( cx , id )? };
		if !picture.is_null() {
			own[ name ] = picture;
		}
	}
	Ok( own )
}

pub fn followers_uri( cx: &Cx , account: &Account ) -> String {
	if account.is_local() {
		format!( "{}/followers" , account_uri( cx , account ) )
	} else {
		account.followers_uri.clone()
	}
}

/// Who a post is for: `to` and `cc`.
pub fn audience( cx: &Cx , author: &Account , status: &Status ) -> Result<( Vec<String> , Vec<String> )> {
	let people: Vec<String> =
		mentioned( cx , status )?.iter().map( |person| account_uri( cx , person ) ).collect();
	let followers = followers_uri( cx , author );
	Ok( match status.visibility {
		Visibility::Public => ( vec![ PUBLIC.into() ] , [ vec![ followers ] , people ].concat() ),
		Visibility::Unlisted => ( vec![ followers ] , [ vec![ PUBLIC.into() ] , people ].concat() ),
		Visibility::Private => ( vec![ followers ] , people ),
		Visibility::Direct => ( people , Vec::new() ),
	} )
}

/// The address of any post, from its record alone.
pub fn uri_of( cx: &Cx , status: &Status ) -> Result<Option<String>> {
	Ok( accounts::get( cx.tx , status.account_id )?.map( |author| status_uri( cx , &author , status ) ) )
}

pub fn note( cx: &Cx , author: &Account , status: &Status ) -> Result<Value> {
	let ( to , cc ) = audience( cx , author , status )?;
	let html = content( cx , status )?;
	let mut tags = Vec::new();
	for person in mentioned( cx , status )? {
		let domain = if person.is_local() { &cx.env.domain } else { &person.domain };
		tags.push( json!( {
			"type": "Mention",
			"href": account_uri( cx , &person ),
			"name": format!( "@{}@{domain}" , person.username ),
		} ) );
	}
	for tag in &status.tags {
		tags.push( json!( {
			"type": "Hashtag",
			"href": tag_url( cx.env , &tag.to_lowercase() ),
			"name": format!( "#{tag}" ),
		} ) );
	}
	let mut files = Vec::new();
	for id in &status.media {
		let Some( file ) = media::get( cx.tx , *id )? else { continue };
		let mut own = json!( {
			"type": "Document",
			"mediaType": file.content_type,
			"url": media_url( cx , &file , false ),
			"name": if file.description.is_empty() { Value::Null } else { file.description.clone().into() },
		} );
		if file.width > 0 {
			own[ "width" ] = file.width.into();
			own[ "height" ] = file.height.into();
		}
		if !file.blurhash.is_empty() {
			own[ "blurhash" ] = file.blurhash.clone().into();
		}
		if let Some( ( x , y ) ) = file.focus {
			own[ "focalPoint" ] = json!( [ x , y ] );
		}
		files.push( own );
	}
	let parent = match status.in_reply_to {
		Some( id ) => match statuses::get( cx.tx , id )? {
			Some( parent ) => uri_of( cx , &parent )?,
			None => None,
		},
		None => None,
	};
	let mut own = json!( {
		"id": status_uri( cx , author , status ),
		"type": "Note",
		"attributedTo": account_uri( cx , author ),
		"url": status_url( cx , author , status ),
		"content": html,
		"summary": if status.spoiler.is_empty() { Value::Null } else { status.spoiler.clone().into() },
		"sensitive": status.sensitive,
		"published": status.created_at.map( iso ),
		"inReplyTo": parent,
		"to": to,
		"cc": cc,
		"tag": tags,
		"attachment": files,
	} );
	if !status.language.is_empty() {
		own[ "contentMap" ] = Value::Object( Map::from_iter( [ ( status.language.clone() , html.into() ) ] ) );
	}
	if let Some( at ) = status.edited_at {
		own[ "updated" ] = iso( at ).into();
	}
	if let Some( poll ) = &status.poll {
		own[ "type" ] = "Question".into();
		let options: Vec<Value> = poll
			.options
			.iter()
			.map( |option| {
				json!( {
					"type": "Note",
					"name": option.title,
					"replies": { "type": "Collection" , "totalItems": option.votes },
				} )
			} )
			.collect();
		own[ if poll.multiple { "anyOf" } else { "oneOf" } ] = options.into();
		own[ "votersCount" ] = poll.voters.into();
		if let Some( at ) = poll.expires_at {
			own[ "endTime" ] = iso( at ).into();
			if at.is_past() {
				own[ "closed" ] = iso( at ).into();
			}
		}
	}
	Ok( own )
}

/// The activity that made a post, or a boost.
pub fn made( cx: &Cx , author: &Account , status: &Status ) -> Result<Value> {
	if let Some( original ) = status.reblog_of {
		let original = statuses::get( cx.tx , original )?;
		let ( address , by ) = match &original {
			Some( original ) => ( uri_of( cx , original )? , accounts::get( cx.tx , original.account_id )? ),
			None => ( None , None ),
		};
		let ( to , mut cc ) = audience( cx , author , status )?;
		cc.extend( by.map( |by| account_uri( cx , &by ) ) );
		return Ok( json!( {
			"id": status_uri( cx , author , status ),
			"type": "Announce",
			"actor": account_uri( cx , author ),
			"published": status.created_at.map( iso ),
			"to": to,
			"cc": cc,
			"object": address,
		} ) );
	}
	let note = note( cx , author , status )?;
	Ok( json!( {
		"id": format!( "{}/activity" , status_uri( cx , author , status ) ),
		"type": "Create",
		"actor": account_uri( cx , author ),
		"published": note[ "published" ],
		"to": note[ "to" ],
		"cc": note[ "cc" ],
		"object": note,
	} ) )
}

/// Finds someone here by the address other servers know them by, or by their
/// page's.
pub fn local_account( cx: &Cx , address: &str ) -> Result<Option<Account>> {
	let Some( rest ) = address.strip_prefix( cx.env.origin.as_str() ) else { return Ok( None ) };
	let Some( name ) = rest.strip_prefix( "/users/" ).or_else( || rest.strip_prefix( "/@" ) ) else {
		return Ok( None );
	};
	if name.is_empty() || name.contains( [ '/' , '@' , '?' , '#' ] ) {
		return Ok( None );
	}
	accounts::by_name( cx.tx , name , "" )
}

/// Finds a post by its address, whether it is from here or not.
pub fn status_at( cx: &Cx , address: &str ) -> Result<Option<Status>> {
	if let Some( rest ) = address.strip_prefix( cx.env.origin.as_str() )
		&& rest.starts_with( '/' )
	{
		let parts: Vec<&str> = rest.trim_start_matches( '/' ).split( '/' ).collect();
		let ( name , id ) = match parts[ .. ] {
			[ "users" , name , "statuses" , id ] | [ "users" , name , "statuses" , id , "activity" ] => ( name , id ),
			[ name , id ] if name.starts_with( '@' ) => ( &name[ 1.. ] , id ),
			_ => return Ok( None ),
		};
		let Some( status ) = id.parse().ok().map( |id| statuses::get( cx.tx , id ) ).transpose()?.flatten() else {
			return Ok( None );
		};
		let author = accounts::get( cx.tx , status.account_id )?;
		let is_theirs = author.is_some_and( |author| author.is_local() && author.username.eq_ignore_ascii_case( name ) );
		return Ok( is_theirs.then_some( status ) );
	}
	statuses::by_uri( cx.tx , address )
}

/// Finds an account by its address, whether it is from here or not.
pub fn account_at( cx: &Cx , address: &str ) -> Result<Option<Account>> {
	match local_account( cx , address )? {
		Some( found ) => Ok( Some( found ) ),
		None => accounts::by_uri( cx.tx , address ),
	}
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::social::test_support::Town;

	#[test]
	fn a_post_says_who_it_is_for() {
		let town = Town::new();
		let ann = town.person( "ann" );
		town.person( "bob" );
		let who = |visibility| {
			let status = town.post( &ann , "hi @bob #Tag" , visibility );
			let note = town.read( |cx| note( cx , &ann , &status ) );
			assert_eq!( note[ "tag" ].as_array().unwrap().len() , 2 );
			( note[ "to" ].clone() , note[ "cc" ].clone() )
		};
		let ( followers , bob ) = ( "https://here.example/users/ann/followers" , "https://here.example/users/bob" );
		assert_eq!( who( Visibility::Public ) , ( json!( [ PUBLIC ] ) , json!( [ followers , bob ] ) ) );
		assert_eq!( who( Visibility::Unlisted ) , ( json!( [ followers ] ) , json!( [ PUBLIC , bob ] ) ) );
		assert_eq!( who( Visibility::Private ) , ( json!( [ followers ] ) , json!( [ bob ] ) ) );
		assert_eq!( who( Visibility::Direct ) , ( json!( [ bob ] ) , json!( [] ) ) );
	}

	#[test]
	fn an_address_leads_back_to_what_it_names() {
		let town = Town::new();
		let [ ann , _bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let status = town.post( &ann , "hi" , Visibility::Public );
		let find = |address: String| town.read( |cx| status_at( cx , &address ) ).map( |found| found.id );
		let base = "https://here.example";
		assert_eq!( find( format!( "{base}/users/ann/statuses/{}" , status.id ) ) , Some( status.id ) );
		assert_eq!( find( format!( "{base}/@ann/{}" , status.id ) ) , Some( status.id ) );
		assert_eq!( find( format!( "{base}/@bob/{}" , status.id ) ) , None );
		assert_eq!( find( format!( "{base}.evil.example/@ann/{}" , status.id ) ) , None );
		let person = |address: &str| town.read( |cx| local_account( cx , address ) ).map( |found| found.id );
		assert_eq!( person( "https://here.example/users/ann" ) , Some( ann.id ) );
		assert_eq!( person( "https://here.example/users/ann/x" ) , None );
		assert_eq!( person( "https://there.example/users/ann" ) , None );
	}
}
