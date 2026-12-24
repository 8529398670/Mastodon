//! The Logs screen's search box (LOG-18). A query never fails: what is not
//! understood is free text.

use super::entry::Entry;
use super::ip_names::IpNames;

const KEYS: [ &str; 9 ] =
	[ "kind" , "level" , "user" , "status" , "method" , "path" , "ip" , "action" , "screen" ];

#[derive( Debug , Clone , PartialEq )]
struct Term {
	/// Empty for free text.
	key: &'static str,
	/// Lowercased; the term holds when any of them does.
	values: Vec<String>,
	negate: bool,
}

/// A parsed search: every term must hold.
#[derive( Debug , Clone , Default , PartialEq )]
pub struct Query {
	terms: Vec<Term>,
}

impl Query {
	pub fn parse( text: &str ) -> Query {
		let mut terms = Vec::new();
		for word in split_words( text ) {
			let ( negate , word ) = match word.strip_prefix( '-' ) {
				Some( rest ) if !rest.is_empty() => ( true , rest.to_string() ),
				_ => ( false , word ),
			};
			let filter = word.split_once( ':' ).and_then( |( key , value )| {
				let key = key.to_lowercase();
				let known = KEYS.iter().find( |known| **known == key )?;
				( !value.is_empty() ).then_some( ( *known , value ) )
			} );
			let term = match filter {
				Some( ( key , value ) ) => Term {
					key,
					values: value
						.split( ',' )
						.map( |part| part.trim().to_lowercase() )
						.filter( |part| !part.is_empty() )
						.collect(),
					negate,
				},
				None => Term { key: "" , values: vec![ word.to_lowercase() ] , negate },
			};
			if !term.values.is_empty() {
				terms.push( term );
			}
		}
		Query { terms }
	}

	pub fn is_empty( &self ) -> bool {
		self.terms.is_empty()
	}

	/// Whether the entry matches. `json` is the entry's line, lowercased;
	/// `ip_name` is what the owner calls its address.
	pub fn matches( &self , entry: &Entry , json: &str , names: &IpNames ) -> bool {
		let name = names.name_of( &entry.ip ).unwrap_or_default().to_lowercase();
		self.terms.iter().all( |term| {
			let holds = term.values.iter().any( |value| term.test( entry , json , &name , value ) );
			holds != term.negate
		} )
	}
}

impl Term {
	fn test( &self , entry: &Entry , json: &str , name: &str , value: &str ) -> bool {
		match self.key {
			"" => json.contains( value ) || name.contains( value ),
			"kind" => json_word( &entry.kind ) == value,
			"level" => json_word( &entry.level ) == value,
			"user" => entry.actor.as_ref().is_some_and( |actor| {
				actor.user_id != 0
					&& ( actor.name.to_lowercase().contains( value )
						|| actor.user_id.to_string() == value )
			} ),
			"status" => entry.request.as_ref().is_some_and( |request| {
				let status = request.status.to_string();
				match value.strip_suffix( "xx" ) {
					Some( class ) if value.len() == 3 => status.starts_with( class ),
					_ => status == value,
				}
			} ),
			"method" => entry.request.as_ref().is_some_and( |r| r.method.to_lowercase() == value ),
			"path" => {
				entry.request.as_ref().is_some_and( |r| r.path.to_lowercase().starts_with( value ) )
			}
			"ip" => entry.ip.to_lowercase().starts_with( value ) || name.contains( value ),
			"action" => entry.ui.as_ref().is_some_and( |ui| ui.action.to_lowercase() == value ),
			"screen" => entry.ui.as_ref().is_some_and( |ui| ui.screen.to_lowercase() == value ),
			_ => false,
		}
	}
}

/// `kind` and `level` as the lowercase word they are written as.
fn json_word( value: &impl serde::Serialize ) -> String {
	serde_json::to_value( value )
		.ok()
		.and_then( |word| word.as_str().map( str::to_string ) )
		.unwrap_or_default()
}

/// Splits on spaces, keeping a "quoted phrase" (quotes removed) as one word.
fn split_words( text: &str ) -> Vec<String> {
	let mut words = Vec::new();
	let mut current = String::new();
	let mut quoted = false;
	for character in text.chars() {
		match character {
			'"' => quoted = !quoted,
			' ' | '\t' if !quoted => {
				if !current.is_empty() {
					words.push( std::mem::take( &mut current ) );
				}
			}
			other => current.push( other ),
		}
	}
	if !current.is_empty() {
		words.push( current );
	}
	words
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::logs::entry::{ Actor , Kind , Level , RequestInfo };

	fn request( status: u16 , path: &str ) -> Entry {
		let mut entry = Entry::request( RequestInfo {
			method: "GET".into(),
			path: path.into(),
			status,
			..RequestInfo::default()
		} );
		entry.ip = "10.0.0.5".into();
		entry.actor = Some( Actor { user_id: 7 , name: "Ana Lopez".into() , ..Actor::default() } );
		entry
	}

	fn hit( query: &str , entry: &Entry ) -> bool {
		let json = serde_json::to_string( entry ).unwrap().to_lowercase();
		Query::parse( query ).matches( entry , &json , &IpNames::default() )
	}

	#[test]
	fn every_term_is_required() {
		let entry = request( 200 , "/api/me" );
		assert!( hit( "api me" , &entry ) );
		assert!( !hit( "api nothing" , &entry ) );
	}

	#[test]
	fn a_quoted_phrase_is_one_term() {
		let mut entry = Entry::new( Kind::Auth , Level::Info , "signed in" );
		entry.ip = "1.1.1.1".into();
		assert!( hit( "\"signed in\"" , &entry ) );
		assert!( !hit( "\"in signed\"" , &entry ) );
	}

	#[test]
	fn a_comma_means_or_and_a_minus_means_not() {
		let entry = request( 404 , "/x" );
		assert!( hit( "kind:request,auth" , &entry ) );
		assert!( !hit( "-kind:request" , &entry ) );
		assert!( hit( "level:warn -kind:auth" , &entry ) );
	}

	#[test]
	fn status_takes_a_code_or_a_class() {
		let entry = request( 503 , "/x" );
		assert!( hit( "status:503" , &entry ) );
		assert!( hit( "status:5xx" , &entry ) );
		assert!( !hit( "status:4xx" , &entry ) );
	}

	#[test]
	fn user_matches_a_name_part_or_an_exact_id() {
		let entry = request( 200 , "/x" );
		assert!( hit( "user:lopez" , &entry ) );
		assert!( hit( "user:7" , &entry ) );
		assert!( !hit( "user:77" , &entry ) );
		let mut anonymous = request( 200 , "/x" );
		anonymous.actor = Some( Actor { name: "Ana".into() , ..Actor::anonymous() } );
		assert!( !hit( "user:ana" , &anonymous ) );
	}

	#[test]
	fn path_and_ip_match_a_prefix() {
		let entry = request( 200 , "/api/keys/1" );
		assert!( hit( "path:/api/keys" , &entry ) );
		assert!( !hit( "path:keys" , &entry ) );
		assert!( hit( "ip:10.0" , &entry ) );
		assert!( !hit( "ip:0.0.5" , &entry ) );
	}

	#[test]
	fn an_unknown_key_or_an_empty_value_is_free_text() {
		let mut entry = Entry::new( Kind::System , Level::Info , "a:b happened" );
		entry.ip = "1.1.1.1".into();
		assert!( hit( "a:b" , &entry ) );
		assert!( hit( "kind:" , &Entry::new( Kind::System , Level::Info , "kind: odd" ) ) );
	}

	#[test]
	fn a_bare_word_and_ip_find_the_name_of_an_address() {
		let entry = request( 200 , "/x" );
		let names = IpNames::new( &[ ( "10.0.0.5".to_string() , "Office".to_string() ) ] );
		let json = serde_json::to_string( &entry ).unwrap().to_lowercase();
		assert!( Query::parse( "office" ).matches( &entry , &json , &names ) );
		assert!( Query::parse( "ip:offi" ).matches( &entry , &json , &names ) );
		assert!( !Query::parse( "ip:offi" ).matches( &entry , &json , &IpNames::default() ) );
	}
}
