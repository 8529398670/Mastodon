//! Words and posts someone would rather not see.

use regex::Regex;
use serde::{ Deserialize , Serialize };

use super::{ Status , new_id , no_record , unprocessable };
use crate::db::{ FILTERS , Tx , pair };
use crate::errors::Result;
use crate::time::Time;

pub const CONTEXTS: &[ &str ] = &[ "home" , "notifications" , "public" , "thread" , "account" ];
pub const ACTIONS: &[ &str ] = &[ "warn" , "hide" , "blur" ];
const MOST: usize = 100;

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Keyword {
	pub id: u64,
	pub keyword: String,
	pub whole_word: bool,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct FilteredStatus {
	pub id: u64,
	pub status_id: u64,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Filter {
	pub id: u64,
	pub account_id: u64,
	pub title: String,
	pub context: Vec<String>,
	pub action: String,
	pub expires_at: Option<Time>,
	pub keywords: Vec<Keyword>,
	pub statuses: Vec<FilteredStatus>,
}

pub fn of( tx: &Tx , owner: u64 ) -> Result<Vec<Filter>> {
	Ok( tx.entries_from::<Filter>( FILTERS , &owner.to_be_bytes() )?.into_iter().map( |( _ , own )| own ).collect() )
}

pub fn get( tx: &Tx , owner: u64 , id: u64 ) -> Result<Filter> {
	tx.get( FILTERS , pair( owner , id ) )?.ok_or_else( || no_record().into() )
}

/// The filter that has a keyword, or a post, of this id.
pub fn holding( tx: &Tx , owner: u64 , id: u64 ) -> Result<Filter> {
	of( tx , owner )?
		.into_iter()
		.find( |own| {
			own.keywords.iter().any( |keyword| keyword.id == id )
				|| own.statuses.iter().any( |status| status.id == id )
		} )
		.ok_or_else( || no_record().into() )
}

pub fn save( tx: &Tx , filter: &mut Filter ) -> Result<()> {
	filter.title = filter.title.trim().chars().take( 200 ).collect();
	if filter.action.is_empty() {
		filter.action = "warn".into();
	}
	let is_known = !filter.context.is_empty()
		&& filter.context.iter().all( |context| CONTEXTS.contains( &context.as_str() ) );
	if filter.title.is_empty() || !is_known || !ACTIONS.contains( &filter.action.as_str() ) {
		return Err( unprocessable( "Validation failed: a filter needs a title and a known context" ).into() );
	}
	filter.keywords.retain( |keyword| !keyword.keyword.trim().is_empty() );
	if filter.keywords.len() > MOST
		|| filter.statuses.len() > MOST
		|| filter.keywords.iter().any( |keyword| keyword.keyword.chars().count() > 512 )
	{
		return Err( unprocessable( "Validation failed: a filter is too long" ).into() );
	}
	if filter.id == 0 {
		if of( tx , filter.account_id )?.len() >= MOST {
			return Err( unprocessable( "Validation failed: there are too many filters" ).into() );
		}
		filter.id = new_id();
	}
	for keyword in &mut filter.keywords {
		keyword.keyword = keyword.keyword.trim().to_string();
		if keyword.id == 0 {
			keyword.id = new_id();
		}
	}
	for status in &mut filter.statuses {
		if status.id == 0 {
			status.id = new_id();
		}
	}
	tx.put( FILTERS , pair( filter.account_id , filter.id ) , filter )
}

pub fn delete( tx: &Tx , owner: u64 , id: u64 ) -> Result<()> {
	if tx.delete( FILTERS , pair( owner , id ) )? { Ok( () ) } else { Err( no_record().into() ) }
}

/// Someone's filters, ready to be held against many posts.
#[derive( Default )]
pub struct Filters( Vec<( Filter , Vec<( String , Regex )> )> );

/// A filter that matched, with the words or posts that did.
pub struct Hit<'f> {
	pub filter: &'f Filter,
	pub keywords: Vec<String>,
	pub statuses: Vec<u64>,
}

impl Filters {
	pub fn load( tx: &Tx , owner: u64 ) -> Result<Filters> {
		let filters = of( tx , owner )?
			.into_iter()
			.filter( |own| own.expires_at.is_none_or( |at| !at.is_past() ) )
			.map( |own| {
				let words = own
					.keywords
					.iter()
					.filter_map( |word| Some( ( word.keyword.clone() , pattern( word )? ) ) )
					.collect();
				( own , words )
			} )
			.collect();
		Ok( Filters( filters ) )
	}

	/// What `status` runs into. An app hides or folds it by these.
	pub fn against( &self , status: &Status ) -> Vec<Hit<'_>> {
		if self.0.is_empty() {
			return Vec::new();
		}
		let mut words = format!( "{}\n{}" , status.spoiler , status.words() );
		for option in status.poll.iter().flat_map( |poll| &poll.options ) {
			words.push( '\n' );
			words.push_str( &option.title );
		}
		self.0
			.iter()
			.filter_map( |( filter , patterns )| {
				let keywords: Vec<String> = patterns
					.iter()
					.filter( |( _ , pattern )| pattern.is_match( &words ) )
					.map( |( word , _ )| word.clone() )
					.collect();
				let statuses: Vec<u64> = filter
					.statuses
					.iter()
					.map( |own| own.status_id )
					.filter( |id| *id == status.id )
					.collect();
				( !keywords.is_empty() || !statuses.is_empty() ).then_some( Hit { filter , keywords , statuses } )
			} )
			.collect()
	}
}

fn pattern( word: &Keyword ) -> Option<Regex> {
	let text = regex::escape( &word.keyword );
	let is_letter = |c: Option<char>| c.is_some_and( |c| c.is_alphanumeric() || c == '_' );
	let text = if word.whole_word {
		let edge = |on: bool| if on { r"\b" } else { "" };
		let ( first , last ) = ( word.keyword.chars().next() , word.keyword.chars().next_back() );
		format!( "{}{text}{}" , edge( is_letter( first ) ) , edge( is_letter( last ) ) )
	} else {
		text
	};
	Regex::new( &format!( "(?i){text}" ) ).ok()
}

#[cfg( test )]
mod tests {
	use super::super::Visibility;
	use super::super::test_support::Town;
	use super::*;

	#[test]
	fn a_filter_finds_its_words() {
		let town = Town::new();
		let ann = town.person( "ann" );
		let word = |keyword: &str , whole_word| Keyword { id: 0 , keyword: keyword.into() , whole_word };
		town.write( |cx| {
			save( cx.tx , &mut Filter {
				account_id: ann.id,
				title: "Food".into(),
				context: vec![ "home".into() ],
				keywords: vec![ word( "cat" , true ) , word( "#Pie" , true ) , word( "oup" , false ) ],
				..Filter::default()
			} )
		} )
		.unwrap();
		let filters = town.read( |cx| Filters::load( cx.tx , ann.id ) );
		for ( text , hits ) in
			[ ( "a CAT here" , 1 ) , ( "category" , 0 ) , ( "nice #pie" , 1 ) , ( "soup" , 1 ) , ( "dog" , 0 ) ]
		{
			let status = town.post( &ann , text , Visibility::Public );
			assert_eq!( filters.against( &status ).len() , hits , "{text}" );
		}
	}

	#[test]
	fn a_filter_needs_a_known_context() {
		let town = Town::new();
		let bad = Filter { title: "x".into() , context: vec![ "nowhere".into() ] , ..Filter::default() };
		assert!( town.write( |cx| save( cx.tx , &mut bad.clone() ) ).is_err() );
	}
}
