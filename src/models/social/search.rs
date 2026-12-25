//! Finding posts by their words.
//!
//! The words of every post are kept in memory, because at rest they are sealed
//! and opening each one for every search is slow. This only says where to look:
//! each post it names is read again and checked before it is shown, so a row
//! that is out of date shows nobody anything.

use std::collections::{ BTreeMap , BTreeSet , HashMap };
use std::sync::{ Mutex , MutexGuard , PoisonError , RwLock };

use super::statuses::{ self , Status , Visibility };
use super::visibility::{ Viewer , can_see };
use super::{ Cx , accounts , graph };
use crate::db::{ Page , STATUSES , Store , Tx };
use crate::errors::Result;
use crate::time::Time;

/// Posts read at a time while the index is made.
const AT_ONCE: usize = 500;

struct Row {
	account_id: u64,
	is_public: bool,
	has_media: bool,
	/// In Unix seconds.
	created_at: i64,
	favourites: u64,
	reblogs: u64,
	replies: u64,
	/// In lower case, with one space between them.
	words: Box<str>,
}

/// The words of the posts of one database, by status id.
#[derive( Default )]
pub struct Index {
	/// `None` until the first search.
	rows: RwLock<Option<BTreeMap<u64 , Row>>>,
	/// Posts saved or removed since they were last read into `rows`.
	changed: Mutex<BTreeSet<u64>>,
}

#[derive( Debug , Clone , Copy , PartialEq , Eq , Default )]
pub enum Sort {
	#[default]
	Newest,
	Oldest,
	Favourites,
	Reblogs,
	Replies,
}

impl Sort {
	pub fn parse( text: &str ) -> Option<Sort> {
		match text {
			"newest" => Some( Sort::Newest ),
			"oldest" => Some( Sort::Oldest ),
			"favourites" => Some( Sort::Favourites ),
			"reblogs" => Some( Sort::Reblogs ),
			"replies" => Some( Sort::Replies ),
			_ => None,
		}
	}

	/// What comes before the age of a post, the highest first.
	fn rank( self , row: &Row ) -> u64 {
		match self {
			Sort::Newest | Sort::Oldest => 0,
			Sort::Favourites => row.favourites,
			Sort::Reblogs => row.reblogs,
			Sort::Replies => row.replies,
		}
	}
}

/// Which posts are looked for.
#[derive( Default )]
pub struct Wanted<'a> {
	pub query: &'a str,
	/// Only this author's.
	pub from: Option<u64>,
	/// Only with a picture, video or sound.
	pub only_media: bool,
	/// Made at this time or later, in Unix seconds.
	pub since: Option<i64>,
	/// Made before this time.
	pub until: Option<i64>,
	pub sort: Sort,
	pub limit: usize,
	pub offset: usize,
}

impl Wanted<'_> {
	/// Whether something besides words says which posts these are.
	pub fn is_narrowed( &self ) -> bool {
		self.from.is_some() || self.only_media || self.since.is_some() || self.until.is_some()
	}
}

fn words_of( status: &Status ) -> String {
	let words = format!( "{} {}" , status.spoiler , status.words() ).to_lowercase();
	words.split_whitespace().collect::<Vec<_>>().join( " " )
}

fn row_of( status: &Status ) -> Option<Row> {
	status.reblog_of.is_none().then( || Row {
		account_id: status.account_id,
		is_public: status.visibility == Visibility::Public,
		has_media: !status.media.is_empty(),
		// An id starts with the time it was made at, in milliseconds.
		created_at: status.created_at.map_or( ( status.id >> 16 ) as i64 / 1000 , Time::unix ),
		favourites: status.favourites,
		reblogs: status.reblogs,
		replies: status.replies,
		words: words_of( status ).into(),
	} )
}

/// Says that a post was saved or removed, once that is committed.
pub fn changed( tx: &Tx , id: u64 ) {
	let index = tx.search_index().clone();
	tx.after_commit( move || {
		index.lock_changed().insert( id );
	} );
}

impl Index {
	fn lock_changed( &self ) -> MutexGuard<'_ , BTreeSet<u64>> {
		self.changed.lock().unwrap_or_else( PoisonError::into_inner )
	}

	/// Brings the index up to date. The changed ids are taken before the
	/// database is read, so a post saved meanwhile is read now or next time.
	fn refresh( &self , store: &Store ) -> Result<()> {
		let is_made = self.rows.read().unwrap_or_else( PoisonError::into_inner ).is_some();
		if is_made && self.lock_changed().is_empty() {
			return Ok( () );
		}
		let mut rows = self.rows.write().unwrap_or_else( PoisonError::into_inner );
		let ids = std::mem::take( &mut *self.lock_changed() );
		let result = store.read( |tx| match rows.as_mut() {
			Some( rows ) => {
				for id in &ids {
					match statuses::get( tx , *id )?.as_ref().and_then( row_of ) {
						Some( row ) => rows.insert( *id , row ),
						None => rows.remove( id ),
					};
				}
				Ok( () )
			}
			None => {
				*rows = Some( read_all( tx )? );
				Ok( () )
			}
		} );
		if result.is_err() {
			self.lock_changed().extend( ids );
		}
		result
	}
}

fn read_all( tx: &Tx ) -> Result<BTreeMap<u64 , Row>> {
	let mut rows = BTreeMap::new();
	let mut page = Page { limit: AT_ONCE , ..Page::default() };
	loop {
		let read = tx.page::<Status>( STATUSES , b"" , &page )?;
		let Some( ( last , _ ) ) = read.last() else { return Ok( rows ) };
		page.max_id = Some( *last );
		rows.extend( read.iter().filter_map( |( id , status )| Some( ( *id , row_of( status )? ) ) ) );
	}
}

/// Whether a search may show `viewer` the public posts of an author.
fn may_find( tx: &Tx , viewer: Viewer , author: u64 ) -> Result<bool> {
	let Some( author ) = accounts::get( tx , author )? else { return Ok( false ) };
	if viewer.id() == Some( author.id ) {
		return Ok( true );
	}
	if !author.is_shown() || author.hidden_from_search {
		return Ok( false );
	}
	Ok( match viewer.id() {
		Some( own ) => !graph::hides( tx , own , &author )? ,
		None => true,
	} )
}

/// What a search asks for: words, and "phrases in quotes" kept whole.
fn terms( query: &str ) -> Vec<String> {
	let mut found = Vec::new();
	for ( place , piece ) in query.to_lowercase().split( '"' ).enumerate() {
		let words = piece.split_whitespace();
		if place % 2 == 1 {
			found.push( words.collect::<Vec<_>>().join( " " ) );
		} else {
			found.extend( words.map( str::to_string ) );
		}
	}
	found.retain( |term| !term.is_empty() );
	found
}

/// The posts asked for that are on the page asked for, and how many there are
/// in all. Of other people's only public ones, and only of those who let their
/// posts be found. Without words it needs something else to go by.
pub fn find( cx: &Cx , viewer: Viewer , wanted: &Wanted ) -> Result<( Vec<Status> , usize )> {
	let terms = terms( wanted.query );
	if terms.is_empty() && !wanted.is_narrowed() {
		return Ok( ( Vec::new() , 0 ) );
	}
	let is_own = |author: u64| viewer.id() == Some( author );
	let fits = |row: &Row| {
		( row.is_public || is_own( row.account_id ) )
			&& wanted.from.is_none_or( |from| from == row.account_id )
			&& ( row.has_media || !wanted.only_media )
			&& wanted.since.is_none_or( |since| row.created_at >= since )
			&& wanted.until.is_none_or( |until| row.created_at < until )
			&& terms.iter().all( |term| row.words.contains( term.as_str() ) )
	};
	let index = cx.tx.search_index();
	index.refresh( cx.tx.store() )?;
	let rows = index.rows.read().unwrap_or_else( PoisonError::into_inner );
	// Asked once for each author: many posts of someone hidden cost nothing.
	let mut authors: HashMap<u64 , bool> = HashMap::new();
	let mut matches = Vec::new();
	for ( id , row ) in rows.iter().flatten().filter( |( _ , row )| fits( row ) ) {
		let is_open = match authors.get( &row.account_id ) {
			Some( known ) => *known,
			None => {
				let answer = may_find( cx.tx , viewer , row.account_id )?;
				authors.insert( row.account_id , answer );
				answer
			}
		};
		if is_open {
			matches.push( ( wanted.sort.rank( row ) , *id ) );
		}
	}
	// Oldest first as they come; of equal rank the newest is first.
	if wanted.sort != Sort::Oldest {
		matches.sort_unstable_by( |one , other| other.cmp( one ) );
	}
	let mut found = Vec::new();
	for ( _ , id ) in matches.iter().skip( wanted.offset ).take( wanted.limit ) {
		let Some( status ) = statuses::get( cx.tx , *id )? else { continue };
		if row_of( &status ).is_some_and( |row| fits( &row ) ) && can_see( cx.tx , viewer , &status )? {
			found.push( status );
		}
	}
	Ok( ( found , matches.len() ) )
}

#[cfg( test )]
mod tests {
	use super::super::test_support::Town;
	use super::super::{ Account , import };
	use super::*;

	fn search( town: &Town , viewer: Viewer , query: &str ) -> Vec<u64> {
		let wanted = Wanted { query , limit: 20 , ..Wanted::default() };
		town.read( |cx| find( cx , viewer , &wanted ) ).0.iter().map( |status| status.id ).collect()
	}

	fn change( town: &Town , who: &Account , change: impl FnOnce( &mut Account ) ) {
		town.write( |cx| {
			accounts::update( cx.tx , who.id , |account| {
				change( account );
				Ok( () )
			} )
		} )
		.unwrap();
	}

	#[test]
	fn the_index_follows_what_is_posted() {
		let town = Town::new();
		let ann = town.person( "ann" );
		let first = town.post( &ann , "A Purple umbrella" , Visibility::Public );
		let anyone = Viewer::Anonymous;
		assert_eq!( search( &town , anyone , "umbrella PURPLE" ) , [ first.id ] );
		assert_eq!( search( &town , anyone , "brell" ) , [ first.id ] , "a part of a word counts" );
		assert!( search( &town , anyone , "purple rain" ).is_empty() );
		// The index is there now: each change has to reach it.
		let second = town.post( &ann , "another umbrella" , Visibility::Public );
		assert_eq!( search( &town , anyone , "umbrella" ) , [ second.id , first.id ] );
		let edit = statuses::Edit { text: "a green hat".into() , ..statuses::Edit::default() };
		town.write( |cx| statuses::edit( cx , &ann , first.id , edit ) ).unwrap();
		assert_eq!( search( &town , anyone , "umbrella" ) , [ second.id ] );
		assert_eq!( search( &town , anyone , "green" ) , [ first.id ] );
		town.write( |cx| statuses::delete( cx , &ann , second.id ) ).unwrap();
		assert!( search( &town , anyone , "umbrella" ).is_empty() );
		// A change that is thrown away is not followed.
		let failed: Result<()> = town.write( |cx| {
			statuses::delete( cx , &ann , first.id )?;
			anyhow::bail!( "no" )
		} );
		assert!( failed.is_err() );
		assert_eq!( search( &town , anyone , "green" ) , [ first.id ] );
	}

	#[test]
	fn others_find_only_what_is_public() {
		let town = Town::new();
		let [ ann , fan ] = [ "ann" , "fan" ].map( |name| town.person( name ) );
		town.follow( &fan , &ann );
		let post = |visibility| town.post( &ann , "word for @fan" , visibility ).id;
		let public = post( Visibility::Public );
		let unlisted = post( Visibility::Unlisted );
		let private = post( Visibility::Private );
		let direct = post( Visibility::Direct );
		assert_eq!( search( &town , Viewer::Anonymous , "word" ) , [ public ] );
		assert_eq!( search( &town , Viewer::Account( fan.id ) , "word" ) , [ public ] );
		assert_eq!( search( &town , Viewer::Account( ann.id ) , "word" ) , [ direct , private , unlisted , public ] );
	}

	#[test]
	fn an_author_can_stay_out_of_it() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let status = town.post( &ann , "word" , Visibility::Public );
		let seen = || {
			[ Viewer::Anonymous , Viewer::Account( bob.id ) , Viewer::Account( ann.id ) ]
				.map( |viewer| search( &town , viewer , "word" ) == [ status.id ] )
		};
		assert_eq!( seen() , [ true , true , true ] );
		change( &town , &ann , |ann| ann.hidden_from_search = true );
		assert_eq!( seen() , [ false , false , true ] );
		change( &town , &ann , |ann| ann.hidden_from_search = false );
		town.write( |cx| graph::block( cx , &ann , &bob ) ).unwrap();
		assert_eq!( seen() , [ true , false , true ] );
		change( &town , &ann , |ann| ann.suspended_at = Some( Time::now() ) );
		assert_eq!( seen()[ ..2 ] , [ false , false ] );
	}

	#[test]
	fn an_account_from_before_can_be_found() {
		let old: Account = serde_json::from_str( r#"{ "id": 1 , "username": "ann" }"# ).unwrap();
		assert!( !old.hidden_from_search );
	}

	#[test]
	fn imported_posts_are_found_once_they_are_open() {
		let town = Town::new();
		let ann = town.person( "ann" );
		assert!( search( &town , Viewer::Anonymous , "old" ).is_empty() );
		let post = import::Post {
			id: "1".into(),
			created_at: "2018-09-14T03:01:54Z".into(),
			content: "<p>an old one</p>".into(),
			visibility: "private".into(),
			..import::Post::default()
		};
		let folder = tempfile::tempdir().unwrap();
		let dirs = crate::models::files::Dirs::social( folder.path() );
		let limits = import::Limits { image: 1 << 20 , video: 1 << 20 , quota: 1 << 30 };
		import::run( &town.store , &dirs , limits , ann.user_id , &[ post ] ).unwrap();
		assert_eq!( search( &town , Viewer::Account( ann.id ) , "old" ).len() , 1 );
		assert!( search( &town , Viewer::Anonymous , "old" ).is_empty() );
		import::open_up( &town.store , ann.user_id , false ).unwrap();
		assert_eq!( search( &town , Viewer::Anonymous , "old" ).len() , 1 );
	}

	#[test]
	fn a_search_can_be_narrowed_and_paged() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let ids = [ &ann , &bob , &ann ].map( |who| town.post( who , "word" , Visibility::Public ).id );
		let find = |from , limit , offset| {
			let wanted = Wanted { query: "word" , from , limit , offset , ..Wanted::default() };
			let ( found , total ) = town.read( |cx| find( cx , Viewer::Anonymous , &wanted ) );
			assert_eq!( total , if from.is_some() { 2 } else { 3 } );
			found.iter().map( |status| status.id ).collect::<Vec<_>>()
		};
		assert_eq!( find( Some( ann.id ) , 9 , 0 ) , [ ids[ 2 ] , ids[ 0 ] ] );
		assert_eq!( find( None , 1 , 1 ) , [ ids[ 1 ] ] );
		assert!( find( None , 9 , 3 ).is_empty() );
	}

	#[test]
	fn a_phrase_in_quotes_is_kept_whole() {
		let town = Town::new();
		let ann = town.person( "ann" );
		let whole = town.post( &ann , "the red\nhat of ann" , Visibility::Public ).id;
		let apart = town.post( &ann , "a hat that is red" , Visibility::Public ).id;
		assert_eq!( search( &town , Viewer::Anonymous , "red hat" ) , [ apart , whole ] );
		assert_eq!( search( &town , Viewer::Anonymous , "\"Red Hat\" ann" ) , [ whole ] );
		assert_eq!( search( &town , Viewer::Anonymous , "\"red hat" ) , [ whole ] , "a quote left open" );
		assert!( search( &town , Viewer::Anonymous , "\" \"" ).is_empty() );
	}

	#[test]
	fn a_search_can_be_sorted_and_go_without_words() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let ids = [ "one" , "two" , "three" ].map( |text| town.post( &ann , text , Visibility::Public ).id );
		town.post( &bob , "not hers" , Visibility::Public );
		let find = |wanted: Wanted| {
			let wanted = Wanted { limit: 9 , ..wanted };
			let ( found , _ ) = town.read( |cx| find( cx , Viewer::Account( bob.id ) , &wanted ) );
			found.iter().map( |status| status.id ).collect::<Vec<_>>()
		};
		let from = Some( ann.id );
		let sorted = |sort| find( Wanted { from , sort , ..Wanted::default() } );
		assert_eq!( sorted( Sort::Newest ) , [ ids[ 2 ] , ids[ 1 ] , ids[ 0 ] ] );
		assert_eq!( sorted( Sort::Oldest ) , ids );
		// The index is there now: a count that changes has to reach it.
		town.write( |cx| statuses::favourite( cx , &bob , ids[ 1 ] ) ).unwrap();
		assert_eq!( sorted( Sort::Favourites ) , [ ids[ 1 ] , ids[ 2 ] , ids[ 0 ] ] );
		let now = Time::now().unix();
		assert_eq!( find( Wanted { from , since: Some( now - 60 ) , ..Wanted::default() } ).len() , 3 );
		assert!( find( Wanted { from , until: Some( now - 60 ) , ..Wanted::default() } ).is_empty() );
		assert!( find( Wanted { from , only_media: true , ..Wanted::default() } ).is_empty() );
		assert!( find( Wanted::default() ).is_empty() , "it has to ask for something" );
	}
}
