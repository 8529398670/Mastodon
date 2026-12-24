//! Lists, a page at a time (HTTP-20).

use std::cmp::Ordering;

use macros::schema;

/// The query of every paged list.
#[schema]
pub struct Page {
	/// Rows to return. Default 200.
	#[field( query , minimum = 1 , maximum = 1000 , default = 200 , error = "limit must be 1-1000" )]
	pub limit: u64,
	/// Rows to skip: the next value of the previous page.
	#[field( query , minimum = 0 , error = "offset must be 0 or more" )]
	pub offset: Option<u64>,
}

/// One page of a list.
pub struct Cut<T> {
	pub rows: Vec<T>,
	/// The offset of the next page.
	pub next: Option<u64>,
	/// How many rows there are in all.
	pub total: u64,
}

impl Page {
	/// This page of `rows`, which are in their final order.
	pub fn cut<T>( &self , rows: Vec<T> ) -> Cut<T> {
		let total = rows.len() as u64;
		let start = self.offset.unwrap_or( 0 ).min( total );
		let end = start.saturating_add( self.limit ).min( total );
		let rows = rows.into_iter().skip( start as usize ).take( ( end - start ) as usize ).collect();
		Cut { rows , next: ( end < total ).then_some( end ) , total }
	}
}

impl<T> Cut<T> {
	#[allow( dead_code )] // extension point: an app maps a cut's rows into its own type
	pub fn map<U>( self , change: impl FnMut( T ) -> U ) -> Cut<U> {
		Cut {
			rows: self.rows.into_iter().map( change ).collect(),
			next: self.next,
			total: self.total,
		}
	}
}

/// Whether any of a row's texts contains what was searched for, in any case.
pub fn contains( search: Option<&str> , texts: &[ &str ] ) -> bool {
	let search = search.unwrap_or_default().trim().to_lowercase();
	search.is_empty() || texts.iter().any( |text| text.to_lowercase().contains( &search ) )
}

/// A row's value in the sorted column. Rows without one go last, either way.
#[derive( Debug , Clone , PartialEq , PartialOrd )]
pub enum SortKey {
	Text( String ),
	Number( f64 ),
	Missing,
}

impl SortKey {
	/// Text sorts as people read it, whatever its case.
	pub fn text( text: &str ) -> SortKey {
		if text.is_empty() { SortKey::Missing } else { SortKey::Text( text.to_lowercase() ) }
	}

	pub fn time( time: Option<crate::time::Time> ) -> SortKey {
		time.map_or( SortKey::Missing , |time| SortKey::Number( time.unix_millis() as f64 ) )
	}
}

/// Sorts by one column. Equal rows keep the order they had.
pub fn sort_rows<T>( rows: &mut [ T ] , dir: Option<&str> , key: impl Fn( &T ) -> SortKey ) {
	let is_descending = dir == Some( "desc" );
	rows.sort_by( |a , b| match ( key( a ) , key( b ) ) {
		( SortKey::Missing , SortKey::Missing ) => Ordering::Equal,
		( SortKey::Missing , _ ) => Ordering::Greater,
		( _ , SortKey::Missing ) => Ordering::Less,
		( a , b ) => {
			let order = a.partial_cmp( &b ).unwrap_or( Ordering::Equal );
			if is_descending { order.reverse() } else { order }
		}
	} );
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn a_page_says_where_the_next_one_starts() {
		let page = |limit , offset| Page { limit , offset: Some( offset ) }.cut( ( 0..5 ).collect() );
		let first = page( 2 , 0 );
		assert_eq!( ( first.rows , first.next , first.total ) , ( vec![ 0 , 1 ] , Some( 2 ) , 5 ) );
		let last = page( 2 , 3 );
		assert_eq!( ( last.rows , last.next ) , ( vec![ 3 , 4 ] , None ) );
		assert_eq!( page( 2 , 9 ).rows , Vec::<i32>::new() );
	}

	#[test]
	fn rows_without_the_field_sort_last() {
		let mut rows = [ "b" , "" , "C" , "a" ];
		sort_rows( &mut rows , None , |row| SortKey::text( row ) );
		assert_eq!( rows , [ "a" , "b" , "C" , "" ] );
		sort_rows( &mut rows , Some( "desc" ) , |row| SortKey::text( row ) );
		assert_eq!( rows , [ "C" , "b" , "a" , "" ] );
	}

	#[test]
	fn searching_ignores_case() {
		assert!( contains( Some( "AL" ) , &[ "Malcolm" ] ) );
		assert!( contains( None , &[] ) );
		assert!( !contains( Some( "x" ) , &[ "Malcolm" , "" ] ) );
	}
}
