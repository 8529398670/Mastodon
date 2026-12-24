//! One page of a list (HTTP-20), for the lists the models cut themselves.

/// Rows plus where the next page starts and how many there are in all.
#[derive( Debug , Clone )]
pub struct Page<T> {
	pub rows: Vec<T>,
	/// The offset of the next page, `None` on the last.
	pub next: Option<usize>,
	pub total: usize,
}

/// Cuts rows that are already in their final order.
pub fn cut<T>( mut rows: Vec<T> , limit: usize , offset: usize ) -> Page<T> {
	let total = rows.len();
	let start = offset.min( total );
	let end = start.saturating_add( limit ).min( total );
	let rows: Vec<T> = rows.drain( start..end ).collect();
	Page { rows , next: ( end < total ).then_some( end ) , total }
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn next_is_the_offset_after_the_page() {
		let page = cut( ( 0..5 ).collect() , 2 , 0 );
		assert_eq!( ( page.rows , page.next , page.total ) , ( vec![ 0 , 1 ] , Some( 2 ) , 5 ) );
		let last = cut( ( 0..5 ).collect() , 2 , 4 );
		assert_eq!( ( last.rows , last.next ) , ( vec![ 4 ] , None ) );
		assert!( cut( ( 0..5 ).collect() , 2 , 99 ).rows.is_empty() );
	}
}
