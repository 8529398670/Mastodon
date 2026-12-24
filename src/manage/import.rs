//! `import-posts`: reads posts, one JSON object a line and the oldest first,
//! and hands them over a part at a time. The lines are what
//! `scripts/import_mastodon.py` writes.

use std::io::{ BufRead , BufReader , Read };

use anyhow::{ Context , bail };

use super::args::Flags;
use super::backend::{ Backend , ImportAsk };
use crate::errors::Result;
use crate::models::social::import::{ Done , Post };

/// A part ends at whichever comes first.
const POSTS_AT_ONCE: usize = 200;
const BYTES_AT_ONCE: usize = 4 << 20;
/// A longer line would not fit in one request to the running server.
const LONGEST_LINE: u64 = 90 << 20;

#[derive( Default )]
struct Totals {
	added: usize,
	changed: usize,
	unchanged: usize,
	skipped: usize,
}

pub fn run( flags: &Flags , backend: &dyn Backend ) -> Result<()> {
	let user_id = match flags.number( "user-id" )?.map( u64::try_from ) {
		Some( Ok( id ) ) if id > 0 => id,
		_ => bail!( "--user-id is required: the account's number in list-users" ),
	};
	let source: Box<dyn Read> = match flags.text( "from" ) {
		None | Some( "-" ) => Box::new( std::io::stdin() ),
		Some( path ) => Box::new( std::fs::File::open( path ).with_context( || format!( "opening {path}" ) )? ),
	};
	let mut lines = BufReader::new( source );
	let mut totals = Totals::default();
	let mut posts = Vec::new();
	let mut bytes = 0;
	let mut number = 0;
	loop {
		let mut line = Vec::new();
		let count = ( &mut lines ).take( LONGEST_LINE + 1 ).read_until( b'\n' , &mut line )?;
		if count as u64 > LONGEST_LINE {
			bail!( "line {} is too long: a post and its files may take {} MB" , number + 1 , LONGEST_LINE >> 20 );
		}
		let is_end = count == 0;
		if !posts.is_empty() && ( is_end || posts.len() == POSTS_AT_ONCE || bytes + count > BYTES_AT_ONCE ) {
			send( backend , user_id , std::mem::take( &mut posts ) , &mut totals )?;
			bytes = 0;
		}
		if is_end {
			break;
		}
		number += 1;
		if line.iter().all( u8::is_ascii_whitespace ) {
			continue;
		}
		let post: Post = serde_json::from_slice( &line ).with_context( || format!( "line {number} is not a post" ) )?;
		posts.push( post );
		bytes += count;
	}
	println!(
		"added {}, changed {}, already here {}, skipped {}",
		totals.added , totals.changed , totals.unchanged , totals.skipped
	);
	Ok( () )
}

fn send( backend: &dyn Backend , user_id: u64 , posts: Vec<Post> , totals: &mut Totals ) -> Result<()> {
	for outcome in backend.import_posts( &ImportAsk { user_id , posts } )? {
		match outcome.result {
			Done::Added => totals.added += 1,
			Done::Changed => totals.changed += 1,
			Done::Unchanged => totals.unchanged += 1,
			Done::Skipped => {
				totals.skipped += 1;
				println!( "skipped {}: {}" , outcome.id , outcome.reason );
			}
		}
	}
	Ok( () )
}
