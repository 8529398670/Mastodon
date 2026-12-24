//! Polls: a post's question, its options and who chose what.

use serde::{ Deserialize , Serialize };

use super::{ Cx , Status , statuses , unprocessable };
use crate::db::{ POLL_VOTES , Tx , pair };
use crate::errors::{ Refusal , Result };
use crate::time::Time;

pub const MAX_OPTIONS: usize = 4;
pub const MAX_OPTION: usize = 50;
pub const SHORTEST: i64 = 300;
pub const LONGEST: i64 = 2_629_746;

#[derive( Debug , Clone , Default , PartialEq , Serialize , Deserialize )]
#[serde( default )]
pub struct PollOption {
	pub title: String,
	pub votes: u64,
}

#[derive( Debug , Clone , Default , PartialEq , Serialize , Deserialize )]
#[serde( default )]
pub struct Poll {
	pub options: Vec<PollOption>,
	pub multiple: bool,
	pub hide_totals: bool,
	pub expires_at: Option<Time>,
	pub voters: u64,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct PollDraft {
	pub options: Vec<String>,
	pub multiple: bool,
	pub hide_totals: bool,
	pub expires_in: i64,
}

impl Poll {
	pub fn open( draft: PollDraft ) -> Result<Poll , Refusal> {
		let options: Vec<String> = draft
			.options
			.iter()
			.map( |option| option.trim().to_string() )
			.filter( |option| !option.is_empty() )
			.collect();
		let distinct: std::collections::HashSet<_> = options.iter().collect();
		if !( 2..=MAX_OPTIONS ).contains( &options.len() )
			|| distinct.len() != options.len()
			|| options.iter().any( |option| option.chars().count() > MAX_OPTION )
		{
			return Err( unprocessable(
				"Validation failed: a poll has 2 to 4 different options of at most 50 characters",
			) );
		}
		if !( SHORTEST..=LONGEST ).contains( &draft.expires_in ) {
			return Err( unprocessable( "Validation failed: a poll lasts 5 minutes to a month" ) );
		}
		Ok( Poll {
			options: options.into_iter().map( |title| PollOption { title , votes: 0 } ).collect(),
			multiple: draft.multiple,
			hide_totals: draft.hide_totals,
			expires_at: Some( Time::now().plus_seconds( draft.expires_in ) ),
			voters: 0,
		} )
	}

	pub fn is_over( &self ) -> bool {
		self.expires_at.is_some_and( Time::is_past )
	}

	pub fn same_options( &self , other: &Poll ) -> bool {
		self.multiple == other.multiple
			&& self.options.iter().map( |option| &option.title ).eq( other.options.iter().map( |option| &option.title ) )
	}

	/// Whether an edit asks the same, so the votes still mean something.
	pub fn is_same( &self , draft: &PollDraft ) -> bool {
		self.multiple == draft.multiple
			&& self.options.iter().map( |option| option.title.as_str() ).eq( draft.options.iter().map( |option| option.trim() ) )
	}
}

pub fn votes_of( tx: &Tx , status: u64 , voter: u64 ) -> Result<Vec<usize>> {
	Ok( tx.get( POLL_VOTES , pair( status , voter ) )?.unwrap_or_default() )
}

pub fn voter_ids( tx: &Tx , status: u64 ) -> Result<Vec<u64>> {
	Ok( tx
		.keys_from( POLL_VOTES , &status.to_be_bytes() )?
		.iter()
		.map( |key| super::graph::second( key ) )
		.collect() )
}

/// Counts one person's vote.
pub fn vote( cx: &Cx , voter: u64 , status: &Status , choices: &[ usize ] ) -> Result<Status> {
	let Some( poll ) = &status.poll else { return Err( super::no_record().into() ) };
	if poll.is_over() {
		return Err( unprocessable( "Validation failed: The poll has already ended" ).into() );
	}
	if !votes_of( cx.tx , status.id , voter )?.is_empty() {
		return Err( unprocessable( "Validation failed: You have already voted on this poll" ).into() );
	}
	let mut choices = choices.to_vec();
	choices.sort_unstable();
	choices.dedup();
	if choices.is_empty()
		|| choices.iter().any( |choice| *choice >= poll.options.len() )
		|| ( choices.len() > 1 && !poll.multiple )
	{
		return Err( unprocessable( "Validation failed: The chosen vote option does not exist" ).into() );
	}
	cx.tx.put( POLL_VOTES , pair( status.id , voter ) , &choices )?;
	count( cx.tx , status.id , &choices , true )
}

/// One choice from another server, which sends each of several on its own.
pub fn vote_one( cx: &Cx , voter: u64 , status: &Status , title: &str ) -> Result<bool> {
	let Some( poll ) = status.poll.as_ref().filter( |poll| !poll.is_over() ) else { return Ok( false ) };
	let Some( choice ) = poll.options.iter().position( |option| option.title == title ) else {
		return Ok( false );
	};
	let mut own = votes_of( cx.tx , status.id , voter )?;
	let is_first = own.is_empty();
	if own.contains( &choice ) || ( !is_first && !poll.multiple ) {
		return Ok( false );
	}
	own.push( choice );
	cx.tx.put( POLL_VOTES , pair( status.id , voter ) , &own )?;
	count( cx.tx , status.id , &[ choice ] , is_first )?;
	Ok( true )
}

fn count( tx: &Tx , status: u64 , choices: &[ usize ] , is_first: bool ) -> Result<Status> {
	statuses::update( tx , status , |status| {
		if let Some( poll ) = &mut status.poll {
			for choice in choices {
				poll.options[ *choice ].votes += 1;
			}
			poll.voters += u64::from( is_first );
		}
		Ok( () )
	} )
}

#[cfg( test )]
mod tests {
	use super::super::Visibility;
	use super::super::statuses::Draft;
	use super::super::test_support::Town;
	use super::*;

	fn draft( options: &[ &str ] , multiple: bool ) -> PollDraft {
		PollDraft {
			options: options.iter().map( ToString::to_string ).collect(),
			multiple,
			expires_in: 3600,
			..PollDraft::default()
		}
	}

	#[test]
	fn a_poll_has_a_shape() {
		assert!( Poll::open( draft( &[ "a" , "b" ] , false ) ).is_ok() );
		for bad in [ &[ "a" ][ .. ] , &[ "a" , "a" ] , &[ "a" , " " ] , &[ "a" , "b" , "c" , "d" , "e" ] ] {
			assert!( Poll::open( draft( bad , false ) ).is_err() , "{bad:?}" );
		}
		assert!( Poll::open( PollDraft { expires_in: 10 , ..draft( &[ "a" , "b" ] , false ) } ).is_err() );
	}

	#[test]
	fn each_person_votes_once() {
		let town = Town::new();
		let [ ann , bob , cat ] = [ "ann" , "bob" , "cat" ].map( |name| town.person( name ) );
		let ask = |multiple| {
			town.write( |cx| {
				statuses::create( cx , &ann , Draft {
					text: "?".into(),
					visibility: Some( Visibility::Public ),
					poll: Some( draft( &[ "a" , "b" , "c" ] , multiple ) ),
					..Draft::default()
				} )
			} )
			.unwrap()
		};
		let ( one , many ) = ( ask( false ) , ask( true ) );
		let vote = |who: &super::super::Account , status: &Status , choices: &[ usize ]| {
			town.write( |cx| statuses::vote( cx , who , status.id , choices ) )
		};
		assert!( vote( &ann , &one , &[ 0 ] ).is_err() );
		assert!( vote( &bob , &one , &[ 0 , 1 ] ).is_err() );
		assert!( vote( &bob , &one , &[ 3 ] ).is_err() );
		assert!( vote( &bob , &one , &[] ).is_err() );
		vote( &bob , &one , &[ 1 ] ).unwrap();
		assert!( vote( &bob , &one , &[ 1 ] ).is_err() );
		vote( &bob , &many , &[ 0 , 2 , 2 ] ).unwrap();
		let after = vote( &cat , &many , &[ 2 ] ).unwrap().poll.unwrap();
		let votes: Vec<u64> = after.options.iter().map( |option| option.votes ).collect();
		assert_eq!( ( votes , after.voters ) , ( vec![ 1 , 0 , 2 ] , 2 ) );
	}

	#[test]
	fn a_vote_from_elsewhere_comes_one_choice_at_a_time() {
		let town = Town::new();
		let ann = town.person( "ann" );
		let far = town.stranger( "far" , "x.example" );
		let status = town
			.write( |cx| {
				statuses::create( cx , &ann , Draft {
					text: "?".into(),
					poll: Some( draft( &[ "a" , "b" ] , true ) ),
					..Draft::default()
				} )
			} )
			.unwrap();
		let vote = |title: &str| town.write( |cx| vote_one( cx , far.id , &status , title ) ).unwrap();
		assert_eq!( [ vote( "a" ) , vote( "a" ) , vote( "b" ) , vote( "z" ) ] , [ true , false , true , false ] );
		let poll = town.read( |cx| Ok( statuses::get( cx.tx , status.id )?.unwrap() ) ).poll.unwrap();
		assert_eq!( ( poll.voters , poll.options[ 0 ].votes , poll.options[ 1 ].votes ) , ( 1 , 1 , 1 ) );
	}
}
