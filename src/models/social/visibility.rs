//! Who may see a post. Every way to one asks here: timelines, threads,
//! searches, notifications, media, and what other servers fetch.

use super::accounts::{ self , Account };
use super::{ Status , Visibility , graph };
use crate::db::{ DOMAIN_BLOCKS , FOLLOWERS , Tx };
use crate::errors::Result;

/// Who is looking.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Viewer<'a> {
	Anonymous,
	Account( u64 ),
	/// Another server, for the people on it.
	Server( &'a str ),
}

impl Viewer<'_> {
	pub fn id( &self ) -> Option<u64> {
		match self {
			Viewer::Account( id ) => Some( *id ),
			_ => None,
		}
	}
}

pub fn can_see( tx: &Tx , viewer: Viewer , status: &Status ) -> Result<bool> {
	let Some( author ) = accounts::get( tx , status.account_id )? else { return Ok( false ) };
	if !author.is_shown() || !allowed( tx , viewer , status , &author )? {
		return Ok( false );
	}
	// A boost shows the post it boosts, so both have to be open to them.
	match status.reblog_of {
		Some( original ) => match super::statuses::get( tx , original )? {
			Some( original ) if original.reblog_of.is_none() => can_see( tx , viewer , &original ),
			_ => Ok( false ),
		},
		None => Ok( true ),
	}
}

fn allowed( tx: &Tx , viewer: Viewer , status: &Status , author: &Account ) -> Result<bool> {
	let is_open = matches!( status.visibility , Visibility::Public | Visibility::Unlisted );
	match viewer {
		Viewer::Anonymous => Ok( is_open ),
		Viewer::Account( id ) => {
			if id == author.id {
				return Ok( true );
			}
			if graph::blocks( tx , author.id , id )? {
				return Ok( false );
			}
			if is_open || status.mentions.contains( &id ) {
				return Ok( true );
			}
			Ok( status.visibility == Visibility::Private && graph::follows( tx , id , author.id )? )
		}
		Viewer::Server( domain ) => {
			if tx.has( DOMAIN_BLOCKS , domain_key( author.id , domain ) )? {
				return Ok( false );
			}
			if is_open {
				return Ok( true );
			}
			let on_it = |id: u64| -> Result<bool> {
				Ok( accounts::get( tx , id )?.is_some_and( |account| account.domain == domain ) )
			};
			for id in &status.mentions {
				if on_it( *id )? {
					return Ok( true );
				}
			}
			if status.visibility != Visibility::Private {
				return Ok( false );
			}
			for key in tx.keys_from( FOLLOWERS , &author.id.to_be_bytes() )? {
				if on_it( graph::second( &key ) )? {
					return Ok( true );
				}
			}
			Ok( false )
		}
	}
}

/// The key of a block of a whole server.
pub fn domain_key( account_id: u64 , domain: &str ) -> Vec<u8> {
	[ &account_id.to_be_bytes() , domain.to_lowercase().as_bytes() ].concat()
}

#[cfg( test )]
mod tests {
	use super::super::test_support::Town;
	use super::*;

	#[test]
	fn each_post_is_seen_by_whom_it_is_for() {
		let town = Town::new();
		let [ ann , fan , friend , other ] =
			[ "ann" , "fan" , "friend" , "other" ].map( |name| town.person( name ) );
		town.follow( &fan , &ann );
		let far_fan = town.stranger( "far" , "fans.example" );
		town.stranger( "near" , "strangers.example" );
		town.write( |cx| graph::add_follow( cx , &far_fan , &ann , Default::default() , "" ).map( |_| () ) ).unwrap();

		let viewers = [
			Viewer::Anonymous,
			Viewer::Account( other.id ),
			Viewer::Account( fan.id ),
			Viewer::Account( friend.id ),
			Viewer::Account( ann.id ),
			Viewer::Server( "fans.example" ),
			Viewer::Server( "strangers.example" ),
		];
		let seen = |status: &Status| {
			viewers.map( |viewer| town.read( |cx| can_see( cx.tx , viewer , status ) ) )
		};
		let post = |visibility| town.post( &ann , "hello @friend" , visibility );
		//                                     anon   other  fan   friend ann  fans  strangers
		assert_eq!( seen( &post( Visibility::Public ) ) , [ true , true , true , true , true , true , true ] );
		assert_eq!( seen( &post( Visibility::Unlisted ) ) , [ true , true , true , true , true , true , true ] );
		assert_eq!( seen( &post( Visibility::Private ) ) , [ false , false , true , true , true , true , false ] );
		assert_eq!( seen( &post( Visibility::Direct ) ) , [ false , false , false , true , true , false , false ] );
	}

	#[test]
	fn a_block_or_a_suspension_hides_everything() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let status = town.post( &ann , "hi @bob" , Visibility::Public );
		let sees = |viewer| town.read( |cx| can_see( cx.tx , viewer , &status ) );
		assert!( sees( Viewer::Account( bob.id ) ) );
		town.write( |cx| graph::block( cx , &ann , &bob ) ).unwrap();
		assert!( !sees( Viewer::Account( bob.id ) ) );
		assert!( sees( Viewer::Anonymous ) );
		town.write( |cx| {
			accounts::update( cx.tx , ann.id , |ann| {
				ann.suspended_at = Some( crate::time::Time::now() );
				Ok( () )
			} )
		} )
		.unwrap();
		assert!( !sees( Viewer::Anonymous ) );
	}

	#[test]
	fn a_boost_opens_nothing_that_was_closed() {
		let town = Town::new();
		let [ ann , fan , other ] = [ "ann" , "fan" , "other" ].map( |name| town.person( name ) );
		town.follow( &fan , &ann );
		town.follow( &other , &fan );
		let private = town.post( &ann , "for my followers" , Visibility::Private );
		let refused = town.write( |cx| {
			let fan = accounts::require( cx.tx , fan.id )?;
			super::super::statuses::reblog( cx , &fan , private.id , None )
		} );
		assert!( refused.is_err() );
		// Even a boost that got in some other way shows nothing.
		let forged = Status {
			id: 1,
			account_id: fan.id,
			reblog_of: Some( private.id ),
			visibility: Visibility::Public,
			..Status::default()
		};
		assert!( !town.read( |cx| can_see( cx.tx , Viewer::Account( other.id ) , &forged ) ) );
		assert!( town.read( |cx| can_see( cx.tx , Viewer::Account( fan.id ) , &forged ) ) );
	}
}
