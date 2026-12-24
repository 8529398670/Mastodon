//! Who follows, blocks and mutes whom.

use serde::{ Deserialize , Serialize };

use super::accounts::{ self , Account };
use super::notifications::{ self , Kind };
use super::visibility::domain_key;
use super::{ Cx , lists , new_id , no_record , timelines , unprocessable };
use crate::db::{
	BLOCKED_BY , BLOCKS , DOMAIN_BLOCKS , FOLLOW_REQUESTS , FOLLOWERS , FOLLOWS , MUTES , Tx , pair,
};
use crate::errors::Result;
use crate::federation::outbox;
use crate::time::Time;

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Follow {
	pub id: u64,
	/// The address of the follow on the server it came from.
	pub uri: String,
	pub reblogs: bool,
	/// Told of every post.
	pub notify: bool,
	pub languages: Vec<String>,
	pub created_at: Option<Time>,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Mute {
	pub notifications: bool,
	pub expires_at: Option<Time>,
}

/// How someone wants to follow. `None` leaves it as it is.
#[derive( Debug , Clone , Default )]
pub struct Wishes {
	pub reblogs: Option<bool>,
	pub notify: Option<bool>,
	pub languages: Option<Vec<String>>,
}

impl Wishes {
	fn apply( self , follow: &mut Follow ) {
		follow.reblogs = self.reblogs.unwrap_or( follow.reblogs );
		follow.notify = self.notify.unwrap_or( follow.notify );
		if let Some( languages ) = self.languages {
			follow.languages = languages;
		}
	}

	fn new_follow( self , uri: &str ) -> Follow {
		let mut follow = Follow {
			id: new_id(),
			uri: uri.to_string(),
			reblogs: true,
			created_at: Some( Time::now() ),
			..Follow::default()
		};
		self.apply( &mut follow );
		follow
	}
}

/// The second id of a `pair` key.
pub fn second( key: &[ u8 ] ) -> u64 {
	key.last_chunk::<8>().map_or( 0 , |bytes| u64::from_be_bytes( *bytes ) )
}

fn seconds( tx: &Tx , bucket: crate::db::Bucket , first: u64 ) -> Result<Vec<u64>> {
	Ok( tx.keys_from( bucket , &first.to_be_bytes() )?.iter().map( |key| second( key ) ).collect() )
}

pub fn follows( tx: &Tx , from: u64 , to: u64 ) -> Result<bool> {
	tx.has( FOLLOWS , pair( from , to ) )
}

pub fn follow_of( tx: &Tx , from: u64 , to: u64 ) -> Result<Option<Follow>> {
	tx.get( FOLLOWS , pair( from , to ) )
}

pub fn request_of( tx: &Tx , from: u64 , to: u64 ) -> Result<Option<Follow>> {
	tx.get( FOLLOW_REQUESTS , pair( to , from ) )
}

pub fn blocks( tx: &Tx , from: u64 , to: u64 ) -> Result<bool> {
	tx.has( BLOCKS , pair( from , to ) )
}

pub fn mute_of( tx: &Tx , from: u64 , to: u64 ) -> Result<Option<Mute>> {
	let mute = tx.get::<Mute>( MUTES , pair( from , to ) )?;
	Ok( mute.filter( |mute| mute.expires_at.is_none_or( |at| !at.is_past() ) ) )
}

pub fn blocks_domain( tx: &Tx , from: u64 , account: &Account ) -> Result<bool> {
	Ok( !account.is_local() && tx.has( DOMAIN_BLOCKS , domain_key( from , &account.domain ) )? )
}

/// Whether `reader` has asked not to see `other`, or may not.
pub fn hides( tx: &Tx , reader: u64 , other: &Account ) -> Result<bool> {
	Ok( reader != other.id
		&& ( blocks( tx , reader , other.id )?
			|| blocks( tx , other.id , reader )?
			|| mute_of( tx , reader , other.id )?.is_some()
			|| blocks_domain( tx , reader , other )? ) )
}

pub fn follower_ids( tx: &Tx , of: u64 ) -> Result<Vec<u64>> {
	seconds( tx , FOLLOWERS , of )
}

pub fn following_ids( tx: &Tx , of: u64 ) -> Result<Vec<u64>> {
	seconds( tx , FOLLOWS , of )
}

pub fn requester_ids( tx: &Tx , of: u64 ) -> Result<Vec<u64>> {
	seconds( tx , FOLLOW_REQUESTS , of )
}

pub fn blocked_ids( tx: &Tx , by: u64 ) -> Result<Vec<u64>> {
	seconds( tx , BLOCKS , by )
}

pub fn muted_ids( tx: &Tx , by: u64 ) -> Result<Vec<u64>> {
	let mut ids = Vec::new();
	for id in seconds( tx , MUTES , by )? {
		if mute_of( tx , by , id )?.is_some() {
			ids.push( id );
		}
	}
	Ok( ids )
}

/// Someone here follows someone. It waits for a yes when they are locked, or
/// on another server.
pub fn follow( cx: &Cx , from: &Account , to: &Account , wishes: Wishes ) -> Result<()> {
	if from.id == to.id {
		return Err( unprocessable( "You cannot follow yourself" ).into() );
	}
	if !to.is_shown() || blocks( cx.tx , to.id , from.id )? {
		return Err( no_record().into() );
	}
	if blocks( cx.tx , from.id , to.id )? {
		return Err( unprocessable( "Unblock them first" ).into() );
	}
	if let Some( mut own ) = follow_of( cx.tx , from.id , to.id )? {
		wishes.apply( &mut own );
		return cx.tx.put( FOLLOWS , pair( from.id , to.id ) , &own );
	}
	if let Some( mut asked ) = request_of( cx.tx , from.id , to.id )? {
		wishes.apply( &mut asked );
		return cx.tx.put( FOLLOW_REQUESTS , pair( to.id , from.id ) , &asked );
	}
	if to.is_local() && !to.locked {
		add_follow( cx , from , to , wishes , "" )?;
		return Ok( () );
	}
	if !to.is_local() && !cx.env.federates() {
		return Err( unprocessable( "This server does not talk to other servers" ).into() );
	}
	let asked = ask( cx , from , to , wishes , "" )?;
	outbox::follow_asked( cx , from , to , &asked )
}

/// Leaves a request with `to`.
pub fn ask( cx: &Cx , from: &Account , to: &Account , wishes: Wishes , uri: &str ) -> Result<Follow> {
	let asked = wishes.new_follow( uri );
	cx.tx.put( FOLLOW_REQUESTS , pair( to.id , from.id ) , &asked )?;
	notifications::tell( cx , to , Kind::FollowRequest , from , None )?;
	Ok( asked )
}

/// Makes the follow real. Doing it twice changes nothing.
pub fn add_follow(
	cx: &Cx,
	from: &Account,
	to: &Account,
	wishes: Wishes,
	uri: &str,
) -> Result<Follow> {
	if let Some( own ) = follow_of( cx.tx , from.id , to.id )? {
		return Ok( own );
	}
	let follow = wishes.new_follow( uri );
	store_follow( cx , from , to , &follow )?;
	notifications::tell( cx , to , Kind::Follow , from , None )?;
	Ok( follow )
}

fn store_follow( cx: &Cx , from: &Account , to: &Account , follow: &Follow ) -> Result<()> {
	cx.tx.put( FOLLOWS , pair( from.id , to.id ) , follow )?;
	cx.tx.put( FOLLOWERS , pair( to.id , from.id ) , &follow.id )?;
	count( cx.tx , from.id , to.id , 1 )?;
	if from.is_local() {
		timelines::merge_into_home( cx , from.id , to.id )?;
	}
	Ok( () )
}

fn count( tx: &Tx , from: u64 , to: u64 , by: i64 ) -> Result<()> {
	accounts::update( tx , from , |from| {
		from.following = from.following.saturating_add_signed( by );
		Ok( () )
	} )?;
	accounts::update( tx , to , |to| {
		to.followers = to.followers.saturating_add_signed( by );
		Ok( () )
	} )?;
	Ok( () )
}

/// `to` says yes. Answers the request it was, if there was one.
pub fn accept( cx: &Cx , from: &Account , to: &Account ) -> Result<Option<Follow>> {
	let Some( asked ) = request_of( cx.tx , from.id , to.id )? else { return Ok( None ) };
	cx.tx.delete( FOLLOW_REQUESTS , pair( to.id , from.id ) )?;
	if !follows( cx.tx , from.id , to.id )? {
		store_follow( cx , from , to , &asked )?;
	}
	notifications::forget( cx.tx , to.id , Kind::FollowRequest , from.id , None )?;
	if to.is_local() {
		notifications::tell( cx , to , Kind::Follow , from , None )?;
		outbox::follow_answered( cx , from , to , &asked , true )?;
	}
	Ok( Some( asked ) )
}

/// `to` says no, or takes back a yes.
pub fn reject( cx: &Cx , from: &Account , to: &Account ) -> Result<bool> {
	let asked = request_of( cx.tx , from.id , to.id )?;
	let had = follow_of( cx.tx , from.id , to.id )?;
	let Some( follow ) = asked.or( had ) else { return Ok( false ) };
	drop_follow( cx , from , to )?;
	if to.is_local() {
		outbox::follow_answered( cx , from , to , &follow , false )?;
	}
	Ok( true )
}

/// Ends a follow or a request, whichever there is, and tells nobody.
pub fn drop_follow( cx: &Cx , from: &Account , to: &Account ) -> Result<Option<Follow>> {
	let asked = request_of( cx.tx , from.id , to.id )?;
	if asked.is_some() {
		cx.tx.delete( FOLLOW_REQUESTS , pair( to.id , from.id ) )?;
		notifications::forget( cx.tx , to.id , Kind::FollowRequest , from.id , None )?;
	}
	let had = follow_of( cx.tx , from.id , to.id )?;
	if had.is_some() {
		cx.tx.delete( FOLLOWS , pair( from.id , to.id ) )?;
		cx.tx.delete( FOLLOWERS , pair( to.id , from.id ) )?;
		count( cx.tx , from.id , to.id , -1 )?;
		notifications::forget( cx.tx , to.id , Kind::Follow , from.id , None )?;
		if from.is_local() {
			timelines::clear_from_home( cx.tx , from.id , to.id )?;
			lists::forget_account( cx.tx , from.id , to.id )?;
		}
	}
	Ok( had.or( asked ) )
}

pub fn unfollow( cx: &Cx , from: &Account , to: &Account ) -> Result<()> {
	if let Some( follow ) = drop_follow( cx , from , to )? {
		outbox::follow_undone( cx , from , to , &follow )?;
	}
	Ok( () )
}

/// Ends every tie between the two, both ways.
pub fn block( cx: &Cx , from: &Account , to: &Account ) -> Result<()> {
	if from.id == to.id {
		return Err( unprocessable( "You cannot block yourself" ).into() );
	}
	if blocks( cx.tx , from.id , to.id )? {
		return Ok( () );
	}
	if from.is_local() {
		unfollow( cx , from , to )?;
		reject( cx , to , from )?;
	} else {
		drop_follow( cx , from , to )?;
		drop_follow( cx , to , from )?;
	}
	cx.tx.put( BLOCKS , pair( from.id , to.id ) , &new_id() )?;
	cx.tx.put( BLOCKED_BY , pair( to.id , from.id ) , &0_u64 )?;
	notifications::forget_all_from( cx.tx , from.id , to.id )?;
	for reader in [ from , to ] {
		if reader.is_local() {
			timelines::clear_from_home( cx.tx , reader.id , if reader.id == from.id { to.id } else { from.id } )?;
		}
	}
	outbox::blocked( cx , from , to , true )
}

pub fn unblock( cx: &Cx , from: &Account , to: &Account ) -> Result<()> {
	if cx.tx.delete( BLOCKS , pair( from.id , to.id ) )? {
		cx.tx.delete( BLOCKED_BY , pair( to.id , from.id ) )?;
		outbox::blocked( cx , from , to , false )?;
	}
	Ok( () )
}

pub fn mute( cx: &Cx , from: &Account , to: &Account , mute: Mute ) -> Result<()> {
	if from.id == to.id {
		return Err( unprocessable( "You cannot mute yourself" ).into() );
	}
	cx.tx.put( MUTES , pair( from.id , to.id ) , &mute )?;
	timelines::clear_from_home( cx.tx , from.id , to.id )
}

pub fn unmute( cx: &Cx , from: &Account , to: &Account ) -> Result<()> {
	cx.tx.delete( MUTES , pair( from.id , to.id ) )?;
	if follows( cx.tx , from.id , to.id )? {
		timelines::merge_into_home( cx , from.id , to.id )?;
	}
	Ok( () )
}

/// Hides a whole server from one person, and ends their ties with it.
pub fn block_domain( cx: &Cx , from: &Account , domain: &str ) -> Result<()> {
	let domain = domain.trim().to_lowercase();
	if domain.is_empty() || domain.len() > 253 || domain == cx.env.domain {
		return Err( unprocessable( "Validation failed: Domain is not a valid domain name" ).into() );
	}
	cx.tx.put( DOMAIN_BLOCKS , domain_key( from.id , &domain ) , &domain )?;
	let mut ids = follower_ids( cx.tx , from.id )?;
	ids.extend( following_ids( cx.tx , from.id )? );
	for id in ids {
		if let Some( other ) = accounts::get( cx.tx , id )?.filter( |other| other.domain == domain ) {
			unfollow( cx , from , &other )?;
			reject( cx , &other , from )?;
		}
	}
	Ok( () )
}

pub fn unblock_domain( cx: &Cx , from: &Account , domain: &str ) -> Result<()> {
	cx.tx.delete( DOMAIN_BLOCKS , domain_key( from.id , domain.trim() ) )?;
	Ok( () )
}

pub fn blocked_domains( tx: &Tx , from: u64 ) -> Result<Vec<String>> {
	Ok( tx
		.entries_from::<String>( DOMAIN_BLOCKS , &from.to_be_bytes() )?
		.into_iter()
		.map( |( _ , domain )| domain )
		.collect() )
}

/// Ends every follow and request to and from an account, and tells nobody.
pub fn end_follows( cx: &Cx , account: &Account ) -> Result<()> {
	for id in follower_ids( cx.tx , account.id )?.into_iter().chain( requester_ids( cx.tx , account.id )? ) {
		if let Some( other ) = accounts::get( cx.tx , id )? {
			drop_follow( cx , &other , account )?;
		}
	}
	for id in following_ids( cx.tx , account.id )? {
		if let Some( other ) = accounts::get( cx.tx , id )? {
			drop_follow( cx , account , &other )?;
		}
	}
	Ok( () )
}

/// Forgets an account in every relation. For one that is being removed.
pub fn forget_account( cx: &Cx , account: &Account ) -> Result<()> {
	end_follows( cx , account )?;
	for key in cx.tx.keys_from( FOLLOW_REQUESTS , b"" )? {
		if second( &key ) == account.id {
			cx.tx.delete( FOLLOW_REQUESTS , key )?;
		}
	}
	for id in blocked_ids( cx.tx , account.id )? {
		cx.tx.delete( BLOCKS , pair( account.id , id ) )?;
		cx.tx.delete( BLOCKED_BY , pair( id , account.id ) )?;
	}
	for id in seconds( cx.tx , BLOCKED_BY , account.id )? {
		cx.tx.delete( BLOCKS , pair( id , account.id ) )?;
		cx.tx.delete( BLOCKED_BY , pair( account.id , id ) )?;
	}
	for key in cx.tx.keys_from( MUTES , b"" )? {
		if second( &key ) == account.id || key.starts_with( &account.id.to_be_bytes() ) {
			cx.tx.delete( MUTES , key )?;
		}
	}
	for key in cx.tx.keys_from( DOMAIN_BLOCKS , &account.id.to_be_bytes() )? {
		cx.tx.delete( DOMAIN_BLOCKS , key )?;
	}
	Ok( () )
}

#[cfg( test )]
mod tests {
	use super::super::Visibility;
	use super::super::test_support::Town;
	use super::*;

	fn counts( town: &Town , account: &Account ) -> ( u64 , u64 ) {
		let now = town.read( |cx| accounts::require( cx.tx , account.id ) );
		( now.followers , now.following )
	}

	#[test]
	fn a_locked_account_says_yes_first() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		town.write( |cx| {
			accounts::change( cx , ann.id , accounts::Changes { locked: Some( true ) , ..Default::default() } )
		} )
		.unwrap();
		town.follow( &bob , &ann );
		town.follow( &bob , &ann );
		assert!( !town.read( |cx| follows( cx.tx , bob.id , ann.id ) ) );
		assert_eq!( town.read( |cx| requester_ids( cx.tx , ann.id ) ) , [ bob.id ] );
		town.write( |cx| accept( cx , &bob , &ann ) ).unwrap();
		assert!( town.read( |cx| follows( cx.tx , bob.id , ann.id ) ) );
		assert_eq!( counts( &town , &ann ) , ( 1 , 0 ) );
		assert!( town.write( |cx| accept( cx , &bob , &ann ) ).unwrap().is_none() );
		town.write( |cx| reject( cx , &bob , &ann ) ).unwrap();
		assert_eq!( ( counts( &town , &ann ) , counts( &town , &bob ) ) , ( ( 0 , 0 ) , ( 0 , 0 ) ) );
	}

	#[test]
	fn a_block_ends_both_follows_and_stops_new_ones() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		town.follow( &ann , &bob );
		town.follow( &bob , &ann );
		town.post( &bob , "hi" , Visibility::Public );
		town.write( |cx| block( cx , &ann , &bob ) ).unwrap();
		assert_eq!( ( counts( &town , &ann ) , counts( &town , &bob ) ) , ( ( 0 , 0 ) , ( 0 , 0 ) ) );
		for ( from , to ) in [ ( &ann , &bob ) , ( &bob , &ann ) ] {
			assert!( town.write( |cx| follow( cx , from , to , Wishes::default() ) ).is_err() );
		}
		let home = town.read( |cx| timelines::home( cx , ann.id , &crate::db::Page { limit: 20 , ..Default::default() } ) );
		assert!( home.is_empty() );
		town.write( |cx| unblock( cx , &ann , &bob ) ).unwrap();
		town.follow( &bob , &ann );
	}

	#[test]
	fn nobody_elsewhere_can_be_followed_while_federation_is_off() {
		let town = Town::new();
		let ann = town.person( "ann" );
		let far = town.stranger( "far" , "x.example" );
		assert!( town.write( |cx| follow( cx , &ann , &far , Wishes::default() ) ).is_err() );
	}

	#[test]
	fn a_removed_account_leaves_no_ties() {
		let town = Town::new();
		let [ ann , bob , cat ] = [ "ann" , "bob" , "cat" ].map( |name| town.person( name ) );
		town.follow( &ann , &bob );
		town.follow( &cat , &bob );
		town.follow( &bob , &cat );
		town.write( |cx| block( cx , &ann , &cat ) ).unwrap();
		town.write( |cx| mute( cx , &cat , &bob , Mute::default() ) ).unwrap();
		town.write( |cx| forget_account( cx , &bob ) ).unwrap();
		assert_eq!( ( counts( &town , &ann ) , counts( &town , &cat ) ) , ( ( 0 , 0 ) , ( 0 , 0 ) ) );
		assert!( town.read( |cx| muted_ids( cx.tx , cat.id ) ).is_empty() );
		assert!( town.read( |cx| blocks( cx.tx , ann.id , cat.id ) ) );
	}
}
