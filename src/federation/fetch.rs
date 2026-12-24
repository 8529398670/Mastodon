//! Getting something from another server because someone here looked for it.

use std::collections::HashMap;
use std::sync::{ LazyLock , Mutex };

use tokio::sync::Semaphore;

use super::client::Remote;
use super::{ actors , is_a , notes };
use crate::app::App;
use crate::errors::{ Result , as_refusal , not_found };
use crate::instances::Scope;
use crate::models::social::media::{ self , Media };
use crate::models::social::accounts;
use crate::social;
use crate::time::Time;

/// What an address turned out to be, by its id here.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Found {
	Account( u64 ),
	Status( u64 ),
}

/// Looks up what someone typed: `@ann@other.example`, or the address of a page.
/// What cannot be found is no error, but a server this one does not talk to
/// is: whoever looks should know why nothing comes.
pub fn resolve( app: &App , scope: &Scope , query: &str ) -> Result<Option<Found>> {
	let Some( remote ) = Remote::new( app , scope )? else { return Ok( None ) };
	let looked = if query.starts_with( "https://" ) || query.starts_with( "http://" ) {
		by_address( &remote , query )
	} else {
		by_name( &remote , query )
	};
	match looked {
		Err( err ) if as_refusal( &err ).is_some_and( |refusal| refusal.status != 403 ) => Ok( None ),
		other => other,
	}
}

fn by_name( remote: &Remote , query: &str ) -> Result<Option<Found>> {
	let Some( ( name , domain ) ) = query.trim_start_matches( '@' ).split_once( '@' ) else { return Ok( None ) };
	if name.is_empty() || !domain.contains( '.' ) || domain.eq_ignore_ascii_case( &remote.env.domain ) {
		return Ok( None );
	}
	Ok( Some( Found::Account( actors::by_name( remote , name , domain )?.id ) ) )
}

fn by_address( remote: &Remote , address: &str ) -> Result<Option<Found>> {
	if remote.host( address ).is_none() || remote.is_here( address ) {
		return Ok( None );
	}
	let object = remote.object( address )?;
	Ok( Some( if is_a( &object , actors::TYPES ) {
		Found::Account( actors::keep( remote , &object )?.id )
	} else {
		Found::Status( notes::take( remote , &object , notes::THREAD )?.id )
	} ) )
}

/// Pictures being fetched and decoded at one time.
static TURNS: Semaphore = Semaphore::const_new( 6 );
/// Files that could not be had, and when that may be tried again.
static MISSING: LazyLock<Mutex<HashMap<u64 , Time>>> = LazyLock::new( Mutex::default );
const AGAIN_SECONDS: i64 = 600;
const MOST_MISSING: usize = 10_000;

/// Fetches a file nobody here has looked at yet, or not lately.
pub fn media( app: &App , scope: &Scope , wanted: &Media ) -> Result<Media> {
	let gone = || not_found( "Record not found" );
	let remote = Remote::new( app , scope )?.ok_or_else( gone )?;
	let missing = || MISSING.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
	if missing().get( &wanted.id ).is_some_and( |until| !until.is_past() ) {
		return Err( gone().into() );
	}
	let owner = scope.store.read( |tx| accounts::shown( tx , wanted.account_id ) )?;
	if !remote.may_talk( &owner.domain )? {
		return Err( gone().into() );
	}
	let got = fetch( &remote , wanted );
	if got.is_err() {
		let mut missing = missing();
		if missing.len() >= MOST_MISSING {
			missing.clear();
		}
		missing.insert( wanted.id , Time::now().plus_seconds( AGAIN_SECONDS ) );
	}
	got
}

fn fetch( remote: &Remote , wanted: &Media ) -> Result<Media> {
	let _turn = tokio::runtime::Handle::current().block_on( TURNS.acquire() )?;
	// Someone else may have waited for the same one.
	if let Some( own ) = remote.scope.store.read( |tx| media::get( tx , wanted.id ) )?.filter( |own| !own.file.is_empty() ) {
		return Ok( own );
	}
	let config = remote.app.config();
	let image = config.social.max_image_bytes.max( 0 ) as u64;
	let video = config.social.max_video_bytes.max( 0 ) as u64;
	let most = if wanted.kind == "video" { video } else { image };
	let got = remote.get( &wanted.remote_url , "image/*, video/*" , false , most )?;
	if got.status != 200 {
		return Err( not_found( "Record not found" ).into() );
	}
	let prepared = media::prepare( &got.bytes , image , video )?;
	media::cache( &remote.scope.store , &social::dirs( remote.scope ) , wanted.id , prepared )
}
