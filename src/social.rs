//! Where the social rules meet the running server: what this server is
//! called, whose request it is, and telling open streams what changed.

use std::collections::HashMap;
use std::sync::{ Mutex , MutexGuard };

use crate::app::App;
use crate::db::{ SOCIAL_META , Tx };
use crate::errors::Result;
use crate::instances::{ Registry , Scope };
use crate::live::hub::{ Hub , Refused , Subscription };
use crate::models::files::Dirs;
use crate::models::social::{ Cx , Effects , Env , Event , Mode };

/// The domain an instance is known by, once it has federated.
pub const DOMAIN: &str = "domain";
/// Whom an instance talks to. The settings may allow less, never more.
pub const MODE: &str = "mode";
/// Apps and pages listening at one time.
const LISTENERS: usize = 512;

/// Every scope's open social streams.
#[derive( Default )]
pub struct Streams( Mutex<HashMap<String , Hub<Event>>> );

impl Streams {
	fn hubs( &self ) -> MutexGuard<'_ , HashMap<String , Hub<Event>>> {
		self.0.lock().unwrap_or_else( |poisoned| poisoned.into_inner() )
	}

	pub fn listen(
		&self,
		scope: &str,
		wants: impl Fn( &Event ) -> bool + Send + Sync + 'static,
	) -> std::result::Result<Subscription<Event> , Refused> {
		let hub = self.hubs().entry( scope.to_string() ).or_insert_with( || Hub::new( LISTENERS ) ).clone();
		hub.subscribe_where( wants )
	}

	fn publish( &self , scope: &str , events: Vec<Event> ) {
		let hub = self.hubs().get( scope ).cloned();
		if let Some( hub ) = hub {
			events.into_iter().for_each( |event| hub.publish( event ) );
		}
	}

	pub fn close( &self ) {
		self.hubs().values().for_each( Hub::close );
	}
}

/// The name in an address: `https://a.example:8443/x` is `a.example:8443`.
fn host_of( base: &str ) -> String {
	let rest = base.split_once( "://" ).map_or( base , |( _ , rest )| rest );
	rest.split( '/' ).next().unwrap_or_default().to_lowercase()
}

/// Whether this is the instance of every address that is no instance's own.
pub fn is_home( app: &App , iid: &str ) -> bool {
	let wanted = &app.config().social.home_instance;
	if wanted.is_empty() {
		matches!( app.instances.active().as_slice() , [ only ] if only.iid == iid )
	} else {
		wanted == iid
	}
}

/// The name that was fixed the first time an instance federated.
pub fn locked_name( scope: &Scope ) -> Result<Option<String>> {
	scope.store.read( |tx| tx.get::<String>( SOCIAL_META , DOMAIN ) )
}

/// Whether a name is another instance's address, or what other servers know it
/// by.
pub fn is_name_of_another( registry: &Registry , iid: &str , name: &str ) -> Result<bool> {
	if name.is_empty() {
		return Ok( false );
	}
	if registry.at_address( name ).is_some_and( |row| row.iid != iid ) {
		return Ok( true );
	}
	for row in registry.active().iter().filter( |row| row.iid != iid ) {
		if let Some( scope ) = registry.enter( &row.iid )?
			&& locked_name( &scope )?.as_deref() == Some( name )
		{
			return Ok( true );
		}
	}
	Ok( false )
}

/// Whom an instance talks to: nobody before it has a name that other servers
/// find it by, and then as much as both it and the settings allow.
pub fn mode_of( app: &App , scope: &Scope , tx: &Tx ) -> Result<Mode> {
	let Some( name ) = tx.get::<String>( SOCIAL_META , DOMAIN )? else { return Ok( Mode::Off ) };
	let is_found = if app.instances.at_address( &name ).is_some() {
		scope.instance.address == name
	} else {
		is_home( app , &scope.id )
	};
	if !is_found {
		return Ok( Mode::Off );
	}
	let most = Mode::parse( &app.config().federation.mode );
	let own = tx.get::<String>( SOCIAL_META , MODE )?.map_or( most , |own| Mode::parse( &own ) );
	Ok( own.min( most ) )
}

/// What this server is called. `base` is the address the request came by.
pub fn env( app: &App , scope: &Scope , tx: &Tx , base: &str ) -> Result<Env> {
	let config = app.config();
	let locked = tx.get::<String>( SOCIAL_META , DOMAIN )?;
	let origin = match &locked {
		Some( domain ) => origin_of( domain , config.federation.allow_private_targets ),
		None => base.to_string(),
	};
	Ok( Env {
		base: if base.is_empty() { origin.clone() } else { base.to_string() },
		domain: locked.unwrap_or_else( || host_of( base ) ),
		origin,
		mode: mode_of( app , scope , tx )?,
		max_characters: usize::try_from( config.social.max_characters ).unwrap_or( 500 ),
	} )
}

/// Other servers are reached over https. A copy being tested on this machine
/// has no certificate, so there a `.localhost` name goes without.
pub fn origin_of( domain: &str , for_tests: bool ) -> String {
	let name = domain.split( ':' ).next().unwrap_or_default();
	let is_test = for_tests && ( name == "localhost" || name.ends_with( ".localhost" ) );
	format!( "{}://{domain}" , if is_test { "http" } else { "https" } )
}

pub fn read<R>(
	app: &App,
	scope: &Scope,
	base: &str,
	work: impl FnOnce( &Cx ) -> Result<R>,
) -> Result<R> {
	let fx = Effects::default();
	scope.store.read( |tx| work( &Cx { tx , env: &env( app , scope , tx , base )? , fx: &fx } ) )
}

/// Runs a change and, once it is saved, tells whoever is listening.
pub fn write<R>(
	app: &App,
	scope: &Scope,
	base: &str,
	work: impl FnOnce( &Cx ) -> Result<R>,
) -> Result<R> {
	let fx = Effects::default();
	let ( done , federates ) = scope.store.write( |tx| {
		let env = env( app , scope , tx , base )?;
		Ok( ( work( &Cx { tx , env: &env , fx: &fx } )? , env.federates() ) )
	} )?;
	app.social.publish( &scope.id , fx.take() );
	if federates {
		crate::federation::wake();
	}
	Ok( done )
}

/// Where a scope keeps its pictures and videos.
pub fn dirs( scope: &Scope ) -> Dirs {
	Dirs::social( &scope.folder )
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn a_server_is_named_by_its_address() {
		assert_eq!( host_of( "https://A.example:8443/x" ) , "a.example:8443" );
		assert_eq!( origin_of( "a.example" , true ) , "https://a.example" );
		assert_eq!( origin_of( "a.localhost:81" , true ) , "http://a.localhost:81" );
		assert_eq!( origin_of( "a.localhost:81" , false ) , "https://a.localhost:81" );
	}
}
