//! The owner's Federation screen: whether this server talks to others, under
//! which name, and to which.

use macros::{ route , schema };
use serde_json::{ Map , Value , json };

use crate::config::settings::{ self , SettingsInput };
use crate::db::SOCIAL_META;
use crate::errors::{ Result , conflict , invalid , not_found };
use crate::federation::{ sender , servers };
use crate::http::{ Ctx , wire };
use crate::instances::Scope;
use crate::logs::Kind;
use crate::social::{ self , DOMAIN };
use crate::time::Time;

#[schema]
pub struct FederationServer {
	pub domain: String,
	#[field( one_of = [ "none" , "allowed" , "blocked" ] )]
	pub rule: String,
	pub note: String,
	/// The last time something came from it.
	pub last_heard_at: Option<Time>,
	/// The last time something reached it.
	pub last_reached_at: Option<Time>,
	/// Since when nothing has reached it.
	pub failing_since: Option<Time>,
	pub last_error: String,
	/// Messages waiting to go there.
	pub waiting: u64,
}

#[schema]
pub struct FederationState {
	#[field( one_of = [ "off" , "allowlist" , "open" ] )]
	pub mode: String,
	/// The name other servers know this one by. Empty until one is chosen.
	pub domain: String,
	/// The name was used, and cannot be changed any more.
	pub locked: bool,
	/// There is one instance that apps and other servers reach.
	pub has_home: bool,
	pub servers: Vec<FederationServer>,
}

fn home( c: &Ctx ) -> Result<Scope> {
	wire::home( &c.app )?.ok_or_else( || conflict( "no_home_instance" ).into() )
}

/// The domain that was fixed the first time federation was on.
pub fn locked_domain( c: &Ctx ) -> Result<Option<String>> {
	match wire::home( &c.app )? {
		Some( home ) => home.store.read( |tx| tx.get::<String>( SOCIAL_META , DOMAIN ) ),
		None => Ok( None ),
	}
}

fn state( c: &Ctx ) -> Result<FederationState> {
	let config = c.config();
	let Some( home ) = wire::home( &c.app )? else {
		return Ok( FederationState {
			mode: config.federation.mode.clone(),
			domain: config.federation.domain.clone(),
			locked: false,
			has_home: false,
			servers: Vec::new(),
		} );
	};
	home.store.read( |tx| {
		let locked = tx.get::<String>( SOCIAL_META , DOMAIN )?;
		let mut waiting = sender::waiting( tx )?;
		let servers = servers::list( tx )?
			.into_iter()
			.map( |server| FederationServer {
				waiting: waiting.remove( &server.domain ).unwrap_or( 0 ) as u64,
				rule: match server.rule {
					servers::Rule::None => "none",
					servers::Rule::Allowed => "allowed",
					servers::Rule::Blocked => "blocked",
				}
				.to_string(),
				domain: server.domain,
				note: server.note,
				last_heard_at: server.last_heard_at,
				last_reached_at: server.last_reached_at,
				failing_since: server.failing_since,
				last_error: server.last_error,
			} )
			.collect();
		Ok( FederationState {
			// Without a name of its own it talks to nobody, whatever the file says.
			mode: if locked.is_some() { config.federation.mode.clone() } else { "off".into() },
			locked: locked.is_some(),
			domain: locked.unwrap_or_else( || config.federation.domain.clone() ),
			has_home: true,
			servers,
		} )
	} )
}

#[route(
	"GET /api/owner/federation",
	summary = "Whether this server talks to others, and to which",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
)]
fn get_federation( c: &Ctx ) -> Result<FederationState> {
	state( c )
}

#[schema]
pub struct FederationModeIn {
	#[field( one_of = [ "off" , "allowlist" , "open" ] )]
	pub mode: String,
	/// Needed the first time: the name to be known by from then on.
	#[field( omit )]
	pub domain: Option<String>,
	/// The same name again, to say it was meant.
	#[field( omit )]
	pub confirm_domain: Option<String>,
}

#[route(
	"POST /api/owner/federation/mode",
	summary = "Switch federation on or off",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	errors = [ 409 ],
)]
fn set_mode( c: &Ctx , input: FederationModeIn ) -> Result<FederationState> {
	let home = home( c )?;
	let locked = locked_domain( c )?;
	let mut changes = Map::new();
	changes.insert( "federation.mode".into() , json!( input.mode ) );
	let mut to_lock = None;
	if input.mode != "off" {
		let domain = match &locked {
			Some( own ) => own.clone(),
			None => {
				let domain = servers::clean( input.domain.as_deref().unwrap_or_default() )?;
				let name = domain.split( ':' ).next().unwrap_or_default();
				let is_test = c.config().federation.allow_private_targets;
				if !name.contains( '.' ) || ( ( name.ends_with( ".localhost" ) || domain.contains( ':' ) ) && !is_test ) {
					return Err( invalid( "bad_domain" ).into() );
				}
				let confirmed = input.confirm_domain.as_deref().map( servers::clean ).transpose()?;
				if confirmed.as_deref() != Some( domain.as_str() ) {
					return Err( conflict( "confirm_domain" ).into() );
				}
				to_lock = Some( domain.clone() );
				domain
			}
		};
		changes.insert( "federation.domain".into() , json!( domain ) );
	}
	let version = settings::snapshot( &c.app.live )?.version;
	settings::change( &c.app.live , &SettingsInput { changes , version } )?;
	if let Some( domain ) = &to_lock {
		home.store.write( |tx| {
			if tx.has( SOCIAL_META , DOMAIN )? {
				return Err( conflict( "domain_locked" ).into() );
			}
			tx.put( SOCIAL_META , DOMAIN , domain )
		} )?;
	}
	c.audit( Kind::Admin , "federation changed" , json!( { "mode": input.mode , "domain_fixed": to_lock } ) );
	crate::federation::wake();
	state( c )
}

#[schema]
pub struct FederationRuleIn {
	pub domain: String,
	#[field( one_of = [ "none" , "allowed" , "blocked" ] )]
	pub rule: String,
	#[field( omit )]
	pub note: Option<String>,
}

#[route(
	"POST /api/owner/federation/servers",
	summary = "Allow or block a server",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	errors = [ 409 ],
)]
fn set_rule( c: &Ctx , input: FederationRuleIn ) -> Result<FederationState> {
	let home = home( c )?;
	let domain = servers::clean( &input.domain )?;
	let rule = match input.rule.as_str() {
		"allowed" => servers::Rule::Allowed,
		"blocked" => servers::Rule::Blocked,
		_ => servers::Rule::None,
	};
	social::write( &c.app , &home , "" , |cx| {
		let known = servers::get( cx.tx , &domain )?;
		let note = input.note.clone().unwrap_or_else( || known.map( |known| known.note ).unwrap_or_default() );
		servers::decide( cx , &domain , rule , &note ).map( |_| () )
	} )?;
	c.audit( Kind::Admin , "federation server changed" , json!( { "domain": domain , "rule": input.rule } ) );
	state( c )
}

#[schema]
pub struct FederationForgetIn {
	pub domain: String,
}

#[route(
	"POST /api/owner/federation/servers/forget",
	summary = "Take a server off the list",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
	errors = [ 404 , 409 ],
)]
fn forget( c: &Ctx , input: FederationForgetIn ) -> Result<FederationState> {
	let home = home( c )?;
	social::write( &c.app , &home , "" , |cx| {
		if servers::get( cx.tx , &input.domain )?.is_none() {
			return Err( not_found( "no such server" ).into() );
		}
		servers::decide( cx , &input.domain , servers::Rule::None , "" )?;
		servers::forget( cx.tx , &input.domain )
	} )?;
	c.audit( Kind::Admin , "federation server changed" , json!( { "domain": input.domain , "rule": "none" } ) );
	state( c )
}

/// What the Settings screen may not do: only the Federation screen fixes the
/// name, and nothing changes it after.
pub fn check_settings( c: &Ctx , changes: &Map<String , Value> ) -> Result<()> {
	let text = |name: &str| changes.get( name ).and_then( Value::as_str );
	let ( mode , domain ) = ( text( "federation.mode" ) , text( "federation.domain" ) );
	if mode.is_none() && domain.is_none() {
		return Ok( () );
	}
	match locked_domain( c )? {
		Some( own ) if domain.is_some_and( |domain| domain != own ) => Err( conflict( "domain_locked" ).into() ),
		None if mode.is_some_and( |mode| mode != "off" ) => Err( conflict( "use_federation_screen" ).into() ),
		_ => Ok( () ),
	}
}
