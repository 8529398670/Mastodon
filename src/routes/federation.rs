//! The owner's Federation screen: whether this server talks to others, under
//! which name, and to which.

use macros::{ route , schema };
use serde_json::{ Map , Value , json };

use crate::app::App;
use crate::config::settings::{ self , SettingsInput };
use crate::db::SOCIAL_META;
use crate::errors::{ Result , conflict , invalid , not_found };
use crate::federation::{ sender , servers };
use crate::http::{ Ctx , wire };
use crate::instances::{ self , Scope };
use crate::logs::Kind;
use crate::models::social::Mode;
use crate::social::{ self , DOMAIN , MODE };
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
pub struct FederationInstance {
	pub iid: String,
	pub name: String,
	/// Its own address, or empty for the one at every other address.
	pub address: String,
}

#[schema]
pub struct FederationState {
	#[field( one_of = [ "off" , "allowlist" , "open" ] )]
	pub mode: String,
	/// The name other servers know this one by. Empty until one is chosen.
	pub domain: String,
	/// The name was used, and cannot be changed any more.
	pub locked: bool,
	/// There is an instance that other servers could reach.
	pub has_home: bool,
	/// The instance all of this is about, or empty.
	pub instance: String,
	/// The ones that can be chosen. Empty inside an instance.
	pub instances: Vec<FederationInstance>,
	pub servers: Vec<FederationServer>,
}

/// The instances that other servers could reach, the oldest first.
fn reachable( app: &App ) -> Vec<instances::Instance> {
	app.instances
		.active()
		.into_iter()
		.filter( |row| !row.address.is_empty() || social::is_home( app , &row.iid ) )
		.collect()
}

/// The instance a request is about. Inside an instance it is that one. In
/// control it is the one asked for, else the home instance, else the first.
fn chosen( c: &Ctx , asked: Option<&str> ) -> Result<Option<Scope>> {
	let rows = reachable( &c.app );
	let own = c.scope()?;
	let row = if !own.is_control() {
		rows.iter().find( |row| row.iid == own.id )
	} else if let Some( asked ) = asked {
		Some( rows.iter().find( |row| row.iid == asked ).ok_or_else( || not_found( "instance not found" ) )? )
	} else {
		rows.iter().find( |row| social::is_home( &c.app , &row.iid ) ).or( rows.first() )
	};
	row.map_or( Ok( None ) , |row| c.app.instances.enter( &row.iid ) )
}

fn required( c: &Ctx , asked: Option<&str> ) -> Result<Scope> {
	chosen( c , asked )?.ok_or_else( || conflict( "no_home_instance" ).into() )
}

/// The home instance's name, if it was fixed.
fn locked_domain( c: &Ctx ) -> Result<Option<String>> {
	wire::home( &c.app )?.map_or( Ok( None ) , |home| social::locked_name( &home ) )
}

/// The name to offer an instance that has none yet.
fn suggested( c: &Ctx , scope: &Scope ) -> Result<String> {
	if !scope.instance.address.is_empty() {
		return Ok( scope.instance.address.clone() );
	}
	let name = c.config().federation.domain.clone();
	Ok( if social::is_name_of_another( &c.app.instances , &scope.id , &name )? { String::new() } else { name } )
}

fn state( c: &Ctx , scope: Option<&Scope> ) -> Result<FederationState> {
	let Some( scope ) = scope else {
		return Ok( FederationState {
			mode: "off".into(),
			domain: String::new(),
			locked: false,
			has_home: false,
			instance: String::new(),
			instances: Vec::new(),
			servers: Vec::new(),
		} );
	};
	let instances = if c.in_control() {
		reachable( &c.app )
			.into_iter()
			.map( |row| FederationInstance { iid: row.iid , name: row.name , address: row.address } )
			.collect()
	} else {
		Vec::new()
	};
	let suggested = suggested( c , scope )?;
	scope.store.read( |tx| {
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
			mode: social::mode_of( &c.app , scope , tx )?.as_str().to_string(),
			locked: locked.is_some(),
			domain: locked.unwrap_or( suggested ),
			has_home: true,
			instance: scope.id.clone(),
			instances,
			servers,
		} )
	} )
}

#[schema]
pub struct FederationIn {
	/// Which instance, when there are several.
	#[field( query )]
	pub instance: Option<String>,
}

#[route(
	"GET /api/owner/federation",
	summary = "Whether this server talks to others, and to which",
	tag = "Owner",
	access = SESSION_ONLY,
	role = OWNER,
)]
fn get_federation( c: &Ctx , input: FederationIn ) -> Result<FederationState> {
	state( c , chosen( c , input.instance.as_deref() )?.as_ref() )
}

/// Writes down whom each other instance talks to, so that a change to what the
/// settings allow is not one for them. Answers the most any of them does.
fn settle_others( c: &Ctx , iid: &str ) -> Result<Mode> {
	let mut most = Mode::Off;
	for row in c.app.instances.active().iter().filter( |row| row.iid != iid ) {
		let Some( scope ) = c.app.instances.enter( &row.iid )? else { continue };
		let ( is_known , mode ) =
			scope.store.read( |tx| Ok( ( tx.has( SOCIAL_META , DOMAIN )? , social::mode_of( &c.app , &scope , tx )? ) ) )?;
		if is_known {
			scope.store.write( |tx| tx.put( SOCIAL_META , MODE , &mode.as_str() ) )?;
			most = most.max( mode );
		}
	}
	Ok( most )
}

#[schema]
pub struct FederationModeIn {
	/// Which instance, when there are several.
	#[field( omit )]
	pub instance: Option<String>,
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
	let scope = required( c , input.instance.as_deref() )?;
	let wanted = Mode::parse( &input.mode );
	let locked = social::locked_name( &scope )?;
	let mut to_lock = None;
	if wanted != Mode::Off && locked.is_none() {
		let domain = servers::clean( input.domain.as_deref().unwrap_or_default() )?;
		let name = domain.split( ':' ).next().unwrap_or_default();
		let is_test = c.config().federation.allow_private_targets;
		if !name.contains( '.' ) || ( ( name.ends_with( ".localhost" ) || domain.contains( ':' ) ) && !is_test ) {
			return Err( invalid( "bad_domain" ).into() );
		}
		// It has to be where other servers find this instance.
		let own = &scope.instance.address;
		if social::is_name_of_another( &c.app.instances , &scope.id , &domain )?
			|| ( *own != domain && !social::is_home( &c.app , &scope.id ) )
		{
			return Err( conflict( "not_its_address" ).into() );
		}
		let confirmed = input.confirm_domain.as_deref().map( servers::clean ).transpose()?;
		if confirmed.as_deref() != Some( domain.as_str() ) {
			return Err( conflict( "confirm_domain" ).into() );
		}
		to_lock = Some( domain );
	}
	let most = settle_others( c , &scope.id )?.max( wanted );
	let mut changes = Map::new();
	changes.insert( "federation.mode".into() , json!( most.as_str() ) );
	if let Some( domain ) = locked.as_ref().or( to_lock.as_ref() )
		&& ( social::is_home( &c.app , &scope.id ) || c.config().federation.domain.is_empty() )
	{
		changes.insert( "federation.domain".into() , json!( domain ) );
	}
	let version = settings::snapshot( &c.app.live )?.version;
	settings::change( &c.app.live , &SettingsInput { changes , version } )?;
	scope.store.write( |tx| {
		if let Some( domain ) = &to_lock {
			if tx.has( SOCIAL_META , DOMAIN )? {
				return Err( conflict( "domain_locked" ).into() );
			}
			tx.put( SOCIAL_META , DOMAIN , domain )?;
		}
		tx.put( SOCIAL_META , MODE , &wanted.as_str() )
	} )?;
	c.audit( Kind::Admin , "federation changed" , json!( { "instance": scope.id , "mode": input.mode , "domain_fixed": to_lock } ) );
	crate::federation::wake();
	state( c , Some( &scope ) )
}

#[schema]
pub struct FederationRuleIn {
	/// Which instance, when there are several.
	#[field( omit )]
	pub instance: Option<String>,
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
	let scope = required( c , input.instance.as_deref() )?;
	let domain = servers::clean( &input.domain )?;
	let rule = match input.rule.as_str() {
		"allowed" => servers::Rule::Allowed,
		"blocked" => servers::Rule::Blocked,
		_ => servers::Rule::None,
	};
	social::write( &c.app , &scope , "" , |cx| {
		let known = servers::get( cx.tx , &domain )?;
		let note = input.note.clone().unwrap_or_else( || known.map( |known| known.note ).unwrap_or_default() );
		servers::decide( cx , &domain , rule , &note ).map( |_| () )
	} )?;
	c.audit( Kind::Admin , "federation server changed" , json!( { "instance": scope.id , "domain": domain , "rule": input.rule } ) );
	state( c , Some( &scope ) )
}

#[schema]
pub struct FederationForgetIn {
	/// Which instance, when there are several.
	#[field( omit )]
	pub instance: Option<String>,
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
	let scope = required( c , input.instance.as_deref() )?;
	social::write( &c.app , &scope , "" , |cx| {
		if servers::get( cx.tx , &input.domain )?.is_none() {
			return Err( not_found( "no such server" ).into() );
		}
		servers::decide( cx , &input.domain , servers::Rule::None , "" )?;
		servers::forget( cx.tx , &input.domain )
	} )?;
	c.audit( Kind::Admin , "federation server changed" , json!( { "instance": scope.id , "domain": input.domain , "rule": "none" } ) );
	state( c , Some( &scope ) )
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
