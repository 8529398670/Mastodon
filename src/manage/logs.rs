//! `manage logs`: reads the activity log from its files (CLI-7), whether or
//! not a server runs. Nothing is opened but the log's own folder.

use anyhow::bail;

use super::Env;
use super::args::Flags;
use crate::encryption::Key;
use crate::errors::Result;
use crate::instances::is_iid;
use crate::logs::{ IpNames , LogSettings , Logs , Query , valid_day };

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1000;

/// Which log: the one instance folder there is, else the owner's own.
fn folder_of( env: &Env , instance: Option<&str> ) -> Result<( std::path::PathBuf , Option<String> )> {
	let own = || ( env.layout.logs_dir() , None );
	match instance {
		Some( crate::instances::CONTROL ) => Ok( own() ),
		Some( iid ) if is_iid( iid ) => {
			let folder = env.layout.app_dir.join( "instances" ).join( iid );
			if !folder.is_dir() {
				bail!( "no instance {iid} in {}" , env.layout.app_dir.display() );
			}
			Ok( ( folder.join( "logs" ) , Some( iid.to_string() ) ) )
		}
		Some( _ ) => bail!( "--instance must be an instance id, or c for the owner's own account" ),
		None => {
			let mut found: Vec<String> = std::fs::read_dir( env.layout.app_dir.join( "instances" ) )
				.into_iter()
				.flatten()
				.flatten()
				.filter( |entry| entry.path().is_dir() )
				.filter_map( |entry| entry.file_name().into_string().ok() )
				.filter( |name| is_iid( name ) )
				.collect();
			found.sort();
			match found.as_slice() {
				[] => Ok( own() ),
				[ only ] => Ok( (
					env.layout.app_dir.join( "instances" ).join( only ).join( "logs" ),
					Some( only.clone() ),
				) ),
				several => bail!(
					"this server has {} instances ({}): name one with --instance <id>, or --instance c for the owner's own log",
					several.len(),
					several.join( ", " )
				),
			}
		}
	}
}

pub fn run( env: &Env , flags: &Flags ) -> Result<()> {
	let ( dir , iid ) = folder_of( env , env.instance.as_deref() )?;
	let limit = match flags.number( "limit" )? {
		None => DEFAULT_LIMIT,
		Some( limit ) if ( 1..=MAX_LIMIT as i64 ).contains( &limit ) => limit as usize,
		Some( _ ) => bail!( "--limit must be 1 to {MAX_LIMIT}" ),
	};
	if let Some( day ) = flags.text( "day" )
		&& !valid_day( day )
	{
		bail!( "--day must be a date like 2026-01-31" );
	}
	let key = match &env.key {
		Some( key ) => key.clone(),
		None => {
			eprintln!(
				"[manage] secret.key cannot be read: sealed log lines will show as unreadable"
			);
			Key::parse( &"0".repeat( 64 ) ).map_err( |_| anyhow::anyhow!( "no log key" ) )?
		}
	};
	let root = match &iid {
		Some( iid ) => key.instance_root( iid ),
		None => key,
	};
	let settings = LogSettings {
		dir,
		key: root.subkey( "logs" ),
		encrypt: env.config.server.encrypt_at_rest,
		max_file_bytes: u64::MAX / 2,
	};
	let logs = Logs::open( settings , || {} )?;
	let query = Query::parse( flags.text( "q" ).unwrap_or( "" ) );
	let names = IpNames::default();
	let Some( day ) = flags.text( "day" ) else {
		let list = logs.days( &query , &names ).map_err( |err| anyhow::anyhow!( "{err}" ) )?;
		if list.days.is_empty() {
			println!( "no log days" );
		}
		for row in &list.days {
			let found = row.matches.map_or( String::new() , |count| format!( "  {count} match" ) );
			println!(
				"{}  {:>7} entries  {:>5} errors  {:>9} bytes{found}",
				row.date , row.entries , row.errors , row.bytes
			);
		}
		return Ok( () );
	};
	let page =
		logs.read_day( day , &query , &names , None , limit ).map_err( |err| anyhow::anyhow!( "{err}" ) )?;
	for record in &page.entries {
		println!( "{}" , serde_json::to_string( record )? );
	}
	if page.next.is_some() {
		eprintln!( "[manage] more entries: raise --limit (up to {MAX_LIMIT}) or narrow with --q" );
	}
	Ok( () )
}
