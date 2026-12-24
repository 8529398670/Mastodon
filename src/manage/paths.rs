//! `manage paths`: where everything lives, read from the config alone (CLI-7).

use super::Env;
use crate::config::{ self , IN_CONTAINER };
use crate::errors::Result;
use crate::instances::is_iid;

fn row( name: &str , value: impl std::fmt::Display ) {
	println!( "{name:<13} {value}" );
}

pub fn run( env: &Env ) -> Result<()> {
	let layout = &env.layout;
	let instances = std::fs::read_dir( layout.app_dir.join( "instances" ) )
		.into_iter()
		.flatten()
		.flatten()
		.filter( |entry| entry.path().is_dir() )
		.filter( |entry| entry.file_name().to_str().is_some_and( is_iid ) )
		.count();
	row( "config" , layout.config_file.display() );
	row( "secret" , layout.secret_file.display() );
	row( "project dir" , layout.project_dir.display() );
	row( "url" , crate::config::layout::server_address( &env.config ).url );
	row( "app dir" , layout.app_dir.display() );
	row( "database" , layout.control_database().display() );
	if let Some( iid ) = env.instance.as_deref().filter( |iid| is_iid( iid ) ) {
		let folder = layout.app_dir.join( "instances" ).join( iid );
		row( "instance" , iid );
		row( "  database" , folder.join( "app.db" ).display() );
		row( "  storage" , folder.join( "storage" ).display() );
		row( "  logs" , folder.join( "logs" ).display() );
	}
	row( "instances" , format!( "{instances} in {}" , layout.app_dir.join( "instances" ).display() ) );
	row( "storage" , layout.storage_dir().display() );
	row( "logs" , layout.logs_dir().display() );
	row( "backups" , layout.backups_dir().display() );
	row( "static" , layout.static_dir.display() );
	row( "language" , layout.language_file.display() );
	row( "control" , layout.control_socket().display() );
	println!();
	println!( "Back up with: {} manage backup" , config::slug() );
	if IN_CONTAINER {
		println!(
			"Inside the container these are the container's paths; docker/backup.sh copies a backup to the host."
		);
	} else {
		println!(
			"secret.key is not in the app dir: a backup made without --include-key needs it kept apart."
		);
	}
	Ok( () )
}
