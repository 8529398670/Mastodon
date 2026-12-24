//! `server manage ...`: the operator's commands (CLI-6 to CLI-14, CLI-19). A
//! command is written once, against [`backend::Backend`]; a running server
//! answers through the control socket, and with none running the files are
//! opened here (CLI-19). Nothing is printed on stdout but the answer; where it
//! came from goes to stderr (CLI-13).

pub mod archive;
mod args;
pub mod backend;
mod commands;
mod direct;
mod import;
mod logs;
mod paths;
pub mod served;

use std::path::Path;
use std::sync::Arc;

use anyhow::{ Context , bail };

pub use direct::Direct;

use crate::config::{ self , Config , Layout , Location };
use crate::control;
use crate::db::InUse;
use crate::errors::Result;
use backend::Backend;

use args::{ Flag , Flags , switch , value };

/// What a command needs opened first.
#[derive( Clone , Copy , PartialEq , Eq )]
enum Tier {
	/// Reads the config and the files; never opens a database (CLI-7).
	Files,
	/// Needs the server stopped and no database open: restore, rotate-key.
	Stopped,
	/// Works on the accounts: through the socket, or the files.
	Accounts,
}

/// Which instance a command may name with `--instance` (INST-24).
#[derive( Clone , Copy , PartialEq , Eq )]
enum Scoped {
	/// Any: the only one, or the owner's own when none.
	Any,
	/// The owner's own account unless another is named: a portal's key
	/// belongs in control (INST-33).
	Control,
	/// The owner's own account only: ownership and the first admin.
	ControlOnly,
	/// The command reads `--instance` itself (logs, restore-instance).
	Itself,
}

struct Spec {
	name: &'static str,
	flags: &'static [ Flag ],
	tier: Tier,
	scoped: Scoped,
}

const LINK: [ Flag; 2 ] = [ value( "uses" ) , value( "expires" ) ];

const SPECS: &[ Spec ] = &[
	Spec {
		name: "bootstrap-admin",
		flags: &[ value( "name" ) , switch( "force" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::ControlOnly,
	},
	Spec {
		name: "create-login",
		flags: &[ value( "name" ) , value( "role" ) , LINK[ 0 ] , LINK[ 1 ] ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "reissue-login",
		flags: &[ value( "user-id" ) , LINK[ 0 ] , LINK[ 1 ] ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec { name: "list-instances" , flags: &[] , tier: Tier::Accounts , scoped: Scoped::Control },
	Spec {
		name: "set-address",
		flags: &[ value( "address" ) , switch( "clear" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec { name: "list-users" , flags: &[] , tier: Tier::Accounts , scoped: Scoped::Any },
	Spec {
		name: "set-disabled",
		flags: &[ value( "user-id" ) , switch( "enable" ) , value( "disabled" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "revoke-access",
		flags: &[ value( "user-id" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "reset-2fa",
		flags: &[ value( "user-id" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "delete-user",
		flags: &[ value( "user-id" ) , switch( "yes" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "transfer-owner",
		flags: &[ value( "user-id" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::ControlOnly,
	},
	Spec {
		name: "list-keys",
		flags: &[ value( "user-id" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "create-key",
		flags: &[ value( "user-id" ) , value( "name" ) , value( "role" ) , value( "days" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "portal-connect",
		flags: &[ value( "name" ) , value( "days" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Control,
	},
	Spec {
		name: "revoke-key",
		flags: &[ value( "key-id" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "delete-key",
		flags: &[ value( "key-id" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "create-invite",
		flags: &[ value( "user-id" ) , value( "label" ) , value( "uses" ) , value( "days" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "import-posts",
		flags: &[ value( "user-id" ) , value( "from" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "open-posts",
		flags: &[ value( "user-id" ) , switch( "yes" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "backup",
		flags: &[ value( "out" ) , switch( "include-key" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Any,
	},
	Spec {
		name: "restore",
		flags: &[ value( "from" ) , switch( "yes" ) , value( "key-file" ) ],
		tier: Tier::Stopped,
		scoped: Scoped::Any,
	},
	Spec {
		name: "restore-instance",
		flags: &[ value( "from" ) , switch( "yes" ) , value( "key-file" ) ],
		tier: Tier::Accounts,
		scoped: Scoped::Itself,
	},
	Spec {
		name: "rotate-key",
		flags: &[ switch( "yes" ) , value( "new-key-file" ) ],
		tier: Tier::Stopped,
		scoped: Scoped::Any,
	},
	Spec { name: "paths" , flags: &[] , tier: Tier::Files , scoped: Scoped::Any },
	Spec {
		name: "logs",
		flags: &[ value( "day" ) , value( "q" ) , value( "limit" ) ],
		tier: Tier::Files,
		scoped: Scoped::Itself,
	},
];

/// What a command knows about where it runs.
pub struct Env {
	pub location: Location,
	pub layout: Layout,
	pub config: Arc<Config>,
	/// The key, for reading the log's sealed lines.
	pub key: Option<crate::encryption::Key>,
	/// What `--instance` named, for the commands that read it themselves.
	pub instance: Option<String>,
}

/// `server manage <command> [flags]`.
pub fn run( args: &[ String ] ) -> Result<()> {
	let ( instance , args ) = take_instance( args )?;
	let Some( ( name , rest ) ) = args.split_first() else {
		bail!( "{}" , usage() );
	};
	if matches!( name.as_str() , "help" | "-h" | "--help" ) {
		println!( "{}" , usage() );
		return Ok( () );
	}
	let Some( spec ) = SPECS.iter().find( |spec| spec.name == name ) else {
		bail!( "unknown command `{name}`\n{}" , usage() );
	};
	let flags = args::parse( spec.name , rest , spec.flags )?;
	if spec.scoped != Scoped::Itself
		&& let Some( instance ) = instance.as_deref()
	{
		if spec.scoped == Scoped::ControlOnly && instance != crate::instances::CONTROL {
			bail!(
				"{} acts on the owner's own account only: use --instance c or leave it out",
				spec.name
			);
		}
		if !valid_scope( instance ) {
			bail!( "--instance must be an instance id, or c for the owner's own account" );
		}
	}
	let named = match ( spec.scoped , instance.as_deref() ) {
		( Scoped::ControlOnly , _ ) => crate::instances::CONTROL.to_string(),
		( Scoped::Control , None ) => crate::instances::CONTROL.to_string(),
		( _ , scope ) => scope.unwrap_or_default().to_string(),
	};
	match spec.tier {
		Tier::Files => {
			let env = basics( instance.clone() )?;
			match spec.name {
				"logs" => logs::run( &env , &flags ),
				_ => paths::run( &env ),
			}
		}
		Tier::Stopped => {
			let env = basics( instance.clone() )?;
			match spec.name {
				"restore" => commands::restore( &env , &flags ),
				_ => commands::rotate_key( &env , &flags ),
			}
		}
		Tier::Accounts => accounts( spec , &flags , &named , instance.as_deref() ),
	}
}

fn valid_scope( text: &str ) -> bool {
	text == crate::instances::CONTROL || crate::instances::is_iid( text )
}

fn usage() -> String {
	let slug = config::slug();
	let mut text = format!( "usage: {slug} manage [--instance <id|c>] <command> [flags]\ncommands:" );
	for spec in SPECS.iter() {
		let flags: Vec<String> = spec.flags.iter().map( |flag| format!( "--{}" , flag.name ) ).collect();
		text.push_str( &format!( "\n  {:<16} {}" , spec.name , flags.join( " " ) ) );
	}
	text
}

/// Takes `--instance` out wherever it stands: the other flags are read
/// without it (INST-24). Also `-instance` and `--instance=<id>`.
fn take_instance( args: &[ String ] ) -> Result<( Option<String> , Vec<String> )> {
	let mut found = None;
	let mut rest = Vec::new();
	let mut index = 0;
	while index < args.len() {
		let arg = &args[ index ];
		index += 1;
		let name = arg.strip_prefix( "--" ).or_else( || arg.strip_prefix( '-' ) );
		match name {
			Some( "instance" ) => {
				let Some( next ) = args.get( index ) else { bail!( "option `{arg}` needs a value" ) };
				index += 1;
				found = Some( next.clone() );
			}
			Some( other ) if other.starts_with( "instance=" ) => {
				found = Some( other[ "instance=".len().. ].to_string() );
			}
			_ => rest.push( arg.clone() ),
		}
	}
	if found.as_deref().is_some_and( str::is_empty ) {
		bail!( "--instance needs an instance id, or c for the owner's own account" );
	}
	Ok( ( found , rest ) )
}

/// Reads the config and settles the layout, without creating or opening
/// anything (CLI-7). The key is read only if a file for it exists.
fn basics( instance: Option<String> ) -> Result<Env> {
	let location = config::layout::locate();
	if !location.exists {
		bail!(
			"{} does not exist: run the server once, or `{} config init`, to make it",
			location.config_file.display(),
			config::slug()
		);
	}
	let text = std::fs::read_to_string( &location.config_file )
		.with_context( || format!( "reading {}" , location.config_file.display() ) )?;
	let decoded = config::decode( &text ).map_err( |problems| {
		anyhow::anyhow!(
			"{} is not valid:\n  {}",
			location.config_file.display(),
			problems.join( "\n  " )
		)
	} )?;
	let layout = Layout::resolve( &location , &decoded.config );
	let key = config::secret::read( &location.secret_file ).ok();
	Ok( Env {
		location,
		layout,
		config: Arc::new( decoded.config ),
		key,
		instance,
	} )
}

/// A command on the accounts: the running server if one answers, else the
/// files (CLI-19).
fn accounts( spec: &Spec , flags: &Flags , named: &str , instance: Option<&str> ) -> Result<()> {
	let env = basics( instance.map( str::to_string ) )?;
	let socket = env.layout.control_socket();
	if let Some( client ) = control::dial( &socket , named ) {
		eprintln!( "[manage] {}" , client.route() );
		return commands::run( spec.name , flags , &client , &env );
	}
	let started = config::start( archive::finish_rotation )?;
	let opened = direct::Opened::open( started.layout , started.key , started.live.current() )
		.map_err( |err| in_use_advice( err , &env , &socket ) )?;
	let backend = opened.backend( named );
	eprintln!( "[manage] {}" , backend.route() );
	let result = commands::run( spec.name , flags , &backend , &env );
	opened.registry.close();
	result
}

/// What to do when the files are held by a process that is not answering on
/// the socket (CLI-19).
fn in_use_advice( err: anyhow::Error , env: &Env , socket: &Path ) -> anyhow::Error {
	if err.downcast_ref::<InUse>().is_none() {
		return err;
	}
	if !control::SUPPORTED {
		return anyhow::anyhow!(
			"the server is running and this platform has no control socket: stop the server, then run this again"
		);
	}
	if env.config.server.control_socket {
		anyhow::anyhow!(
			"the database is open in another process that does not answer on {}: it was started with server.control_socket false, or it is another container. Stop it, or use the same container, then run this again",
			socket.display()
		)
	} else {
		anyhow::anyhow!(
			"the server is running and server.control_socket is false: stop the server, then run this again"
		)
	}
}

/// `, instance <id>` for the stderr line, or nothing.
pub fn scope_note( named: &str ) -> String {
	match named {
		"" => String::new(),
		crate::instances::CONTROL => ", owner's own account".to_string(),
		iid => format!( ", instance {iid}" ),
	}
}

#[cfg( test )]
mod tests {
	use super::take_instance;

	#[test]
	fn the_instance_is_named_before_or_after_the_command() {
		for line in [
			"--instance c list-users --json",
			"list-users --instance c --json",
			"list-users --json --instance=c",
			"-instance c list-users --json",
		] {
			let args: Vec<String> = line.split( ' ' ).map( str::to_string ).collect();
			let ( instance , rest ) = take_instance( &args ).unwrap();
			assert_eq!( instance.as_deref() , Some( "c" ) , "{line}" );
			assert_eq!( rest , [ "list-users" , "--json" ] , "{line}" );
		}
		assert!( take_instance( &[ "--instance".to_string() ] ).is_err() );
		assert!( take_instance( &[ "--instance=".to_string() ] ).is_err() );
	}
}
