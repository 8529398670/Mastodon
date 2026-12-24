//! What the running server does with a request that arrives on the control
//! socket: the same operations `manage` runs on the files, on the databases
//! this process already holds (CLI-19, CLI-20).

use super::Direct;
use crate::app::App;
use crate::control::{ Reply , Request , dispatch };

pub fn answer( app: &App , request: &Request ) -> Reply {
	let route = "the running server".to_string();
	let direct = Direct::new(
		&app.instances,
		&app.layout,
		app.root_key(),
		app.config(),
		&request.scope,
		route,
	);
	dispatch( &direct , request )
}
