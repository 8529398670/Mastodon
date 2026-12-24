//! The reference files say what the routes say.

use std::path::Path;

use serde_json::Value;

use crate::apidoc::{ RouteDoc , api_json , api_md , encode , manifest_json , mcp_md };
use crate::http::Routes;

/// Every reference file as it should be, by name.
fn reference() -> Vec<( &'static str , String )> {
	let routes: Vec<&RouteDoc> = Routes::declared().into_iter().map( |route| &route.doc ).collect();
	let ( api , mut problems ) = api_json( &routes );
	let ( mcp , more ) = manifest_json( &routes );
	problems.extend( more );
	assert!( problems.is_empty() , "{}" , problems.join( "\n" ) );
	let mut files: Vec<( &str , String )> = Vec::new();
	let mut tools: Option<&Value> = None;
	tools = tools.or( Some( &mcp ) );
	files.push( ( "api.json" , encode( &api ) ) );
	files.push( ( "api.md" , api_md( &api , tools ) ) );
	files.push( ( "mcp.json" , encode( &mcp ) ) );
	files.push( ( "mcp.md" , mcp_md( &api , &mcp ) ) );
	files
}

#[test]
fn the_reference_files_are_current() {
	let folder = Path::new( env!( "CARGO_MANIFEST_DIR" ) ).join( "config" );
	for ( name , wanted ) in reference() {
		let stored = std::fs::read_to_string( folder.join( name ) ).unwrap_or_default();
		let line = stored.lines().zip( wanted.lines() ).position( |( a , b )| a != b );
		assert!(
			stored == wanted,
			"config/{name} is out of date (line {}): run scripts/api_docs.sh",
			line.unwrap_or( 0 ) + 1
		);
	}
}

/// `scripts/api_docs.sh` runs this one.
#[test]
#[ignore = "writes to config/"]
fn write_the_reference_files() {
	let folder = Path::new( env!( "CARGO_MANIFEST_DIR" ) ).join( "config" );
	for ( name , text ) in reference() {
		std::fs::write( folder.join( name ) , text ).unwrap();
	}
}
