//! `config/mcp.json`: the tools `POST /mcp` offers, made from the routes that
//! name one (MCP-17), and the same list as typed values for the MCP server.

use std::collections::BTreeSet;

use serde_json::{ Value , json };

use super::document::{ BULK_MAX_ITEMS , Role , RouteDoc , arguments_schema , bulk_schema };
use super::schema::Builder;

// Used by the reference file generator, which only contract_tests.rs runs.
#[cfg_attr( not( test ) , allow( dead_code ) )]
const ABOUT: &str = "Every tool POST /mcp offers. Written by scripts/api_docs.sh from the \
    registered tools; do not edit by hand. A key sees the tools its role allows (adminOnly ones \
    need an admin key), and a tool whose feature is switched off answers like one that does not \
    exist. route is the HTTP route the tool stands for, with the same rules; http_only are the \
    routes a key may call that have no tool, and why.";
#[cfg_attr( not( test ) , allow( dead_code ) )]
const ENDPOINT: &str = "/mcp";
#[cfg_attr( not( test ) , allow( dead_code ) )]
const TRANSPORT: &str = "Streamable HTTP, stateless: one JSON-RPC message per POST, a JSON reply";
#[cfg_attr( not( test ) , allow( dead_code ) )]
const AUTH: &str = "Authorization: Bearer <API key>";
/// MCP-2.
pub const PROTOCOL_VERSIONS: [ &str; 3 ] = [ "2025-11-25" , "2025-06-18" , "2025-03-26" ];

const ADMIN_SUFFIX: &str = " (admin)";
const BULK_TITLE: &str = ", for many at once";

/// One MCP tool: a route, or a route's bulk twin.
#[derive( Debug , Clone , PartialEq )]
pub struct Tool {
	pub name: String,
	pub title: String,
	pub description: String,
	/// JSON Schema of the arguments, with no `$ref` left and no `csrf_token`.
	pub input_schema: Value,
	pub annotations: Annotations,
	/// Hidden from keys that are not admins (MCP-7).
	pub admin_only: bool,
	/// The optional part of the template the route belongs to. A tool whose
	/// feature is off answers as if it did not exist.
	pub feature: Option<&'static str>,
	/// The route it runs: `POST /api/files/{file_id}/delete`.
	pub route: String,
	pub is_bulk: bool,
}

#[derive( Debug , Clone , PartialEq )]
pub struct Annotations {
	pub title: String,
	pub read_only: bool,
	pub destructive: bool,
}

/// A route a key may call that has no tool, and why.
#[derive( Debug , Clone , PartialEq )]
pub struct HttpOnly {
	pub route: String,
	pub reason: String,
}

/// The tools, and the routes with none.
#[derive( Debug , Clone , PartialEq )]
pub struct Manifest {
	pub tools: Vec<Tool>,
	pub http_only: Vec<HttpOnly>,
}

impl Tool {
	/// The tool as `tools/list` and `config/mcp.json` write it.
	pub fn to_json( &self ) -> Value {
		json!( {
			"adminOnly": self.admin_only,
			"annotations": {
				"destructiveHint": self.annotations.destructive,
				"openWorldHint": false,
				"readOnlyHint": self.annotations.read_only,
				"title": self.annotations.title,
			},
			"description": self.description,
			"inputSchema": self.input_schema,
			"name": self.name,
			"route": self.route,
			"title": self.title,
		} )
	}
}

impl Manifest {
	pub fn tool( &self , name: &str ) -> Option<&Tool> {
		self.tools.iter().find( |tool| tool.name == name )
	}

	// Used by the reference file generator, which only contract_tests.rs runs.
	#[cfg_attr( not( test ) , allow( dead_code ) )]
	/// `config/mcp.json`.
	pub fn to_json( &self ) -> Value {
		let http_only: Vec<_> = self
			.http_only
			.iter()
			.map( |entry| json!( { "reason": entry.reason , "route": entry.route } ) )
			.collect();
		json!( {
			"auth": AUTH,
			"description": ABOUT,
			"endpoint": ENDPOINT,
			"http_only": http_only,
			"protocolVersions": PROTOCOL_VERSIONS,
			"tools": self.tools.iter().map( Tool::to_json ).collect::<Vec<_>>(),
			"transport": TRANSPORT,
		} )
	}
}

/// The manifest of these routes, and what is wrong with their declarations.
/// Tools and `http_only` are sorted, by name and by route.
pub fn manifest( routes: &[ &RouteDoc ] ) -> ( Manifest , Vec<String> ) {
	let mut builder = Builder::default();
	let mut tools = Vec::new();
	let mut http_only = Vec::new();
	let mut problems = Vec::new();
	for route in routes {
		let op = &route.op;
		if let Some( reason ) = op.mcp_http {
			http_only.push( HttpOnly { route: op.address() , reason: reason.to_string() } );
		}
		let Some( name ) = op.mcp else { continue };
		if op.mcp_http.is_some() {
			problems.push( format!( "{}: has both mcp and mcp_http" , op.address() ) );
		}
		let fields = ( route.fields )( &mut builder );
		let admin_only = op.admin_only || op.role.is_some_and( |role| role != Role::Owner );
		let title = match op.mcp_title {
			Some( title ) => title.to_string(),
			None if admin_only => format!( "{}{ADMIN_SUFFIX}" , op.summary ),
			None => op.summary.to_string(),
		};
		let read_only = op.reads() || op.read_only;
		let mut description = op.mcp_description.unwrap_or( op.description ).to_string();
		if let Some( note ) = op.mcp_note {
			description = format!( "{description} {note}" );
		}
		let single = Tool {
			name: name.to_string(),
			annotations: Annotations {
				title: title.clone(),
				read_only,
				destructive: op.destructive,
			},
			title,
			description,
			input_schema: builder.resolve( &arguments_schema( fields.clone() ) ),
			admin_only,
			feature: op.feature,
			route: op.address(),
			is_bulk: false,
		};
		if let Some( path ) = op.bulk_twin() {
			let title = bulk_title( &single.title );
			tools.push( Tool {
				name: format!( "{name}_bulk" ),
				annotations: Annotations { title: title.clone() , ..single.annotations.clone() },
				title,
				description: format!(
					"Runs {name} once per item: items holds each call's arguments, shared the \
                     arguments they have in common (an item's own win). In order; one failing \
                     does not stop the rest, and the reply says how each went. At most \
                     {BULK_MAX_ITEMS} items."
				),
				input_schema: builder.resolve( &bulk_schema( fields ) ),
				route: format!( "{} {path}" , op.method ),
				is_bulk: true,
				..single.clone()
			} );
		}
		tools.push( single );
	}
	tools.sort_by( |a , b| a.name.cmp( &b.name ) );
	http_only.sort_by( |a , b| a.route.cmp( &b.route ) );
	let mut seen = BTreeSet::new();
	for tool in &tools {
		if !seen.insert( &tool.name ) {
			problems.push( format!( "{}: tool name {} is used twice" , tool.route , tool.name ) );
		}
	}
	( Manifest { tools , http_only } , problems )
}

// Used by the reference file generator, which only contract_tests.rs runs.
#[cfg_attr( not( test ) , allow( dead_code ) )]
/// `config/mcp.json` for these routes.
pub fn manifest_json( routes: &[ &RouteDoc ] ) -> ( Value , Vec<String> ) {
	let ( manifest , problems ) = manifest( routes );
	( manifest.to_json() , problems )
}

/// What `initialize` tells the model before any tool (MCP-18). `base_url` is
/// the address the request reached; `api_doc` is whether `GET /api/api.md`
/// exists (feature openapi).
pub fn instructions( base_url: &str , api_doc: bool ) -> String {
	let base = base_url.trim_end_matches( '/' );
	let mut text = format!(
		"These tools are this app's HTTP API, one route each, run with your key's role. For \
         bulk work (many calls), large data, or a route with no tool, call mint_api_key: it \
         returns a short-lived API key (one hour unless you ask for up to 24) and this server's \
         base_url. Use it from a shell, script or VM with the header Authorization: Bearer \
         <credential> against {base}/api/..."
	);
	if api_doc {
		text.push_str( &format!(
			". The API reference, as Markdown, is at {base}/api/api.md (send the same header)"
		) );
	}
	text.push_str( &format!(
		". When the job is done, POST {{}} to {base}/api/keys/self/revoke with that key to \
         revoke it."
	) );
	text
}

/// "Delete a file (admin)" becomes "Delete a file, for many at once (admin)".
fn bulk_title( title: &str ) -> String {
	match title.strip_suffix( ADMIN_SUFFIX ) {
		Some( plain ) => format!( "{plain}{BULK_TITLE}{ADMIN_SUFFIX}" ),
		None => format!( "{title}{BULK_TITLE}" ),
	}
}

#[cfg( test )]
mod tests {
	use macros::schema;

	use super::*;
	use crate::apidoc::{ ApiType , Input , Op };

	#[schema]
	struct FileId {
		/// The file's id.
		#[field( path = "file_id" , minimum = 1 )]
		file_id: u64,
	}

	#[schema]
	struct Rename {
		#[field( path = "file_id" , minimum = 1 )]
		file_id: u64,
		/// The new name.
		#[field( min_length = 1 , max_length = 80 )]
		name: String,
	}

	#[schema]
	struct Listing {
		/// How many to return.
		#[field( query , minimum = 1 , maximum = 100 , default = 20 )]
		limit: u32,
	}

	#[schema]
	struct Nothing {}

	fn doc<T: ApiType + 'static>( op: Op ) -> RouteDoc {
		RouteDoc { op , input: || Input::of::<T>() , fields: |b| T::fields( b ) , reply: None }
	}

	fn samples() -> Vec<RouteDoc> {
		vec![
			doc::<Listing>( Op {
				method: "GET",
				path: "/api/files",
				summary: "List files",
				description: "Your files.",
				mcp: Some( "files_list" ),
				..Op::NEW
			} ),
			doc::<Rename>( Op {
				method: "POST",
				path: "/api/files/{file_id}/rename",
				summary: "Rename a file",
				description: "Change a file's name.",
				mcp: Some( "files_rename" ),
				feature: Some( "files" ),
				bulk: true,
				..Op::NEW
			} ),
			doc::<FileId>( Op {
				method: "POST",
				path: "/api/admin/files/{file_id}/purge",
				summary: "Purge a file",
				description: "Remove it for good.",
				role: Some( Role::Admin ),
				mcp: Some( "admin_purge_file" ),
				mcp_description: Some( "Purge, for an agent." ),
				destructive: true,
				bulk: true,
				..Op::NEW
			} ),
			doc::<Nothing>( Op {
				method: "POST",
				path: "/api/logout",
				summary: "Sign out",
				mcp_http: Some( "A key has no session to end." ),
				..Op::NEW
			} ),
		]
	}

	fn built() -> ( Manifest , Vec<String> ) {
		let docs = samples();
		let routes: Vec<_> = docs.iter().collect();
		manifest( &routes )
	}

	#[test]
	fn tools_are_sorted_with_bulk_twins() {
		let ( manifest , problems ) = built();
		assert!( problems.is_empty() , "{problems:?}" );
		let names: Vec<_> = manifest.tools.iter().map( |tool| tool.name.as_str() ).collect();
		assert_eq!(
			names,
			[
				"admin_purge_file",
				"admin_purge_file_bulk",
				"files_list",
				"files_rename",
				"files_rename_bulk",
			]
		);
		let twin = manifest.tool( "files_rename_bulk" ).unwrap();
		assert_eq!( twin.route , "POST /api/bulk/files/rename" );
		assert!( twin.is_bulk );
		assert_eq!( twin.feature , Some( "files" ) );
	}

	#[test]
	fn admin_tools_get_the_suffix_and_hints() {
		let ( manifest , _ ) = built();
		let purge = manifest.tool( "admin_purge_file" ).unwrap();
		assert_eq!( purge.title , "Purge a file (admin)" );
		assert_eq!( purge.description , "Purge, for an agent." );
		assert!( purge.admin_only && purge.annotations.destructive && !purge.annotations.read_only );
		let twin = manifest.tool( "admin_purge_file_bulk" ).unwrap();
		assert_eq!( twin.title , "Purge a file, for many at once (admin)" );
		assert_eq!( twin.annotations.title , twin.title );
		assert!( twin.annotations.destructive );
		let rename = manifest.tool( "files_rename" ).unwrap();
		assert_eq!( ( rename.title.as_str() , rename.admin_only ) , ( "Rename a file" , false ) );
	}

	#[test]
	fn a_note_follows_the_description() {
		let mut docs = samples();
		docs[ 1 ].op.mcp_note = Some( "whoami shows it." );
		let routes: Vec<_> = docs.iter().collect();
		let ( manifest , _ ) = manifest( &routes );
		let tool = manifest.tool( "files_rename" ).unwrap();
		assert_eq!( tool.description , "Change a file's name. whoami shows it." );
	}

	#[test]
	fn a_get_is_read_only() {
		let ( manifest , _ ) = built();
		assert!( manifest.tool( "files_list" ).unwrap().annotations.read_only );
		assert!( !manifest.tool( "files_rename" ).unwrap().annotations.read_only );
	}

	#[test]
	fn arguments_are_closed_resolved_and_free_of_the_token() {
		let ( manifest , _ ) = built();
		let rename = &manifest.tool( "files_rename" ).unwrap().input_schema;
		assert_eq!(
			rename,
			&json!( {
				"type": "object",
				"additionalProperties": false,
				"required": [ "file_id" , "name" ],
				"properties": {
					"file_id": { "type": "integer" , "minimum": 1 },
					"name": {
						"type": "string",
						"description": "The new name.",
						"minLength": 1,
						"maxLength": 80,
					},
				},
			} )
		);
		let text = serde_json::to_string( &manifest.to_json() ).unwrap();
		assert!( !text.contains( "csrf_token" ) && !text.contains( "$ref" ) );
	}

	#[test]
	fn a_bulk_tool_takes_items_and_shared() {
		let ( manifest , _ ) = built();
		let schema = &manifest.tool( "files_rename_bulk" ).unwrap().input_schema;
		assert_eq!( schema[ "required" ] , json!( [ "items" ] ) );
		assert_eq!( schema[ "properties" ][ "items" ][ "maxItems" ] , 100 );
		assert_eq!( schema[ "properties" ][ "items" ][ "items" ][ "required" ] , json!( [ "file_id" ] ) );
		assert_eq!( schema[ "properties" ][ "shared" ][ "description" ] , BULK_SHARED );
		assert!( schema[ "properties" ][ "shared" ][ "properties" ].get( "file_id" ).is_none() );
		assert!(
			manifest
				.tool( "files_rename_bulk" )
				.unwrap()
				.description
				.starts_with( "Runs files_rename once per item:" )
		);
	}

	const BULK_SHARED: &str = "Fields every item gets, unless the item sets its own.";

	#[test]
	fn the_file_has_the_canonical_keys() {
		let ( manifest , _ ) = built();
		let document = manifest.to_json();
		let keys: Vec<_> = document.as_object().unwrap().keys().cloned().collect();
		assert_eq!(
			keys,
			[
				"auth",
				"description",
				"endpoint",
				"http_only",
				"protocolVersions",
				"tools",
				"transport"
			]
		);
		let tool = document[ "tools" ][ 2 ].as_object().unwrap();
		let keys: Vec<_> = tool.keys().cloned().collect();
		assert_eq!(
			keys,
			[ "adminOnly" , "annotations" , "description" , "inputSchema" , "name" , "route" , "title" ]
		);
		assert_eq!( tool[ "annotations" ][ "openWorldHint" ] , false );
		assert_eq!(
			document[ "http_only" ],
			json!( [ { "reason": "A key has no session to end." , "route": "POST /api/logout" } ] )
		);
	}

	#[test]
	fn a_name_used_twice_is_a_problem() {
		let mut docs = samples();
		docs[ 0 ].op.mcp = Some( "files_rename" );
		let routes: Vec<_> = docs.iter().collect();
		assert!( !manifest( &routes ).1.is_empty() );
	}

	#[test]
	fn instructions_name_the_addresses() {
		let text = instructions( "https://app.test/" , true );
		assert!( text.contains( "call mint_api_key" ) );
		assert!( text.contains( "against https://app.test/api/..." ) );
		assert!( text.contains( "https://app.test/api/api.md" ) );
		assert!( text.ends_with(
			"POST {} to https://app.test/api/keys/self/revoke with that key to revoke it."
		) );
		assert!( !instructions( "https://app.test" , false ).contains( "api.md" ) );
	}
}
