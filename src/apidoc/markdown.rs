//! `config/api.md` and `config/mcp.md`: the reference as tables a person
//! reads, made from the documents `api_json` and the manifest write.

// Only contract_tests.rs uses the reference generators; the server does not.
// Not cfg(test) on the mod line: prune.py would delete the file.
#![cfg_attr( not( test ) , allow( dead_code ) )]

use std::collections::BTreeMap;

use serde_json::{ Map , Value };

/// A document's map, or an empty one when `value` is not an object.
fn object( value: &Value ) -> &Map<String , Value> {
	static EMPTY: std::sync::OnceLock<Map<String , Value>> = std::sync::OnceLock::new();
	value.as_object().unwrap_or_else( || EMPTY.get_or_init( Map::new ) )
}

fn list( value: &Value ) -> &[ Value ] {
	value.as_array().map( Vec::as_slice ).unwrap_or_default()
}

fn text( value: &Value ) -> &str {
	value.as_str().unwrap_or_default()
}

fn get<'a>( map: &'a Map<String , Value> , key: &str ) -> &'a Value {
	map.get( key ).unwrap_or( &Value::Null )
}

fn string( map: &Map<String , Value> , key: &str ) -> String {
	text( get( map , key ) ).to_string()
}

/// `config/api.md`. `manifest` is `None` for an app with no MCP; each route's
/// tool then is not mentioned.
pub fn api_md( spec: &Value , manifest: Option<&Value> ) -> String {
	let mut out = String::new();
	let spec = object( spec );
	let info = object( get( spec , "info" ) );
	let components = object( get( spec , "components" ) );
	let paths = object( get( spec , "paths" ) );
	let mut tools: BTreeMap<String , Vec<String>> = BTreeMap::new();
	if let Some( manifest ) = manifest {
		for tool in list( get( object( manifest ) , "tools" ) ) {
			let tool = object( tool );
			tools.entry( string( tool , "route" ) ).or_default().push( string( tool , "name" ) );
		}
	}
	// Every operation, by tag, in path then method order.
	let mut by_tag: BTreeMap<String , Vec<( String , &String , &Map<String , Value> )>> = BTreeMap::new();
	for ( path , item ) in paths {
		let item = object( item );
		for method in [ "get" , "post" , "put" , "patch" , "delete" ] {
			if let Some( operation ) = item.get( method ) {
				let operation = object( operation );
				let tag = list( get( operation , "tags" ) ).first().map( text ).unwrap_or_default();
				by_tag.entry( tag.to_string() ).or_default().push( (
					method.to_uppercase(),
					path,
					operation,
				) );
			}
		}
	}
	let tag_names: Vec<&str> =
		list( get( spec , "tags" ) ).iter().map( |tag| text( get( object( tag ) , "name" ) ) ).collect();

	out.push_str( &format!( "# {}\n\n" , text( get( info , "title" ) ) ) );
	out.push_str( &format!( "{}\n\n" , text( get( info , "description" ) ) ) );
	out.push_str(
		"This file is generated: do not edit it. Change the docs next to the handlers and run \
         `scripts/api_docs.sh`.\n\n",
	);
	out.push_str( "## Contents\n\n" );
	out.push_str( "- [Calling the API](#calling-the-api)\n- [Errors](#errors)\n" );
	for tag in &tag_names {
		out.push_str( &format!( "- [{tag}](#{})\n" , slug( tag ) ) );
	}
	out.push_str( "- [Schemas](#schemas)\n" );
	out.push_str( "\n## Calling the API\n\n" );
	let schemes = object( get( components , "securitySchemes" ) );
	let way = |name: &str| text( get( object( get( schemes , name ) ) , "description" ) ).to_string();
	table(
		&mut out,
		&[ "Way in" , "How" ],
		vec![
			vec![ "Browser session".to_string() , way( "sessionCookie" ) ],
			vec![ "API key".to_string() , way( "apiKey" ) ],
		],
	);
	out.push_str(
		"## Errors\n\nAn error reply is a JSON object whose `error` says what went wrong.\n\n",
	);
	let mut error_rows = Vec::new();
	for ( name , response ) in object( get( components , "responses" ) ) {
		let response = object( response );
		let content = object( get( response , "content" ) );
		let schema = get( object( get( content , "application/json" ) ) , "schema" );
		let ( kind , _ , _ ) = describe( schema );
		error_rows.push( vec![
			name.strip_prefix( 'E' ).unwrap_or( name ).to_string(),
			string( response , "description" ),
			kind,
		] );
	}
	table( &mut out , &[ "Status" , "Meaning" , "Body" ] , error_rows );

	for tag in &tag_names {
		out.push_str( &format!( "## {tag}\n\n" ) );
		let entries = by_tag.get( *tag ).map( Vec::as_slice ).unwrap_or_default();
		let rows = entries
			.iter()
			.map( |( method , path , operation )| {
				let heading = format!( "{method} {path}" );
				vec![
					method.clone(),
					format!( "[`{path}`](#{})" , slug( &heading ) ),
					string( operation , "summary" ),
					who( operation ),
				]
			} )
			.collect();
		table( &mut out , &[ "Method" , "Path" , "Summary" , "Who may call" ] , rows );
		for ( method , path , operation ) in entries {
			out.push_str( &format!( "### {method} {path}\n\n" ) );
			out.push_str( &format!( "{}\n\n" , string( operation , "summary" ) ) );
			let description = string( operation , "description" );
			if !description.is_empty() {
				out.push_str( &format!( "{description}\n\n" ) );
			}
			let mut facts = vec![ vec![ "Who may call".to_string() , who( operation ) ] ];
			if manifest.is_some() {
				let reason = string( operation , "x-mcp-http" );
				if let Some( names ) = tools.get( &format!( "{method} {path}" ) ) {
					let cells: Vec<_> = names
						.iter()
						.map( |name| format!( "[`{name}`](mcp.md#{})" , slug( name ) ) )
						.collect();
					facts.push( vec![ "MCP tool".to_string() , cells.join( ", " ) ] );
				} else if !reason.is_empty() {
					facts.push( vec![ "MCP tool".to_string() , format!( "None, HTTP only: {reason}" ) ] );
				}
			}
			let mut errors = Vec::new();
			let mut success = "";
			let responses = object( get( operation , "responses" ) );
			for ( status , response ) in responses {
				if object( response ).contains_key( "$ref" ) {
					errors.push( status.as_str() );
				} else {
					success = status;
				}
			}
			facts.push( vec![ "Errors".to_string() , errors.join( ", " ) ] );
			table( &mut out , &[ "" , "" ] , facts );
			let parameters = list( get( operation , "parameters" ) );
			if !parameters.is_empty() {
				out.push_str( "**Parameters**\n\n" );
				let rows = parameters
					.iter()
					.map( |parameter| {
						let parameter = object( parameter );
						let schema = get( parameter , "schema" );
						let ( kind , _ , _ ) = describe( schema );
						vec![
							format!( "`{}`" , text( get( parameter , "name" ) ) ),
							string( parameter , "in" ),
							kind,
							yes( get( parameter , "required" ) == &Value::Bool( true ) ).to_string(),
							limits( schema ),
							string( parameter , "description" ),
						]
					} )
					.collect();
				table( &mut out , &[ "Name" , "In" , "Type" , "Required" , "Limits" , "Description" ] , rows );
			}
			if let Some( body ) = operation.get( "requestBody" ) {
				out.push_str( "**Request body**\n\n" );
				content( &mut out , object( get( object( body ) , "content" ) ) );
			}
			let reply = object( get( responses , success ) );
			out.push_str( &format!( "**Reply {success}**: {}\n\n" , string( reply , "description" ) ) );
			content( &mut out , object( get( reply , "content" ) ) );
		}
	}

	out.push_str( "## Schemas\n\nThe shapes the routes above refer to by name.\n\n" );
	for ( name , schema ) in object( get( components , "schemas" ) ) {
		out.push_str( &format!( "### {name}\n\n" ) );
		block( &mut out , schema );
	}
	finish( out )
}

/// `config/mcp.md`: the manifest as tables, beside `api.md`, which each
/// tool's route links into. `spec` is the api.json document, which names the
/// app.
pub fn mcp_md( spec: &Value , manifest: &Value ) -> String {
	let mut out = String::new();
	let manifest = object( manifest );
	let title = text( get( object( get( object( spec ) , "info" ) ) , "title" ) );
	let title = title.strip_suffix( " API" ).unwrap_or( title );
	out.push_str( &format!( "# {title} MCP tools\n\n" ) );
	out.push_str(
		"This file is generated: do not edit it. Change the tools next to their handlers and run \
         `scripts/api_docs.sh`. Every route is in [api.md](api.md).\n\n",
	);
	out.push_str( &format!( "{}\n\n" , string( manifest , "description" ) ) );
	table(
		&mut out,
		&[ "" , "" ],
		vec![
			vec![ "Endpoint".to_string() , format!( "`POST {}`" , text( get( manifest , "endpoint" ) ) ) ],
			vec![ "Transport".to_string() , string( manifest , "transport" ) ],
			vec![ "Auth".to_string() , string( manifest , "auth" ) ],
		],
	);
	let tools = list( get( manifest , "tools" ) );
	let rows = tools
		.iter()
		.map( |tool| {
			let tool = object( tool );
			let name = text( get( tool , "name" ) );
			let who =
				if get( tool , "adminOnly" ) == &Value::Bool( true ) { "admin keys" } else { "any key" };
			vec![
				format!( "[`{name}`](#{})" , slug( name ) ),
				route_link( get( tool , "route" ) ),
				who.to_string(),
				string( tool , "title" ),
			]
		} )
		.collect();
	table( &mut out , &[ "Tool" , "Route" , "Who" , "What" ] , rows );
	for tool in tools {
		let tool = object( tool );
		out.push_str( &format!( "## {}\n\n" , text( get( tool , "name" ) ) ) );
		out.push_str( &format!( "{}\n\n" , string( tool , "description" ) ) );
		let hints = object( get( tool , "annotations" ) );
		let hint = |key: &str| yes( get( hints , key ) == &Value::Bool( true ) ).to_string();
		table(
			&mut out,
			&[ "" , "" ],
			vec![
				vec![ "Route".to_string() , route_link( get( tool , "route" ) ) ],
				vec![ "Read only".to_string() , hint( "readOnlyHint" ) ],
				vec![ "Destructive".to_string() , hint( "destructiveHint" ) ],
			],
		);
		out.push_str( "**Arguments**\n\n" );
		block( &mut out , get( tool , "inputSchema" ) );
	}
	let http_only = list( get( manifest , "http_only" ) );
	if !http_only.is_empty() {
		out.push_str( "## HTTP only\n\nRoutes an API key may call that have no tool, and why.\n\n" );
		let rows = http_only
			.iter()
			.map( |entry| {
				let entry = object( entry );
				vec![ route_link( get( entry , "route" ) ) , string( entry , "reason" ) ]
			} )
			.collect();
		table( &mut out , &[ "Route" , "Why" ] , rows );
	}
	finish( out )
}

fn finish( out: String ) -> String {
	format!( "{}\n" , out.trim_end_matches( '\n' ) )
}

/// A tool's route, linked to its section of api.md.
fn route_link( route: &Value ) -> String {
	format!( "[`{0}`](api.md#{1})" , text( route ) , slug( text( route ) ) )
}

/// A request or reply body.
fn content( out: &mut String , types: &Map<String , Value> ) {
	for ( content_type , entry ) in types {
		let schema = get( object( entry ) , "schema" );
		if content_type != "application/json" {
			let kind =
				if text( get( object( schema ) , "format" ) ) == "binary" { "Raw bytes" } else { "Text" };
			out.push_str( &format!( "{kind}, as `{content_type}`.\n\n" ) );
			continue;
		}
		block( out , schema );
	}
}

const FIELD_HEADER: [ &str; 5 ] = [ "Field" , "Type" , "Required" , "Limits" , "Description" ];

/// A whole schema: a table of its fields, or what it is made of.
fn block( out: &mut String , schema: &Value ) {
	let map = object( schema );
	if map.contains_key( "properties" ) {
		let mut rows = Vec::new();
		fields( schema , "" , &mut rows );
		table( out , &FIELD_HEADER , rows );
		return;
	}
	let variants = list( get( map , "oneOf" ) );
	if variants.len() > 1 && non_null( variants ).is_none() {
		out.push_str( "One of these:\n\n" );
		for ( index , variant ) in variants.iter().enumerate() {
			if object( variant ).contains_key( "properties" ) {
				out.push_str( &format!( "{}. An object:\n\n" , index + 1 ) );
				let mut rows = Vec::new();
				fields( variant , "" , &mut rows );
				table( out , &FIELD_HEADER , rows );
				continue;
			}
			let ( kind , _ , _ ) = describe( variant );
			out.push_str( &format!( "{}. {kind}\n\n" , index + 1 ) );
		}
		return;
	}
	let parts = list( get( map , "allOf" ) );
	if !parts.is_empty() {
		let mut names = Vec::new();
		let mut inline = Vec::new();
		for part in parts {
			if !text( get( object( part ) , "$ref" ) ).is_empty() {
				names.push( describe( part ).0 );
			} else {
				inline.push( part );
			}
		}
		if inline.is_empty() {
			out.push_str( &format!( "Every field of {}.\n\n" , names.join( " and " ) ) );
			return;
		}
		out.push_str( &format!( "Every field of {}, plus these:\n\n" , names.join( " and " ) ) );
		for part in inline {
			block( out , part );
		}
		return;
	}
	let ( kind , children , array ) = describe( schema );
	if kind == "object" && children.is_empty() {
		out.push_str( "An empty object.\n\n" );
		return;
	}
	out.push_str( &format!( "{}.\n\n" , upper( &kind ) ) );
	let prefix = if array { "[]." } else { "" };
	for child in children {
		let mut rows = Vec::new();
		fields( child , prefix , &mut rows );
		table( out , &FIELD_HEADER , rows );
	}
}

/// An object's properties as rows: a nested object's own fields follow it as
/// parent.child, and an array's items' as parent[].child.
fn fields( schema: &Value , prefix: &str , rows: &mut Vec<Vec<String>> ) {
	let schema = object( schema );
	let required: Vec<&str> = list( get( schema , "required" ) ).iter().map( text ).collect();
	for ( name , property ) in object( get( schema , "properties" ) ) {
		let ( kind , children , array ) = describe( property );
		rows.push( vec![
			format!( "`{prefix}{name}`" ),
			kind,
			yes( required.contains( &name.as_str() ) ).to_string(),
			limits( property ),
			doc( property ),
		] );
		let inner = if array { format!( "{prefix}{name}[]." ) } else { format!( "{prefix}{name}." ) };
		for child in children {
			fields( child , &inner , rows );
		}
	}
}

/// A schema's type in words, the inline objects whose fields belong under
/// it, and whether those are an array's items.
fn describe( schema: &Value ) -> ( String , Vec<&Value> , bool ) {
	let map = object( schema );
	let target = text( get( map , "$ref" ) );
	if !target.is_empty() {
		let name = target.rsplit( '/' ).next().unwrap_or_default();
		return ( format!( "[`{name}`](#{})" , slug( name ) ) , Vec::new() , false );
	}
	let variants = list( get( map , "oneOf" ) );
	if !variants.is_empty() {
		if let Some( single ) = non_null( variants ) {
			let ( kind , children , array ) = describe( single );
			return ( format!( "{kind} or null" ) , children , array );
		}
		let mut words = Vec::new();
		let mut children = Vec::new();
		for variant in variants {
			let ( word , more , _ ) = describe( variant );
			words.push( word );
			children.extend( more );
		}
		return ( words.join( " or " ) , children , false );
	}
	let parts = list( get( map , "allOf" ) );
	if !parts.is_empty() {
		let mut words = Vec::new();
		let mut children = Vec::new();
		for part in parts {
			let ( word , more , _ ) = describe( part );
			words.push( word );
			children.extend( more );
		}
		return ( words.join( " + " ) , children , false );
	}
	let mut base = "";
	let mut nullable = false;
	match get( map , "type" ) {
		Value::String( kind ) => base = kind,
		Value::Array( kinds ) => {
			for kind in kinds {
				if text( kind ) == "null" {
					nullable = true;
				} else {
					base = text( kind );
				}
			}
		}
		_ => {}
	}
	let mut children = Vec::new();
	let mut array = false;
	let mut kind = match base {
		"" => "any".to_string(),
		"array" => {
			let ( inner , more , _ ) = describe( get( map , "items" ) );
			children = more;
			array = true;
			format!( "array of {inner}" )
		}
		"object" => {
			if map.contains_key( "properties" ) {
				children = vec![ schema ];
				"object".to_string()
			} else if let Some( extra ) = map.get( "additionalProperties" ).filter( |v| v.is_object() ) {
				format!( "map of {}" , describe( extra ).0 )
			} else {
				"object".to_string()
			}
		}
		other => {
			let format = text( get( map , "format" ) );
			if format.is_empty() { other.to_string() } else { format!( "{other} ({format})" ) }
		}
	};
	if nullable {
		kind.push_str( " or null" );
	}
	( kind , children , array )
}

/// The one schema beside a null, when that is all there is.
fn non_null( variants: &[ Value ] ) -> Option<&Value> {
	let is_null = |variant: &Value| {
		let map = object( variant );
		text( get( map , "type" ) ) == "null" && map.len() == 1
	};
	let nulls = variants.iter().filter( |variant| is_null( variant ) ).count();
	let others: Vec<_> = variants.iter().filter( |variant| !is_null( variant ) ).collect();
	( nulls == 1 && others.len() == 1 ).then( || others[ 0 ] )
}

/// The rules a value must keep to, in words.
fn limits( schema: &Value ) -> String {
	let schema = non_null( list( get( object( schema ) , "oneOf" ) ) ).unwrap_or( schema );
	let map = object( schema );
	let mut parts = Vec::new();
	match ( map.get( "minimum" ) , map.get( "maximum" ) ) {
		( Some( low ) , Some( high ) ) => parts.push( format!( "{} to {}" , value( low ) , value( high ) ) ),
		( Some( low ) , None ) => parts.push( format!( "at least {}" , value( low ) ) ),
		( None , Some( high ) ) => parts.push( format!( "at most {}" , value( high ) ) ),
		( None , None ) => {}
	}
	match ( map.get( "minLength" ) , map.get( "maxLength" ) ) {
		( Some( low ) , Some( high ) ) => {
			parts.push( format!( "{} to {} characters" , value( low ) , value( high ) ) );
		}
		( Some( low ) , None ) => parts.push( format!( "at least {} characters" , value( low ) ) ),
		( None , Some( high ) ) => parts.push( format!( "at most {} characters" , value( high ) ) ),
		( None , None ) => {}
	}
	let choices = list( get( map , "enum" ) );
	if !choices.is_empty() {
		let words: Vec<_> = choices.iter().map( |choice| format!( "`{}`" , value( choice ) ) ).collect();
		parts.push( format!( "one of {}" , words.join( ", " ) ) );
	}
	if let Some( default ) = map.get( "default" ) {
		parts.push( format!( "default `{}`" , value( default ) ) );
	}
	if let Some( example ) = map.get( "example" ) {
		parts.push( format!( "e.g. `{}`" , value( example ) ) );
	}
	parts.join( "; " )
}

fn doc( schema: &Value ) -> String {
	let own = text( get( object( schema ) , "description" ) );
	if !own.is_empty() {
		return own.to_string();
	}
	non_null( list( get( object( schema ) , "oneOf" ) ) )
		.map( |single| text( get( object( single ) , "description" ) ).to_string() )
		.unwrap_or_default()
}

/// Who may call an operation, in words.
fn who( operation: &Map<String , Value> ) -> String {
	let mut session = false;
	let mut key = false;
	let mut any = false;
	for scheme in list( get( operation , "security" ) ) {
		for name in object( scheme ).keys() {
			any = true;
			session |= name == "sessionCookie";
			key |= name == "apiKey";
		}
	}
	let mut result = match ( any , session , key ) {
		( false , _ , _ ) => return "anyone".to_string(),
		( _ , true , true ) => "browser session or API key",
		( _ , true , false ) => "browser session only",
		_ => "API key only",
	}
	.to_string();
	result.push_str( match text( get( operation , "x-required-role" ) ) {
		"admin" => ", admins",
		"instance_admin" => ", instance admins and the owner",
		"owner" => ", the owner",
		_ => ", anyone signed in",
	} );
	result
}

fn table( out: &mut String , header: &[ &str ] , rows: Vec<Vec<String>> ) {
	let line = |out: &mut String , cells: &mut dyn Iterator<Item = String>| {
		let cells: Vec<_> = cells.map( |cell| cell_text( &cell ) ).collect();
		out.push_str( &format!( "| {} |\n" , cells.join( " | " ) ) );
	};
	line( out , &mut header.iter().map( |cell| cell.to_string() ) );
	out.push_str( &format!( "|{}|\n" , vec![ "---"; header.len() ].join( "|" ) ) );
	for row in rows {
		line( out , &mut row.into_iter() );
	}
	out.push( '\n' );
}

fn cell_text( text: &str ) -> String {
	text.replace( '|' , "\\|" ).replace( "\r\n" , " " ).replace( '\n' , " " )
}

/// The anchor GitHub gives a heading.
fn slug( heading: &str ) -> String {
	heading
		.to_lowercase()
		.chars()
		.filter_map( |character| match character {
			'a'..='z' | '0'..='9' | '_' | '-' => Some( character ),
			' ' => Some( '-' ),
			_ => None,
		} )
		.collect()
}

fn upper( word: &str ) -> String {
	let mut characters = word.chars();
	match characters.next() {
		Some( first ) if first.is_ascii_lowercase() => {
			format!( "{}{}" , first.to_ascii_uppercase() , characters.as_str() )
		}
		_ => word.to_string(),
	}
}

fn yes( flag: bool ) -> &'static str {
	if flag { "yes" } else { "no" }
}

fn value( raw: &Value ) -> String {
	match raw {
		Value::Null => "null".to_string(),
		Value::String( word ) => word.clone(),
		Value::Bool( flag ) => flag.to_string(),
		Value::Number( number ) => match number.as_f64() {
			Some( float ) if float == float.trunc() && float.abs() < 1e15 => {
				format!( "{}" , float as i64 )
			}
			Some( float ) => float.to_string(),
			None => number.to_string(),
		},
		other => other.to_string(),
	}
}

#[cfg( test )]
mod tests {
	use serde_json::json;

	use super::*;

	#[test]
	fn anchors_follow_github() {
		assert_eq!( slug( "POST /api/files/{file_id}/delete" ) , "post-apifilesfile_iddelete" );
	}

	#[test]
	fn a_nullable_field_reads_as_its_type_or_null() {
		let schema = json!( { "oneOf": [ { "$ref": "#/components/schemas/Pet" } , { "type": "null" } ] } );
		assert_eq!( describe( &schema ).0 , "[`Pet`](#pet) or null" );
		assert_eq!( describe( &json!( { "type": [ "integer" , "null" ] } ) ).0 , "integer or null" );
	}

	#[test]
	fn limits_are_put_in_words() {
		let schema = json!( { "minimum": 1 , "maximum": 100 , "default": 20 , "enum": [ "a" , "b" ] } );
		assert_eq!( limits( &schema ) , "1 to 100; one of `a`, `b`; default `20`" );
	}
}
