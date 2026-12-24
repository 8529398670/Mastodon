//! `POST /mcp`: the routes as tools for an agent (MCP-1 to MCP-18). One
//! JSON-RPC message in, one JSON reply out, nothing kept in between.

use std::sync::LazyLock;

use axum::http::header;
use serde::Serialize;
use serde_json::{ Map , Value , json };

use crate::apidoc::{ Manifest , PROTOCOL_VERSIONS , RouteDoc , Tool , instructions , manifest };
use crate::errors::{ Result , as_refusal , code , forbidden , invalid };
use crate::http::{ Ctx , Found , Response , Routes , call };
use crate::security::guards;
use crate::{ app_info , features };

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL_ERROR: i64 = -32603;

static TOOLS: LazyLock<Manifest> = LazyLock::new( || {
	let routes: Vec<&RouteDoc> = Routes::declared().into_iter().map( |route| &route.doc ).collect();
	manifest( &routes ).0
} );

/// A JSON-RPC error: the message itself is at fault, not what a tool did.
struct RpcError {
	code: i64,
	message: String,
}

fn rpc_error( code: i64 , message: impl Into<String> ) -> RpcError {
	RpcError { code , message: message.into() }
}

/// GET asks for a stream and DELETE ends a session: this server has neither
/// (MCP-13).
pub fn method_not_allowed( c: &Ctx ) {
	c.set_header( header::ALLOW , "POST" );
}

pub fn serve( c: &Ctx ) -> Result<Response> {
	let host = c.header( "host" ).unwrap_or_default();
	if let Some( origin ) = c.header( "origin" ).filter( |origin| !origin.is_empty() )
		&& !is_same_host( origin , host )
	{
		let message = "cross-origin requests are not accepted";
		return Err( forbidden( code::FORBIDDEN , message ).into() );
	}
	if let Some( version ) = c.header( "mcp-protocol-version" ).filter( |version| !version.is_empty() )
		&& !PROTOCOL_VERSIONS.contains( &version )
	{
		return Err( invalid( "unsupported MCP-Protocol-Version" ).into() );
	}
	let refuse = |id: &Value , code , message: &str| Ok( failure( 400 , id , rpc_error( code , message ) ) );
	let message = match serde_json::from_slice( &c.body_bytes()? ) {
		Ok( Value::Object( message ) ) => message,
		Ok( Value::Array( _ ) ) => {
			return refuse( &Value::Null , INVALID_REQUEST , "batch requests are not supported" );
		}
		Ok( _ ) => return refuse( &Value::Null , INVALID_REQUEST , "invalid request" ),
		Err( _ ) => return refuse( &Value::Null , PARSE_ERROR , "parse error" ),
	};
	let id = message.get( "id" ).cloned();
	let is_id = |id: &Value| id.is_string() || id.is_i64() || id.is_u64();
	let method = message.get( "method" ).and_then( Value::as_str );
	let ( Some( "2.0" ) , Some( method ) ) = ( message.get( "jsonrpc" ).and_then( Value::as_str ) , method )
	else {
		return refuse( &id.filter( is_id ).unwrap_or_default() , INVALID_REQUEST , "invalid request" );
	};
	// No id: a notification, which wants no answer.
	let Some( id ) = id else { return Ok( Response::new( 202 ) ) };
	if !is_id( &id ) {
		return refuse( &Value::Null , INVALID_REQUEST , "id must be a string or a number" );
	}
	let params = match message.get( "params" ) {
		None | Some( Value::Null ) => Map::new(),
		Some( Value::Object( params ) ) => params.clone(),
		Some( _ ) => {
			let err = rpc_error( INVALID_PARAMS , "params must be an object" );
			return Ok( failure( 200 , &id , err ) );
		}
	};
	let answered = match method {
		"initialize" => Ok( initialize( c , &params ) ),
		"ping" => Ok( json!( {} ) ),
		"tools/list" => list( c ),
		"tools/call" => run( c , params ),
		_ => Err( rpc_error( METHOD_NOT_FOUND , format!( "method not found: {method}" ) ) ),
	};
	Ok( match answered {
		Ok( result ) => Response::json( 200 , &json!( { "jsonrpc": "2.0" , "id": id , "result": result } ) ),
		Err( err ) => failure( 200 , &id , err ),
	} )
}

fn failure( status: u16 , id: &Value , err: RpcError ) -> Response {
	let error = json!( { "code": err.code , "message": err.message } );
	Response::json( status , &json!( { "jsonrpc": "2.0" , "id": id , "error": error } ) )
}

fn is_same_host( origin: &str , host: &str ) -> bool {
	origin.split_once( "://" ).is_some_and( |( _ , own )| own.eq_ignore_ascii_case( host ) )
}

fn initialize( c: &Ctx , params: &Map<String , Value> ) -> Value {
	let asked = params.get( "protocolVersion" ).and_then( Value::as_str );
	let version = asked.filter( |asked| PROTOCOL_VERSIONS.contains( asked ) );
	#[allow( unused_mut )]
	let mut has_reference = false;
	has_reference |= true;
	json!( {
		"protocolVersion": version.unwrap_or( PROTOCOL_VERSIONS[ 0 ] ),
		"capabilities": { "tools": { "listChanged": false } },
		"serverInfo": { "name": c.config().app.name , "version": app_info::build().version },
		"instructions": instructions( &c.base_url() , has_reference ),
	} )
}

/// Whether this caller is offered a tool. One it is not offered answers like
/// one that does not exist.
fn is_offered( c: &Ctx , tool: &Tool ) -> bool {
	let actor = c.actor.borrow();
	let Some( actor ) = actor.as_ref() else { return false };
	let ( method , path ) = tool.route.split_once( ' ' ).unwrap_or_default();
	let is_on = |feature| features::is_on( feature , &c.config() , &c.overrides() );
	( !tool.admin_only || actor.role.is_admin() )
		&& tool.feature.is_none_or( is_on )
		&& guards::view_only( actor , method , path ).is_ok()
}

fn list( c: &Ctx ) -> Result<Value , RpcError> {
	let tools: Vec<_> = TOOLS
		.tools
		.iter()
		.filter( |tool| is_offered( c , tool ) )
		.map( |tool| {
			let mut listed = tool.to_json();
			if let Some( listed ) = listed.as_object_mut() {
				listed.remove( "adminOnly" );
				listed.remove( "route" );
			}
			listed
		} )
		.collect();
	Ok( json!( { "tools": tools } ) )
}

fn run( c: &Ctx , mut params: Map<String , Value> ) -> Result<Value , RpcError> {
	let name = params.get( "name" ).and_then( Value::as_str ).unwrap_or_default().to_string();
	if name.is_empty() {
		return Err( rpc_error( INVALID_PARAMS , "tools/call needs a tool name" ) );
	}
	let arguments = match params.remove( "arguments" ) {
		None | Some( Value::Null ) => Map::new(),
		Some( Value::Object( arguments ) ) => arguments,
		Some( _ ) => return Err( rpc_error( INVALID_PARAMS , "arguments must be an object" ) ),
	};
	let tool = TOOLS
		.tool( &name )
		.filter( |tool| is_offered( c , tool ) )
		.ok_or_else( || rpc_error( INVALID_PARAMS , format!( "unknown tool: {name}" ) ) )?;
	let ( method , path ) = tool.route.split_once( ' ' ).unwrap_or_default();
	let Found::Route( found ) = c.app.routes.find( method , path ) else {
		return Err( rpc_error( INTERNAL_ERROR , "internal error" ) );
	};
	match call( c , found.route , tool.is_bulk , arguments ) {
		Ok( value ) => Ok( result( value , false ) ),
		Err( err ) => match as_refusal( &err ).filter( |refusal| refusal.status < 500 ) {
			Some( refusal ) if refusal.malformed => {
				Err( rpc_error( INVALID_PARAMS , format!( "invalid arguments: {}" , refusal.message ) ) )
			}
			Some( refusal ) => Ok( result( refusal.body() , true ) ),
			None => {
				c.report( &err );
				Ok( result( json!( { "error": "internal error" } ) , true ) )
			}
		},
	}
}

/// A tool's answer, as text any client can show and as the value itself.
fn result( value: Value , is_error: bool ) -> Value {
	let value = if value.is_null() { json!( {} ) } else { value };
	let mut result = json!( {
		"content": [ { "type": "text" , "text": value.to_string() } ],
		"isError": is_error,
	} );
	if value.is_object() {
		result[ "structuredContent" ] = value;
	}
	result
}

/// A route's answer with a full address beside a path in it (MCP-12): the
/// agent then need not know the host.
pub fn with_address( c: &Ctx , reply: impl Serialize , path: &str , url: &str ) -> Result<Value> {
	let mut reply = serde_json::to_value( reply )?;
	if let Some( found ) = reply[ path ].as_str() {
		reply[ url ] = format!( "{}{found}" , c.base_url() ).into();
	}
	Ok( reply )
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn an_origin_has_to_be_this_host() {
		assert!( is_same_host( "https://App.example.com" , "app.example.com" ) );
		assert!( is_same_host( "http://localhost:8080" , "localhost:8080" ) );
		assert!( !is_same_host( "https://evil.example" , "app.example.com" ) );
		assert!( !is_same_host( "null" , "app.example.com" ) );
	}

	#[test]
	fn a_result_comes_as_text_and_as_a_value() {
		let answered = result( json!( { "ok": true } ) , false );
		assert_eq!( answered[ "content" ][ 0 ][ "text" ] , r#"{"ok":true}"# );
		assert_eq!( answered[ "structuredContent" ] , json!( { "ok": true } ) );
		assert_eq!( answered[ "isError" ] , false );
	}
}
