//! `config/api.json`: the OpenAPI document of the declared routes.

// Only contract_tests.rs uses the reference generators; the server does not.
// Not cfg(test) on the mod line: prune.py would delete the file.
#![cfg_attr( not( test ) , allow( dead_code ) )]

use std::collections::BTreeSet;

use serde_json::{ Map , Value , json };

use super::input::Input;
use super::schema::{ Builder , Field , Place , object };
use crate::app_info;

/// How many items one bulk request may hold.
pub const BULK_MAX_ITEMS: usize = 100;

const CSRF_DOC: &str = "From GET /api/me. Browser sessions only.";
const BULK_ITEMS_DOC: &str =
	"One entry per thing to change: its id, and any field that differs from shared.";
const BULK_SHARED_DOC: &str = "Fields every item gets, unless the item sets its own.";
const ABOUT: &str = "Every route this server answers, apart from the pages at /login/*, /join/*, \
    /i/{scope} and /docs/*. Generated from the code by scripts/api_docs.sh: an app's own routes \
    get their docs the same way, and a test fails until they do.";

/// The order tags appear in. One that is not here comes after, by name.
const TAG_ORDER: &[ &str ] = &[
	"Account",
	"Sign-in",
	"API keys",
	"Files",
	"Admin",
	"Invite links",
	"Owner",
	"Webhooks",
	"Monitoring",
];

/// The optional parts that have no switch: an app has them or does not.
const ALWAYS_ON: &[ &str ] = &[ "sessions" , "shortcuts" , "appearance" ];

/// The error statuses the reference describes, and what each says.
const STATUSES: &[ ( u16 , &str ) ] = &[
	( 400 , "The request was refused as it stands." ),
	( 401 , "Not signed in." ),
	( 403 , "Not allowed, or a bad csrf_token." ),
	( 404 , "No such thing, or this feature is switched off." ),
	( 409 , "The record has moved on: an undo too late, or a stale edit." ),
	( 410 , "Gone for good: an instance that was deleted." ),
	( 413 , "Over a size or storage limit." ),
	( 429 , "Too many requests." ),
	(
		503,
		"In maintenance mode, or the instance is being restored. Retry-After says when to try again.",
	),
];

/// Who may call a route (HTTP-3).
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Access {
	Public,
	/// A browser session or an API key.
	Signed,
	SessionOnly,
	KeyOnly,
}

/// The role a route adds to its access (HTTP-4).
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Role {
	Admin,
	InstanceAdmin,
	Owner,
}

impl Role {
	pub fn as_str( self ) -> &'static str {
		match self {
			Role::Admin => "admin",
			Role::InstanceAdmin => "instance_admin",
			Role::Owner => "owner",
		}
	}
}

/// What `#[route(...)]` says about a route.
#[derive( Debug , Clone , Copy )]
pub struct Op {
	pub method: &'static str,
	pub path: &'static str,
	pub summary: &'static str,
	pub description: &'static str,
	pub tag: &'static str,
	pub access: Access,
	pub role: Option<Role>,
	/// The optional part of the template it belongs to. While that part is
	/// switched off the route answers 404.
	pub feature: Option<&'static str>,
	/// The route answers for itself while its feature is off.
	pub no_switch: bool,
	/// The protocol whose documents fix this route's shapes: `mastodon`,
	/// `oauth` or `activitypub`. See `http::wire`.
	pub wire: Option<&'static str>,
	/// The OAuth scope an app's token needs for it.
	pub scope: Option<&'static str>,
	/// The status of a success.
	pub status: u16,
	/// The error statuses it answers with that nothing else here implies.
	pub errors: &'static [ u16 ],
	/// Gives it a twin that runs it once per item (HTTP-21).
	pub bulk: bool,
	/// The twin's path, when it is not the usual one.
	pub bulk_path: Option<&'static str>,
	/// Lets a browser session through without its token.
	pub no_csrf: bool,
	/// What the JSON body is, when the handler reads it itself.
	pub raw_body: Option<&'static str>,
	/// The body's content type, when it is not JSON. A browser session then
	/// sends its token in the `X-CSRF-Token` header.
	pub body_type: Option<&'static str>,
	/// The body is read as it arrives, under a limit the handler sets.
	pub stream_body: bool,
	/// The content type of a reply the handler writes itself.
	pub reply_type: Option<&'static str>,
	pub reply_description: Option<&'static str>,
	/// The MCP tool that stands for it.
	pub mcp: Option<&'static str>,
	pub mcp_title: Option<&'static str>,
	/// The tool's description, when it is not the route's.
	pub mcp_description: Option<&'static str>,
	/// What the tool's description says after the route's.
	pub mcp_note: Option<&'static str>,
	/// Why it has no tool, though a key may call it (MCP-15).
	pub mcp_http: Option<&'static str>,
	/// Hints for the tool. A GET is read-only without saying so.
	pub read_only: bool,
	pub destructive: bool,
	/// The tool is for admins, though the route's role does not say it.
	pub admin_only: bool,
}

impl Op {
	pub const NEW: Op = Op {
		method: "",
		path: "",
		summary: "",
		description: "",
		tag: "",
		access: Access::Signed,
		role: None,
		feature: None,
		no_switch: false,
		wire: None,
		scope: None,
		status: 200,
		errors: &[],
		bulk: false,
		bulk_path: None,
		no_csrf: false,
		raw_body: None,
		body_type: None,
		stream_body: false,
		reply_type: None,
		reply_description: None,
		mcp: None,
		mcp_title: None,
		mcp_description: None,
		mcp_note: None,
		mcp_http: None,
		read_only: false,
		destructive: false,
		admin_only: false,
	};

	/// `POST /api/account/rename`.
	pub fn address( &self ) -> String {
		format!( "{} {}" , self.method , self.path )
	}

	pub fn reads( &self ) -> bool {
		matches!( self.method , "GET" | "HEAD" )
	}

	/// Whether something can switch the route off.
	pub fn has_switch( &self ) -> bool {
		!self.no_switch && self.feature.is_some_and( |feature| !ALWAYS_ON.contains( &feature ) )
	}

	/// Whether a browser session has to send its CSRF token (HTTP-8).
	pub fn checks_csrf( &self ) -> bool {
		!self.reads()
			&& self.access != Access::Public
			&& !self.no_csrf
			&& self.raw_body.is_none()
	}

	/// The bulk twin's path: `/api/x/{id}/delete` becomes `/api/bulk/x/delete`.
	pub fn bulk_twin( &self ) -> Option<String> {
		if !self.bulk {
			return None;
		}
		if let Some( path ) = self.bulk_path {
			return Some( path.to_string() );
		}
		let rest = self.path.strip_prefix( "/api/" ).unwrap_or( self.path );
		let words: Vec<_> = rest.split( '/' ).filter( |part| !part.starts_with( '{' ) ).collect();
		Some( format!( "/api/bulk/{}" , words.join( "/" ) ) )
	}

	fn operation_id( method: &str , path: &str ) -> String {
		let text = format!( "{method} {path}" ).to_lowercase();
		let words: Vec<_> = text
			.split( |c: char| !c.is_ascii_alphanumeric() )
			.filter( |word| !word.is_empty() )
			.collect();
		words.join( "_" )
	}

	/// Every error status the route can answer with. Most follow from what it
	/// declares; `errors` has the rest.
	fn statuses( &self , takes_input: bool , is_bulk: bool ) -> BTreeSet<u16> {
		let mut statuses = BTreeSet::from( [ 429 , 503 ] );
		if self.has_switch() {
			statuses.insert( 404 );
		}
		match ( self.role , self.access ) {
			( Some( Role::Owner | Role::InstanceAdmin ) , _ ) => statuses.extend( [ 404 ] ),
			( Some( Role::Admin ) , _ ) | ( _ , Access::SessionOnly | Access::KeyOnly ) => {
				statuses.extend( [ 401 , 403 ] );
			}
			( _ , Access::Signed ) => statuses.extend( [ 401 ] ),
			// A sign-in form's request has to come from this site (AUTH-46).
			( _ , Access::Public ) if self.method == "POST" => statuses.extend( [ 403 ] ),
			( _ , Access::Public ) => {}
		}
		if self.checks_csrf() {
			statuses.insert( 403 );
		}
		if takes_input || self.checks_csrf() || self.raw_body.is_some() {
			statuses.insert( 400 );
		}
		if !is_bulk {
			statuses.extend( self.errors );
		}
		statuses
	}
}

/// A declared route, as the reference and MCP see it.
pub struct RouteDoc {
	pub op: Op,
	pub input: fn() -> &'static Input,
	/// The input's fields as the reference writes them, with their `$ref`s.
	pub fields: fn( &mut Builder ) -> Vec<Field>,
	/// `None` for a route that writes its own reply.
	pub reply: Option<fn( &mut Builder ) -> Value>,
}

/// The OpenAPI document for these routes, and what is wrong with their
/// declarations.
pub fn api_json( routes: &[ &RouteDoc ] ) -> ( Value , Vec<String> ) {
	let mut builder = Builder::default();
	let mut paths: Map<String , Value> = Map::new();
	let mut problems = Vec::new();
	let mut tags = BTreeSet::new();
	for route in routes {
		let op = &route.op;
		problems.extend( check( route ) );
		tags.insert( op.tag );
		let twin = op.bulk_twin().map( |path| ( path , bulk_operation( &mut builder , route ) ) );
		let single = ( op.path.to_string() , operation( &mut builder , route ) );
		for ( path , operation ) in [ Some( single ) , twin ].into_iter().flatten() {
			let item = paths.entry( path.clone() ).or_insert_with( || json!( {} ) );
			let method = op.method.to_lowercase();
			if item.get( &method ).is_some() {
				problems.push( format!( "{} {path}: declared twice" , op.method ) );
			}
			if let Some( feature ) = op.feature {
				item[ "x-feature" ] = json!( feature );
			}
			item[ method ] = operation;
		}
	}
	error_schemas( &mut builder );
	let responses: Map<_ , _> = STATUSES
		.iter()
		.map( |( status , meaning )| {
			let schema = if *status == 503 { "Maintenance" } else { "Error" };
			let schema = json!( { "$ref": format!( "#/components/schemas/{schema}" ) } );
			( format!( "E{status}" ) , json!( { "description": meaning , "content": json_content( schema ) } ) )
		} )
		.collect();
	let known = TAG_ORDER.iter().copied().filter( |tag| tags.contains( tag ) );
	let others = tags.iter().copied().filter( |tag| !TAG_ORDER.contains( tag ) );
	let tags: Vec<_> = known.chain( others ).map( |tag| json!( { "name": tag } ) ).collect();
	let document = json!( {
		"openapi": "3.1.0",
		"info": {
			"title": format!( "{} API" , app_info::NAME ),
			"version": "1.0.0",
			"description": ABOUT,
		},
		"tags": tags,
		"paths": paths,
		"components": {
			"securitySchemes": {
				"sessionCookie": {
					"type": "apiKey",
					"in": "cookie",
					"name": "session",
					"description": "A browser session. Its POSTs carry csrf_token in the body. The \
                        cookie's name is server.cookie_name, with the __Host- prefix while \
                        server.secure_cookies is on.",
				},
				"apiKey": {
					"type": "http",
					"scheme": "bearer",
					"description": "An API key, as Authorization: Bearer <id>.<secret>.",
				},
			},
			"responses": responses,
			"schemas": builder.components,
		},
	} );
	( document , problems )
}

/// A generated JSON file: keys sorted, two spaces, a newline at the end.
pub fn encode( document: &Value ) -> String {
	let mut text = serde_json::to_string_pretty( document ).expect( "a document is plain JSON" );
	text.push( '\n' );
	text
}

fn check( route: &RouteDoc ) -> Vec<String> {
	let op = &route.op;
	let mut problems = Vec::new();
	if op.summary.is_empty() {
		problems.push( "no summary".to_string() );
	}
	if op.tag.is_empty() {
		problems.push( "no tag".to_string() );
	}
	for status in op.errors {
		if !STATUSES.iter().any( |( known , _ )| known == status ) {
			problems.push( format!( "error status {status} is not one the reference describes" ) );
		}
	}
	for field in &( route.input )().fields {
		if field.place == Place::Path && !op.path.contains( &format!( "{{{}}}" , field.wire ) ) {
			problems.push( format!( "path parameter {} is not in the path" , field.wire ) );
		}
		if field.place == Place::Body && op.reads() {
			problems.push( format!( "{} is a body field on a GET" , field.name ) );
		}
	}
	let key_callable =
		matches!( op.access , Access::Signed | Access::KeyOnly ) && op.role != Some( Role::Owner );
	if key_callable && op.mcp.is_none() && op.mcp_http.is_none() {
		problems.push( "a key may call it, so it needs mcp or mcp_http (MCP-15)".to_string() );
	}
	problems.into_iter().map( |problem| format!( "{}: {problem}" , op.address() ) ).collect()
}

fn operation( builder: &mut Builder , route: &RouteDoc ) -> Value {
	let op = &route.op;
	let fields = ( route.fields )( builder );
	let mut operation = outline( op , op.path , op.summary );
	if !op.description.is_empty() {
		operation[ "description" ] = json!( op.description );
	}
	if let Some( reason ) = op.mcp_http {
		operation[ "x-mcp-http" ] = json!( reason );
	}
	let parameters = parameters( op , &fields );
	if !parameters.is_empty() {
		operation[ "parameters" ] = json!( parameters );
	}
	let takes_input = !fields.is_empty() || !parameters.is_empty();
	let body = if let Some( kind ) = op.body_type {
		Some( json!( { kind: { "schema": raw_schema( kind ) } } ) )
	} else if let Some( what ) = op.raw_body {
		Some( json_content( json!( { "type": "object" , "description": what } ) ) )
	} else if op.reads() {
		None
	} else {
		let mut fields: Vec<_> =
			fields.into_iter().filter( |field| field.place == Place::Body ).collect();
		if op.checks_csrf() {
			fields.push( csrf_field() );
		}
		( !fields.is_empty() ).then( || json_content( closed( fields ) ) )
	};
	if let Some( content ) = body {
		operation[ "requestBody" ] = json!( { "required": true , "content": content } );
	}
	let mut reply = json!( { "description": op.reply_description.unwrap_or( "Success" ) } );
	if let Some( kind ) = op.reply_type {
		reply[ "content" ] = json!( { kind: { "schema": raw_schema( kind ) } } );
	} else if let Some( schema ) = route.reply.map( |schema| schema( builder ) )
		&& !schema.is_null()
	{
		reply[ "content" ] = json_content( schema );
	}
	operation[ "responses" ] = responses( op.status , reply , op.statuses( takes_input , false ) );
	operation
}

fn bulk_operation( builder: &mut Builder , route: &RouteDoc ) -> Value {
	let op = &route.op;
	let path = op.bulk_twin().unwrap_or_default();
	let mut operation = outline( op , &path , &format!( "{}, for many at once" , op.summary ) );
	operation[ "x-bulk-of" ] = json!( op.address() );
	operation[ "description" ] = json!( format!(
		"Runs {} once per item: items holds each one's id and fields, shared the fields they have \
         in common (an item's own win). Each runs as that route would, in order, and one failing \
         does not stop the rest; the reply says how each went. At most {BULK_MAX_ITEMS} items.",
		op.address()
	) );
	let mut body = bulk_schema( ( route.fields )( builder ) );
	if op.checks_csrf() {
		body[ "properties" ][ "csrf_token" ] = csrf_field().schema;
	}
	operation[ "requestBody" ] = json!( { "required": true , "content": json_content( body ) } );
	let schema = bulk_reply( builder );
	let reply = json!( { "description": "Success" , "content": json_content( schema ) } );
	operation[ "responses" ] = responses( 200 , reply , op.statuses( true , true ) );
	operation
}

fn outline( op: &Op , path: &str , summary: &str ) -> Value {
	let ( session , key ) = ( json!( { "sessionCookie": [] } ) , json!( { "apiKey": [] } ) );
	let security = match op.access {
		_ if op.role == Some( Role::Owner ) => json!( [ session ] ),
		Access::Public => json!( [] ),
		Access::Signed => json!( [ session , key ] ),
		Access::SessionOnly => json!( [ session ] ),
		Access::KeyOnly => json!( [ key ] ),
	};
	let mut operation = json!( {
		"summary": summary,
		"operationId": Op::operation_id( op.method , path ),
		"tags": [ op.tag ],
		"security": security,
	} );
	if let Some( role ) = op.role {
		operation[ "x-required-role" ] = json!( role.as_str() );
	}
	operation
}

/// The path's parameters in the path's order, the query's in the type's, and
/// the token's header where the body is raw bytes.
fn parameters( op: &Op , fields: &[ Field ] ) -> Vec<Value> {
	let in_path = |field: &&Field| field.place == Place::Path;
	let mut in_order: Vec<_> = fields.iter().filter( in_path ).collect();
	in_order.sort_by_key( |field| op.path.find( &format!( "{{{}}}" , field.wire ) ) );
	let query = fields.iter().filter( |field| field.place == Place::Query );
	let mut parameters: Vec<_> = in_order.into_iter().chain( query ).map( parameter ).collect();
	if op.body_type.is_some() && op.checks_csrf() {
		parameters.push( json!( {
			"name": "X-CSRF-Token",
			"in": "header",
			"description": CSRF_DOC,
			"schema": { "type": "string" },
		} ) );
	}
	parameters
}

fn parameter( field: &Field ) -> Value {
	let mut schema = field.schema.clone();
	let description = schema.as_object_mut().and_then( |schema| schema.remove( "description" ) );
	let mut parameter = json!( { "name": field.wire , "schema": schema } );
	if let Some( description ) = description {
		parameter[ "description" ] = description;
	}
	if field.place == Place::Path {
		parameter[ "in" ] = json!( "path" );
		parameter[ "required" ] = json!( true );
	} else {
		parameter[ "in" ] = json!( "query" );
	}
	parameter
}

fn responses( status: u16 , reply: Value , errors: BTreeSet<u16> ) -> Value {
	let mut responses = json!( { status.to_string(): reply } );
	for status in errors {
		responses[ status.to_string() ] =
			json!( { "$ref": format!( "#/components/responses/E{status}" ) } );
	}
	responses
}

fn csrf_field() -> Field {
	Field {
		name: "csrf_token",
		wire: "csrf_token",
		place: Place::Body,
		required: false,
		error: None,
		schema: json!( { "type": "string" , "description": CSRF_DOC } ),
	}
}

/// A request object: a field nobody declared is refused.
fn closed( fields: Vec<Field> ) -> Value {
	let mut schema = object( fields );
	schema[ "additionalProperties" ] = json!( false );
	if schema.get( "properties" ).is_none() {
		schema[ "properties" ] = json!( {} );
	}
	schema
}

/// The arguments of a tool: the route's whole input as one object.
pub( super ) fn arguments_schema( fields: Vec<Field> ) -> Value {
	closed( fields )
}

/// A bulk request: items, each the route's own input with only its ids
/// required, and the body fields they may share.
pub( super ) fn bulk_schema( fields: Vec<Field> ) -> Value {
	let shared: Vec<_> = fields
		.iter()
		.filter( |field| field.place == Place::Body )
		.map( |field| Field { required: false , ..field.clone() } )
		.collect();
	let item = fields
		.into_iter()
		.map( |field| Field { required: field.place == Place::Path , ..field } )
		.collect();
	let mut shared = closed( shared );
	shared[ "description" ] = json!( BULK_SHARED_DOC );
	json!( {
		"type": "object",
		"additionalProperties": false,
		"required": [ "items" ],
		"properties": {
			"items": {
				"type": "array",
				"description": BULK_ITEMS_DOC,
				"minItems": 1,
				"maxItems": BULK_MAX_ITEMS,
				"items": closed( item ),
			},
			"shared": shared,
		},
	} )
}

fn bulk_reply( builder: &mut Builder ) -> Value {
	builder.named( "BulkReply" , |b| {
		let result = b.named( "BulkResult" , |_| {
			json!( {
				"type": "object",
				"required": [ "index" , "ok" ],
				"properties": {
					"index": {
						"type": "integer",
						"description": "The item's place in items, from 0.",
					},
					"ok": { "type": "boolean" },
					"status": {
						"type": "integer",
						"description": "When it failed: the status the route would have answered.",
					},
					"error": {
						"type": "string",
						"description": "When it failed: the route's words for why.",
					},
					"request_id": {
						"type": "string",
						"description": "On a 5xx: the reference that finds this failure in the log.",
					},
					"reply": {
						"type": "object",
						"description": "When it worked: the route's own reply, if it has one.",
					},
				},
			} )
		} );
		json!( {
			"type": "object",
			"required": [ "done" , "failed" , "results" ],
			"properties": {
				"done": { "type": "integer" , "description": "How many items worked." },
				"failed": { "type": "integer" , "description": "How many did not." },
				"results": {
					"type": "array",
					"description": "One per item, in the order they were sent.",
					"items": result,
				},
			},
		} )
	} )
}

fn error_schemas( builder: &mut Builder ) {
	builder.named( "Error" , |_| {
		json!( {
			"type": "object",
			"required": [ "error" ],
			"properties": {
				"error": { "type": "string" },
				"code": {
					"type": "string",
					"description": "On a 4xx: why, for a program to branch on (error is for a \
                        person). The list is closed.",
					"enum": [
						"not_authenticated" , "not_admin" , "view_only" , "session_only",
						"owner_required" , "owner_protected" , "key_minting_off" , "service_account",
						"not_found" , "invalid" , "conflict" , "rate_limited" , "forbidden",
						"bad_bundle" , "format_unsupported" , "app_mismatch" , "unknown_part",
						"too_large" , "maintenance",
					],
				},
				"field": {
					"type": "string",
					"description": "On a 400 about one field: its name.",
				},
				"request_id": {
					"type": "string",
					"description": "On a 5xx: the reference that finds this failure in the log.",
				},
			},
		} )
	} );
	builder.named( "Maintenance" , |_| {
		json!( {
			"type": "object",
			"required": [ "code" , "error" , "maintenance" ],
			"properties": {
				"code": { "type": "string" , "enum": [ "maintenance" ] },
				"error": { "type": "string" },
				"maintenance": { "type": "string" , "enum": [ "read_only" , "full" ] },
			},
		} )
	} );
}

fn json_content( schema: Value ) -> Value {
	json!( { "application/json": { "schema": schema } } )
}

/// A body or reply the handler reads or writes itself: bytes, text, or a JSON
/// object the reference leaves undescribed.
fn raw_schema( kind: &str ) -> Value {
	match kind {
		"application/json" => json!( { "type": "object" } ),
		"application/octet-stream" | "application/x-transfer+gzip" => {
			json!( { "type": "string" , "format": "binary" } )
		}
		_ => json!( { "type": "string" } ),
	}
}
