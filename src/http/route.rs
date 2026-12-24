//! The declared routes: finding one, and running it the same way whichever
//! door the call came through: the web, a bulk request or an MCP tool
//! (HTTP-2, HTTP-21, MCP-8).

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{ Map , Value , json };

use super::{ Ctx , Response };
use crate::apidoc::{ Access , ApiType , Input , RouteDoc , bulk_input };
use crate::errors::{ Error , Refusal , Result , as_refusal };
use crate::security::guards;

pub type Values = Map<String , Value>;
type Run = fn( &Ctx , Values , bool ) -> Result<Reply>;

/// One `#[route(...)]`.
pub struct Route {
	pub doc: RouteDoc,
	pub run: Run,
	/// What its MCP tool runs, when that is not the handler itself.
	pub call: Option<Run>,
	/// What has to hold besides its access, role and feature.
	pub guards: &'static [ fn( &Ctx ) -> Result<()> ],
}

inventory::collect!( Route );

/// What a handler came back with.
pub enum Reply {
	/// A value, sent as JSON with the route's own status.
	Value( Value ),
	/// A reply the handler wrote itself.
	Written( Response ),
}

/// Reads the input, runs the handler and encodes its value. The `route` macro
/// writes the call.
pub fn serve<I , O>(
	c: &Ctx,
	values: Values,
	strict: bool,
	handler: impl FnOnce( &Ctx , I ) -> Result<O>,
) -> Result<Reply>
where
	I: ApiType + DeserializeOwned + 'static,
	O: Serialize,
{
	let input = Input::of::<I>().decode( values , strict ).map_err( Refusal::from )?;
	Ok( Reply::Value( serde_json::to_value( handler( c , input )? )? ) )
}

/// [`serve`] for a handler that writes its own reply.
pub fn serve_raw<I>(
	c: &Ctx,
	values: Values,
	strict: bool,
	handler: impl FnOnce( &Ctx , I ) -> Result<Response>,
) -> Result<Reply>
where
	I: ApiType + DeserializeOwned + 'static,
{
	let input = Input::of::<I>().decode( values , strict ).map_err( Refusal::from )?;
	handler( c , input ).map( Reply::Written )
}

/// Where a request goes: a route, its bulk twin, or nowhere.
#[derive( Clone )]
pub struct Match {
	pub route: &'static Route,
	pub is_bulk: bool,
	/// The path's parameters, decoded, by name.
	pub parameters: Vec<( String , String )>,
}

pub enum Found {
	Route( Match ),
	/// The path exists, for other methods.
	OtherMethod,
	Nothing,
}

struct Entry {
	method: &'static str,
	/// `Err` holds a parameter's name.
	parts: Vec<Result<String , String>>,
	route: &'static Route,
	is_bulk: bool,
}

/// Every route of the app, ready to be looked up.
pub struct Routes {
	entries: Vec<Entry>,
}

impl Routes {
	/// Collects the declared routes.
	pub fn collect() -> Routes {
		let mut entries = Vec::new();
		for route in inventory::iter::<Route> {
			let op = &route.doc.op;
			entries.push( Entry { method: op.method , parts: split( op.path ) , route , is_bulk: false } );
			if let Some( path ) = op.bulk_twin() {
				entries.push( Entry { method: "POST" , parts: split( &path ) , route , is_bulk: true } );
			}
		}
		// A path written out wins over one with a parameter in its place.
		entries.sort_by_key( |entry| {
			entry.parts.iter().map( |part| part.is_err() ).collect::<Vec<_>>()
		} );
		Routes { entries }
	}

	/// The declared routes in the order the reference files list them. Those of
	/// another protocol are in that protocol's documents instead.
	pub fn declared() -> Vec<&'static Route> {
		let mut routes: Vec<_> = inventory::iter::<Route>
			.into_iter()
			.filter( |route| route.doc.op.wire.is_none() )
			.collect();
		routes.sort_by_key( |route| ( route.doc.op.path , route.doc.op.method ) );
		routes
	}

	/// The route for a request. HEAD is answered as GET. Letter case and a
	/// trailing slash do not matter in the route's own words, so no spelling
	/// gets around a rule that compares paths.
	pub fn find( &self , method: &str , path: &str ) -> Found {
		let method = if method == "HEAD" { "GET" } else { method };
		let trimmed = if path.len() > 1 { path.trim_end_matches( '/' ) } else { path };
		let parts: Vec<_> = trimmed.split( '/' ).skip( 1 ).collect();
		let mut other_method = false;
		for entry in &self.entries {
			let Some( parameters ) = entry.matches( &parts ) else { continue };
			if entry.method == method {
				let ( route , is_bulk ) = ( entry.route , entry.is_bulk );
				return Found::Route( Match { route , is_bulk , parameters } );
			}
			other_method = true;
		}
		if other_method { Found::OtherMethod } else { Found::Nothing }
	}
}

impl Entry {
	fn matches( &self , parts: &[ &str ] ) -> Option<Vec<( String , String )>> {
		if parts.len() != self.parts.len() {
			return None;
		}
		let mut parameters = Vec::new();
		for ( own , part ) in self.parts.iter().zip( parts ) {
			match own {
				Ok( word ) if word.eq_ignore_ascii_case( part ) => {}
				Ok( _ ) => return None,
				Err( _ ) if part.is_empty() => return None,
				Err( name ) => {
					let value =
						percent_encoding::percent_decode_str( part ).decode_utf8().ok()?.into_owned();
					parameters.push( ( name.clone() , value ) );
				}
			}
		}
		Some( parameters )
	}
}

fn split( path: &str ) -> Vec<Result<String , String>> {
	path.split( '/' )
		.skip( 1 )
		.map( |part| match part.strip_prefix( '{' ).and_then( |part| part.strip_suffix( '}' ) ) {
			Some( name ) => Err( name.to_string() ),
			None => Ok( part.to_string() ),
		} )
		.collect()
}

/// Answers a web request to a declared route: may this caller, is it really
/// their page asking, what did they send, and then the handler.
pub fn answer( c: &Ctx , found: &Match ) -> Result<Response> {
	let op = &found.route.doc.op;
	if let Some( protocol ) = op.wire {
		return super::wire::answer( c , found , protocol );
	}
	guards::check( c , found.route )?;
	if op.access == Access::Public && op.method == "POST" {
		guards::same_origin( c )?;
	}
	let mut values = Values::new();
	if op.body_type.is_none() && op.raw_body.is_none() && !op.reads() {
		values = c.json_body()?;
	}
	let sent = values.remove( "csrf_token" );
	if op.checks_csrf() {
		let sent = match op.body_type {
			Some( _ ) => c.header( "x-csrf-token" ).map( str::to_string ),
			None => sent.and_then( |token| token.as_str().map( str::to_string ) ),
		};
		guards::csrf( c , sent.as_deref().unwrap_or_default() )?;
	}
	if found.is_bulk {
		return Ok( Response::json( 200 , &run_bulk( c , found.route , values )? ) );
	}
	let input = ( found.route.doc.input )();
	let parameter = |name: &str| {
		found.parameters.iter().find( |( own , _ )| own == name ).map( |( _ , value )| value.as_str() )
	};
	input.read_url( &mut values , parameter , |name| c.query( name ) ).map_err( Refusal::from )?;
	Ok( match ( found.route.run )( c , values , false )? {
		Reply::Written( response ) => response,
		Reply::Value( Value::Null ) => Response::new( op.status ),
		Reply::Value( value ) => Response::json( op.status , &value ),
	} )
}

/// Runs a route for a caller that has its arguments as one object: an MCP
/// tool. The same guards decide.
pub fn call( c: &Ctx , route: &Route , is_bulk: bool , values: Values ) -> Result<Value> {
	guards::check( c , route )?;
	if is_bulk {
		return run_bulk( c , route , values );
	}
	match route.call.unwrap_or( route.run )( c , values , true )? {
		Reply::Value( value ) => Ok( value ),
		Reply::Written( _ ) => Err( anyhow::anyhow!( "{} has no value to answer" , route.doc.op.address() ) ),
	}
}

/// Runs a route once per item (HTTP-21). One failing does not stop the rest.
fn run_bulk( c: &Ctx , route: &Route , values: Values ) -> Result<Value> {
	let items = bulk_input( ( route.doc.input )() , values ).map_err( Refusal::from )?;
	let ( mut done , mut results ) = ( 0 , Vec::with_capacity( items.len() ) );
	for ( index , item ) in items.into_iter().enumerate() {
		// An item may change what the caller is allowed: each one asks again.
		let ran = c.reload().and_then( |()| guards::check( c , route ) );
		let mut result = json!( { "index": index , "ok": true } );
		match ran.and_then( |()| ( route.run )( c , item , true ) ) {
			Ok( reply ) => {
				done += 1;
				if let Reply::Value( value ) = reply
					&& !value.is_null()
				{
					result[ "reply" ] = value;
				}
			}
			Err( err ) => {
				result[ "ok" ] = false.into();
				match as_refusal( &err ).filter( |refusal| refusal.status < 500 ) {
					Some( refusal ) => {
						result[ "status" ] = refusal.status.into();
						result[ "error" ] = refusal.message.clone().into();
					}
					None => {
						c.report( &err );
						result[ "status" ] = 500.into();
						result[ "error" ] = "internal error".into();
						result[ "request_id" ] = c.id.clone().into();
					}
				}
			}
		}
		results.push( result );
	}
	Ok( json!( { "done": done , "failed": results.len() - done , "results": results } ) )
}

/// The reply to a failed request (HTTP-17, HTTP-18): a refusal in its own
/// words, anything else as a 500 that says nothing but its request id.
pub fn failed( c: &Ctx , err: &Error ) -> Response {
	let refusal = as_refusal( err );
	if refusal.is_none_or( |refusal| refusal.status >= 500 && refusal.sent_code().is_none() ) {
		c.report( err );
		let body = json!( { "error": "internal error" , "request_id": c.id } );
		return Response::json( 500 , &body );
	}
	let refusal = refusal.expect( "anything else was answered above" );
	let mut body = refusal.body();
	if refusal.status >= 500 {
		body[ "request_id" ] = c.id.clone().into();
	}
	let mut response = Response::json( refusal.status , &body );
	if let Some( seconds ) = refusal.retry_after {
		response = response.header( axum::http::header::RETRY_AFTER , seconds.to_string() );
	}
	response
}

