//! Checking a request against the type a route takes (HTTP-2): every field is
//! known, there when it has to be, of the right type and inside its limits,
//! before the handler sees any of it.

use std::any::TypeId;
use std::collections::HashMap;
use std::sync::{ LazyLock , Mutex };

use regex::Regex;
use serde::de::DeserializeOwned;
use serde_json::{ Map , Value };

use super::schema::{ ApiType , Builder , Place };
use crate::errors::{ Refusal , invalid };

const MALFORMED: &str = "malformed request body";

/// Why a request was refused before its handler ran: always a 400.
#[derive( Debug , Clone , PartialEq , Eq )]
pub struct Fault {
	pub message: String,
	/// The one field it is about, when it is about one.
	pub field: Option<String>,
	/// The request itself is wrong (not an object, a wrong type, an unknown
	/// name), rather than a value in it.
	pub malformed: bool,
}

impl Fault {
	pub fn malformed() -> Fault {
		Fault { message: MALFORMED.into() , field: None , malformed: true }
	}

	fn unknown( name: &str ) -> Fault {
		Fault {
			message: format!( "unknown field: {name}" ),
			field: Some( name.to_string() ),
			malformed: true,
		}
	}
}

impl From<Fault> for Refusal {
	fn from( fault: Fault ) -> Refusal {
		let refusal = Refusal { malformed: fault.malformed , ..invalid( fault.message ) };
		match &fault.field {
			Some( field ) => refusal.field( field ),
			None => refusal,
		}
	}
}

/// What a route takes, field by field, with every schema written out.
pub struct Input {
	pub fields: Vec<InputField>,
}

pub struct InputField {
	pub name: &'static str,
	pub wire: &'static str,
	pub place: Place,
	pub required: bool,
	pub schema: Value,
	error: Option<&'static str>,
}

static KNOWN: LazyLock<Mutex<HashMap<TypeId , &'static Input>>> = LazyLock::new( Mutex::default );

impl Input {
	/// The description of `T`, worked out once.
	pub fn of<T: ApiType + 'static>() -> &'static Input {
		let mut known = KNOWN.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
		known.entry( TypeId::of::<T>() ).or_insert_with( || {
			let mut builder = Builder::default();
			let fields = T::fields( &mut builder );
			let fields = fields
				.into_iter()
				.map( |field| InputField {
					name: field.name,
					wire: field.wire,
					place: field.place,
					required: field.required,
					schema: builder.resolve( &field.schema ),
					error: field.error,
				} )
				.collect();
			Box::leak( Box::new( Input { fields } ) )
		} )
	}

	fn field( &self , name: &str ) -> Option<&InputField> {
		self.fields.iter().find( |field| field.name == name )
	}

	/// Adds the fields that come from the URL to the body's.
	pub fn read_url<'v>(
		&self,
		values: &mut Map<String , Value>,
		path: impl Fn( &str ) -> Option<&'v str>,
		query: impl Fn( &str ) -> Option<&'v str>,
	) -> Result<() , Fault> {
		for field in &self.fields {
			let text = match field.place {
				Place::Body => continue,
				Place::Path => path( field.wire ),
				Place::Query => query( field.wire ),
			};
			let Some( text ) = text else { continue };
			let value = field.from_text( text ).ok_or_else( || field.fault( "invalid" ) )?;
			values.insert( field.name.to_string() , value );
		}
		Ok( () )
	}

	/// Checks `values` and reads them as `T`. `strict` is for a caller that
	/// sends every field in one object, the URL's included (MCP, bulk): there
	/// a wrong type is a malformed request, wherever the field belongs.
	pub fn decode<T: DeserializeOwned>(
		&self,
		mut values: Map<String , Value>,
		strict: bool,
	) -> Result<T , Fault> {
		// The map is sorted, so the first unknown name is the same every time.
		if let Some( name ) = values.keys().find( |name| self.field( name ).is_none() ) {
			return Err( Fault::unknown( name ) );
		}
		for field in &self.fields {
			if !values.contains_key( field.name )
				&& let Some( fallback ) = field.schema.get( "default" )
			{
				values.insert( field.name.to_string() , fallback.clone() );
			}
			let Some( value ) = values.get( field.name ) else {
				if field.required && field.place != Place::Query {
					return Err( field.fault( "required" ) );
				}
				continue;
			};
			match inspect( &field.schema , value ) {
				Verdict::Fits => {}
				Verdict::WrongType if field.place != Place::Body && !strict => {
					return Err( field.fault( "invalid" ) );
				}
				Verdict::WrongType => return Err( Fault::malformed() ),
				Verdict::OutOfBounds => return Err( field.out_of_bounds() ),
			}
		}
		// Serde reads a type with no fields from null, and a struct from an object.
		let values = if self.fields.is_empty() { Value::Null } else { Value::Object( values ) };
		T::deserialize( values ).map_err( |_| Fault::malformed() )
	}
}

impl InputField {
	fn fault( &self , what: &str ) -> Fault {
		let message = match self.error {
			Some( error ) => error.to_string(),
			None => format!( "{} is {what}" , self.name ),
		};
		Fault { message , field: Some( self.name.to_string() ) , malformed: false }
	}

	fn out_of_bounds( &self ) -> Fault {
		let mut fault = self.fault( "invalid" );
		if let ( None , Some( words ) ) = ( self.error , self.schema[ "enum" ].as_array() ) {
			let words: Vec<_> = words
				.iter()
				.map( |word| word.as_str().map_or_else( || word.to_string() , str::to_string ) )
				.collect();
			fault.message = format!( "{} must be one of: {}" , self.name , words.join( ", " ) );
		}
		fault
	}

	/// A path or query value as the field's type.
	fn from_text( &self , text: &str ) -> Option<Value> {
		if is_type( &self.schema , "integer" ) {
			// Nothing in a URL counts below zero.
			return text.parse::<u64>().map( Value::from ).ok();
		}
		if is_type( &self.schema , "boolean" ) {
			return match text {
				"true" | "1" => Some( true.into() ),
				"false" | "0" => Some( false.into() ),
				_ => None,
			};
		}
		Some( text.into() )
	}
}

/// A bulk request's items, each with the shared fields under its own
/// (HTTP-21).
pub fn bulk_input(
	input: &Input,
	mut values: Map<String , Value>,
) -> Result<Vec<Map<String , Value>> , Fault> {
	if let Some( name ) = values.keys().find( |name| *name != "items" && *name != "shared" ) {
		return Err( Fault::unknown( name ) );
	}
	let Some( items ) = values.remove( "items" ) else {
		return Err( Fault {
			message: "items is required".into(),
			field: Some( "items".into() ),
			malformed: false,
		} );
	};
	let Value::Array( items ) = items else { return Err( Fault::malformed() ) };
	let shared = match values.remove( "shared" ) {
		None => Map::new(),
		Some( Value::Object( shared ) ) => shared,
		Some( _ ) => return Err( Fault::malformed() ),
	};
	if items.iter().any( |item| !item.is_object() ) {
		return Err( Fault::malformed() );
	}
	if items.is_empty() || items.len() > super::document::BULK_MAX_ITEMS {
		return Err( Fault {
			message: format!( "items must hold 1 to {} entries" , super::document::BULK_MAX_ITEMS ),
			field: Some( "items".into() ),
			malformed: false,
		} );
	}
	if let Some( name ) =
		shared.keys().find( |name| input.field( name ).is_none_or( |field| field.place != Place::Body ) )
	{
		return Err( Fault::unknown( &format!( "shared.{name}" ) ) );
	}
	Ok( items
		.into_iter()
		.map( |item| {
			let mut merged = shared.clone();
			if let Value::Object( item ) = item {
				merged.extend( item );
			}
			merged
		} )
		.collect() )
}

#[derive( Debug , Clone , Copy , PartialEq , Eq )]
enum Verdict {
	Fits,
	WrongType,
	OutOfBounds,
}

/// Holds a value against a schema: its type first, then its limits.
fn inspect( schema: &Value , value: &Value ) -> Verdict {
	if let Some( variants ) = schema[ "oneOf" ].as_array() {
		// Of several misses, the one that had the right type is the closer.
		let mut best = Verdict::WrongType;
		for variant in variants {
			match inspect( variant , value ) {
				Verdict::Fits => return Verdict::Fits,
				Verdict::OutOfBounds => best = Verdict::OutOfBounds,
				Verdict::WrongType => {}
			}
		}
		return best;
	}
	if !schema[ "type" ].is_null() && !fits_type( schema , value ) {
		return Verdict::WrongType;
	}
	if value.is_null() {
		return Verdict::Fits;
	}
	if schema[ "enum" ].as_array().is_some_and( |allowed| !allowed.contains( value ) ) {
		return Verdict::OutOfBounds;
	}
	let within = |size: f64 , least: &str , most: &str| {
		schema[ least ].as_f64().is_none_or( |least| size >= least )
			&& schema[ most ].as_f64().is_none_or( |most| size <= most )
	};
	let holds = match value {
		Value::String( text ) => {
			within( text.chars().count() as f64 , "minLength" , "maxLength" )
				&& schema[ "pattern" ].as_str().is_none_or( |pattern| matches( pattern , text ) )
		}
		Value::Number( number ) => within( number.as_f64().unwrap_or( f64::NAN ) , "minimum" , "maximum" ),
		Value::Array( items ) => within( items.len() as f64 , "minItems" , "maxItems" ),
		_ => true,
	};
	if !holds {
		return Verdict::OutOfBounds;
	}
	match value {
		Value::Array( items ) => first_miss( items.iter().map( |item| ( &schema[ "items" ] , item ) ) ),
		Value::Object( members ) => inspect_object( schema , members ),
		_ => Verdict::Fits,
	}
}

fn inspect_object( schema: &Value , members: &Map<String , Value> ) -> Verdict {
	let extra = &schema[ "additionalProperties" ];
	let Some( properties ) = schema[ "properties" ].as_object() else {
		return first_miss( members.values().map( |member| ( extra , member ) ) );
	};
	let required = schema[ "required" ].as_array().into_iter().flatten();
	if required.filter_map( Value::as_str ).any( |name| !members.contains_key( name ) ) {
		return Verdict::OutOfBounds;
	}
	if extra == &Value::Bool( false ) && members.keys().any( |name| !properties.contains_key( name ) ) {
		return Verdict::WrongType;
	}
	first_miss(
		members
			.iter()
			.filter_map( |( name , member )| properties.get( name ).map( |property| ( property , member ) ) ),
	)
}

fn first_miss<'v>( mut pairs: impl Iterator<Item = ( &'v Value , &'v Value )> ) -> Verdict {
	pairs
		.find_map( |( schema , value )| {
			Some( inspect( schema , value ) ).filter( |verdict| *verdict != Verdict::Fits )
		} )
		.unwrap_or( Verdict::Fits )
}

fn is_type( schema: &Value , wanted: &str ) -> bool {
	match &schema[ "type" ] {
		Value::String( kind ) => kind == wanted,
		Value::Array( kinds ) => kinds.iter().any( |kind| kind == wanted ),
		_ => false,
	}
}

fn fits_type( schema: &Value , value: &Value ) -> bool {
	match value {
		Value::Null => is_type( schema , "null" ),
		Value::Bool( _ ) => is_type( schema , "boolean" ),
		Value::Number( number ) => {
			is_type( schema , "number" ) || ( !number.is_f64() && is_type( schema , "integer" ) )
		}
		Value::String( _ ) => is_type( schema , "string" ),
		Value::Array( _ ) => is_type( schema , "array" ),
		Value::Object( _ ) => is_type( schema , "object" ),
	}
}

fn matches( pattern: &str , text: &str ) -> bool {
	static COMPILED: LazyLock<Mutex<HashMap<String , Regex>>> = LazyLock::new( Mutex::default );
	let mut compiled = COMPILED.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
	compiled
		.entry( pattern.to_string() )
		.or_insert_with( || Regex::new( pattern ).expect( "a route's pattern is a regular expression" ) )
		.is_match( text )
}
