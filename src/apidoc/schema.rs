//! Rust types as JSON Schema. `#[schema]` writes the implementations for an
//! app's own types; the ones here are for the types fields are made of.

use std::collections::BTreeMap;

use serde_json::{ Map , Value , json };

use crate::time::Time;

/// A type the API takes or answers with.
pub trait ApiType {
	/// The type's schema where it is used: a `$ref` for a named one.
	fn schema( b: &mut Builder ) -> Value;

	/// A struct's fields. Empty for anything else.
	fn fields( _: &mut Builder ) -> Vec<Field> {
		Vec::new()
	}
}

/// Where a request's field comes from.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Place {
	Body,
	Path,
	Query,
}

/// One field of a struct, as `#[schema]` describes it.
#[derive( Debug , Clone )]
pub struct Field {
	/// Its JSON name, and its name as an MCP argument.
	pub name: &'static str,
	/// Its name in the URL.
	pub wire: &'static str,
	pub place: Place,
	pub required: bool,
	/// The 400 when it is missing or breaks a limit.
	pub error: Option<&'static str>,
	pub schema: Value,
}

/// Collects the named schemas a document refers to while it is written.
#[derive( Debug , Default )]
pub struct Builder {
	pub components: Map<String , Value>,
}

impl Builder {
	/// A reference to `name`, which `write` describes the first time.
	pub fn named( &mut self , name: &str , write: impl FnOnce( &mut Builder ) -> Value ) -> Value {
		if !self.components.contains_key( name ) {
			// The place is taken first: a type may hold itself.
			self.components.insert( name.to_string() , Value::Null );
			let schema = write( self );
			self.components.insert( name.to_string() , schema );
		}
		json!( { "$ref": format!( "#/components/schemas/{name}" ) } )
	}

	/// `schema` with every reference written out, so it stands alone. A key
	/// beside a `$ref`, such as a field's own description, wins.
	pub fn resolve( &self , schema: &Value ) -> Value {
		self.resolve_inside( schema , &mut Vec::new() )
	}

	fn resolve_inside( &self , schema: &Value , open: &mut Vec<String> ) -> Value {
		match schema {
			Value::Object( source ) => {
				let Some( name ) = source
					.get( "$ref" )
					.and_then( Value::as_str )
					.map( |target| target.rsplit( '/' ).next().unwrap_or_default().to_string() )
				else {
					return source
						.iter()
						.map( |( key , value )| ( key.clone() , self.resolve_inside( value , open ) ) )
						.collect::<Map<_ , _>>()
						.into();
				};
				if open.contains( &name ) {
					return schema.clone();
				}
				let mut merged = self
					.components
					.get( &name )
					.and_then( Value::as_object )
					.cloned()
					.unwrap_or_default();
				merged.extend(
					source
						.iter()
						.filter( |( key , _ )| *key != "$ref" )
						.map( |( k , v )| ( k.clone() , v.clone() ) ),
				);
				open.push( name );
				let resolved = self.resolve_inside( &Value::Object( merged ) , open );
				open.pop();
				resolved
			}
			Value::Array( items ) => {
				items.iter().map( |item| self.resolve_inside( item , open ) ).collect()
			}
			other => other.clone(),
		}
	}
}

/// The schema of a struct with these fields.
pub fn object( fields: Vec<Field> ) -> Value {
	let mut required: Vec<_> =
		fields.iter().filter( |field| field.required ).map( |field| field.name ).collect();
	required.sort_unstable();
	let properties: Map<_ , _> =
		fields.into_iter().map( |field| ( field.name.to_string() , field.schema ) ).collect();
	let mut schema = json!( { "type": "object" } );
	if !properties.is_empty() {
		schema[ "properties" ] = properties.into();
	}
	if !required.is_empty() {
		schema[ "required" ] = json!( required );
	}
	schema
}

/// A string that is one of `words`.
pub fn words( words: &[ &str ] ) -> Value {
	json!( { "type": "string" , "enum": words } )
}

pub fn one_of( variants: Vec<Value> ) -> Value {
	json!( { "oneOf": variants } )
}

pub fn describe( mut schema: Value , description: &str ) -> Value {
	schema[ "description" ] = json!( description );
	schema
}

/// A field's schema: its type's, with the field's own description and limits.
pub fn field_schema(
	mut schema: Value,
	description: &str,
	limits: &[ ( &str , Value ) ],
	may_be_null: bool,
) -> Value {
	let ( about , limits ): ( Vec<_> , Vec<_> ) =
		limits.iter().partition( |( name , _ )| *name == "x-feature" );
	for ( name , value ) in limits {
		schema[ name ] = value.clone();
	}
	if may_be_null {
		schema = nullable( schema );
	}
	for ( name , value ) in about {
		schema[ name ] = value.clone();
	}
	if !description.is_empty() {
		schema = describe( schema , description );
	}
	schema
}

/// Lets a value be `null` too: a scalar's type becomes a pair, anything else
/// is one of it or null.
pub fn nullable( mut schema: Value ) -> Value {
	if let Some( kind @ ( "string" | "integer" | "number" | "boolean" ) ) = schema[ "type" ].as_str() {
		schema[ "type" ] = json!( [ kind , "null" ] );
		return schema;
	}
	if schema[ "type" ].is_array() {
		return schema;
	}
	let description = schema.as_object_mut().and_then( |schema| schema.remove( "description" ) );
	let mut result = json!( { "oneOf": [ schema , { "type": "null" } ] } );
	if let Some( description ) = description {
		result[ "description" ] = description;
	}
	result
}

/// Whether a field marked `omit` is left out of a reply.
pub fn is_empty<T: Default + PartialEq>( value: &T ) -> bool {
	*value == T::default()
}

/// Nothing: a route with no input, or one that answers with its status alone.
impl ApiType for () {
	fn schema( _: &mut Builder ) -> Value {
		Value::Null
	}
}

impl ApiType for Value {
	fn schema( _: &mut Builder ) -> Value {
		json!( {} )
	}
}

impl ApiType for Map<String , Value> {
	fn schema( _: &mut Builder ) -> Value {
		json!( { "type": "object" } )
	}
}

impl ApiType for Time {
	fn schema( _: &mut Builder ) -> Value {
		json!( { "type": "string" , "format": "date-time" } )
	}
}

impl<T: ApiType> ApiType for Option<T> {
	fn schema( b: &mut Builder ) -> Value {
		nullable( T::schema( b ) )
	}
}

impl<T: ApiType> ApiType for Box<T> {
	fn schema( b: &mut Builder ) -> Value {
		T::schema( b )
	}

	fn fields( b: &mut Builder ) -> Vec<Field> {
		T::fields( b )
	}
}

impl<T: ApiType> ApiType for Vec<T> {
	fn schema( b: &mut Builder ) -> Value {
		json!( { "type": "array" , "items": T::schema( b ) } )
	}
}

impl<T: ApiType> ApiType for BTreeMap<String , T> {
	fn schema( b: &mut Builder ) -> Value {
		json!( { "type": "object" , "additionalProperties": T::schema( b ) } )
	}
}

macro_rules! scalars {
	( $word:literal: $( $kind:ty ) , * ) => {
		$( impl ApiType for $kind {
			fn schema( _: &mut Builder ) -> Value {
				json!( { "type": $word } )
			}
		} )*
	};
}

scalars!( "string": String );
scalars!( "boolean": bool );
scalars!( "integer": i64 , u64 , i32 , u32 , u16 , usize );
scalars!( "number": f64 );
