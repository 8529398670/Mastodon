//! `language.yaml`: every piece of text the UI shows (OVR-4, UI-29 to UI-35).
//!
//! The file is read once at start. The first file that exists of the
//! caller's list is used (CFG-51); with none on disk the copy built into the
//! binary is.

use std::collections::HashMap;
use std::path::PathBuf;

use include_dir::{ Dir , include_dir };
use saphyr_parser::{ Event , Parser , ScalarStyle };
use serde_json::{ Map , Number , Value };

static CONFIG: Dir = include_dir!( "$CARGO_MANIFEST_DIR/config" );

/// Where the text came from.
#[derive( Debug , Clone , PartialEq , Eq )]
pub enum Source {
	File( PathBuf ),
	Embedded,
}

#[derive( Debug , thiserror::Error )]
pub enum LanguageError {
	#[error( "could not read {path}: {source}" )]
	Read { path: PathBuf , source: std::io::Error },
	#[error( "could not parse language.yaml: {0}" )]
	Parse( String ),
}

#[derive( Debug , Clone )]
pub struct Language {
	tree: Value,
	json: Vec<u8>,
	#[cfg_attr( not( test ) , allow( dead_code ) )] // tests assert which file was picked
	source: Source,
}

impl Language {
	/// The first of `candidates` that exists on disk, else the embedded copy.
	/// The caller lists them in the order of CFG-51: `server.language_file`,
	/// `<app dir>/language.yaml`, `language.yaml` beside `config.yaml`.
	pub fn load( candidates: &[ PathBuf ] ) -> Result<Language , LanguageError> {
		for path in candidates {
			if path.is_file() {
				let text = std::fs::read_to_string( path )
					.map_err( |source| LanguageError::Read { path: path.clone() , source } )?;
				return Language::parse( &text , Source::File( path.clone() ) );
			}
		}
		Language::embedded()
	}

	/// The copy that ships with the build. Empty when the build has none
	/// (a template that has not been given its frontend yet).
	pub fn embedded() -> Result<Language , LanguageError> {
		match CONFIG.get_file( "language.yaml" ).and_then( |file| file.contents_utf8() ) {
			Some( text ) => Language::parse( text , Source::Embedded ),
			None => Language::parse( "{}" , Source::Embedded ),
		}
	}

	pub fn parse( text: &str , source: Source ) -> Result<Language , LanguageError> {
		let tree = parse_yaml( text ).map_err( LanguageError::Parse )?;
		let tree = match tree {
			Value::Object( _ ) => tree,
			Value::Null => Value::Object( Map::new() ),
			_ => return Err( LanguageError::Parse( "the top level must be a mapping".into() ) ),
		};
		let json = serde_json::to_vec( &tree ).expect( "a JSON value always serializes" );
		Ok( Language { tree , json , source } )
	}

	#[cfg( test )]
	pub fn source( &self ) -> &Source {
		&self.source
	}

	/// The whole tree as JSON, what `GET /api/language` answers with. It is
	/// made once, at load.
	pub fn json( &self ) -> &[ u8 ] {
		&self.json
	}

	/// The text at a dotted key such as `error_page.home`. `""` for anything
	/// missing or not a string: "absent on purpose" and "misspelled" both
	/// show nothing rather than a key name.
	pub fn get( &self , key: &str ) -> &str {
		let mut at = &self.tree;
		for part in key.split( '.' ) {
			match at.get( part ) {
				Some( next ) => at = next,
				None => return "",
			}
		}
		at.as_str().unwrap_or( "" )
	}
}

/// `{name}` placeholders filled in one pass.
pub fn fill( text: &str , params: &[ ( &str , &str ) ] ) -> String {
	let mut out = String::with_capacity( text.len() );
	let mut rest = text;
	while let Some( open ) = rest.find( '{' ) {
		out.push_str( &rest[ ..open ] );
		let after = &rest[ open + 1.. ];
		match after.find( '}' ) {
			Some( close ) => {
				let name = &after[ ..close ];
				match params.iter().find( |( known , _ )| *known == name ) {
					Some( ( _ , value ) ) => out.push_str( value ),
					None => {
						out.push( '{' );
						out.push_str( name );
						out.push( '}' );
					}
				}
				rest = &after[ close + 1.. ];
			}
			None => {
				out.push_str( &rest[ open.. ] );
				rest = "";
			}
		}
	}
	out.push_str( rest );
	out
}

// ---- YAML to JSON ----

enum Open {
	Sequence( Vec<Value> , usize ),
	Mapping( Map<String , Value> , Option<String> , usize ),
}

fn parse_yaml( text: &str ) -> Result<Value , String> {
	let mut stack: Vec<Open> = Vec::new();
	let mut anchors: HashMap<usize , Value> = HashMap::new();
	let mut root = Value::Null;
	for item in Parser::new_from_str( text ) {
		let ( event , span ) = item.map_err( |err| err.to_string() )?;
		let finished: Option<( Value , usize )> = match event {
			Event::Scalar( text , style , anchor , _tag ) => Some( ( scalar_value( &text , style ) , anchor ) ),
			Event::Alias( anchor ) => {
				let value = anchors.get( &anchor ).cloned().ok_or_else( || {
					format!( "line {}: an alias to an anchor that does not exist" , span.start.line() )
				} )?;
				Some( ( value , 0 ) )
			}
			Event::SequenceStart( anchor , _ ) => {
				stack.push( Open::Sequence( Vec::new() , anchor ) );
				None
			}
			Event::MappingStart( anchor , _ ) => {
				stack.push( Open::Mapping( Map::new() , None , anchor ) );
				None
			}
			Event::SequenceEnd => match stack.pop() {
				Some( Open::Sequence( items , anchor ) ) => Some( ( Value::Array( items ) , anchor ) ),
				_ => return Err( "unbalanced sequence".into() ),
			},
			Event::MappingEnd => match stack.pop() {
				Some( Open::Mapping( map , _ , anchor ) ) => Some( ( Value::Object( map ) , anchor ) ),
				_ => return Err( "unbalanced mapping".into() ),
			},
			_ => None,
		};
		let Some( ( value , anchor ) ) = finished else { continue };
		if anchor != 0 {
			anchors.insert( anchor , value.clone() );
		}
		match stack.last_mut() {
			None => root = value,
			Some( Open::Sequence( items , _ ) ) => items.push( value ),
			Some( Open::Mapping( map , key , _ ) ) => match key.take() {
				None => *key = Some( key_text( &value ) ),
				Some( name ) => {
					map.insert( name , value );
				}
			},
		}
	}
	Ok( root )
}

fn key_text( value: &Value ) -> String {
	match value {
		Value::String( text ) => text.clone(),
		Value::Null => "null".into(),
		other => other.to_string(),
	}
}

/// A scalar as YAML's core schema reads it: a plain `true`, `12` or `~` is
/// not a string, anything quoted is.
fn scalar_value( text: &str , style: ScalarStyle ) -> Value {
	if style != ScalarStyle::Plain {
		return Value::String( text.to_string() );
	}
	match text {
		"" | "~" | "null" | "Null" | "NULL" => return Value::Null,
		"true" | "True" | "TRUE" => return Value::Bool( true ),
		"false" | "False" | "FALSE" => return Value::Bool( false ),
		_ => {}
	}
	let digits = text.strip_prefix( [ '-' , '+' ] ).unwrap_or( text );
	if !digits.is_empty() && digits.bytes().all( |byte| byte.is_ascii_digit() ) {
		if let Ok( number ) = text.parse::<i64>() {
			return Value::Number( number.into() );
		}
	} else if digits.contains( '.' )
		&& digits.bytes().all( |byte| byte.is_ascii_digit() || byte == b'.' )
		&& let Ok( number ) = text.parse::<f64>()
		&& let Some( number ) = Number::from_f64( number )
	{
		return Value::Number( number );
	}
	Value::String( text.to_string() )
}

#[cfg( test )]
mod tests {
	use super::*;

	fn language( text: &str ) -> Language {
		Language::parse( text , Source::Embedded ).unwrap()
	}

	#[test]
	fn a_dotted_key_finds_its_text() {
		let lang = language( "app:\n  title: \"My App\"\n  deep:\n    key: x\n" );
		assert_eq!( lang.get( "app.title" ) , "My App" );
		assert_eq!( lang.get( "app.deep.key" ) , "x" );
	}

	#[test]
	fn anything_missing_or_not_text_is_empty() {
		let lang = language( "a:\n  b: 3\n  c: [1, 2]\n  d: \"\"\n" );
		for key in [ "a.b" , "a.c" , "a" , "a.d" , "a.nope" , "nope.x" , "a.b.c" , "" ] {
			assert_eq!( lang.get( key ) , "" , "{key:?}" );
		}
	}

	#[test]
	fn placeholders_are_filled_in_one_pass() {
		let text = fill( "{name} has {n} items {missing}" , &[ ( "name" , "{n}" ) , ( "n" , "3" ) ] );
		assert_eq!( text , "{n} has 3 items {missing}" );
	}

	#[test]
	fn an_unclosed_brace_is_kept() {
		assert_eq!( fill( "a { b" , &[ ( "b" , "x" ) ] ) , "a { b" );
	}

	#[test]
	fn the_json_is_the_whole_tree() {
		let lang =
			language( "a:\n  b: one\n  c: \"2\"\nn: 5\nflag: true\nnothing:\nlist:\n  - x\n  - y\n" );
		let json: Value = serde_json::from_slice( lang.json() ).unwrap();
		assert_eq!( json[ "a" ][ "b" ] , "one" );
		assert_eq!( json[ "a" ][ "c" ] , "2" );
		assert_eq!( json[ "n" ] , 5 );
		assert_eq!( json[ "flag" ] , true );
		assert!( json[ "nothing" ].is_null() );
		assert_eq!( json[ "list" ] , serde_json::json!( [ "x" , "y" ] ) );
	}

	#[test]
	fn anchors_and_aliases_are_followed() {
		let lang = language( "a: &x\n  k: v\nb: *x\n" );
		assert_eq!( lang.get( "b.k" ) , "v" );
	}

	#[test]
	fn a_file_that_does_not_parse_is_an_error() {
		assert!( Language::parse( "a: [unclosed" , Source::Embedded ).is_err() );
		assert!( Language::parse( "- a\n- b\n" , Source::Embedded ).is_err() );
	}

	#[test]
	fn the_first_file_that_exists_wins() {
		let dir = tempfile::tempdir().unwrap();
		let second = dir.path().join( "second.yaml" );
		let third = dir.path().join( "third.yaml" );
		std::fs::write( &second , "app:\n  title: second\n" ).unwrap();
		std::fs::write( &third , "app:\n  title: third\n" ).unwrap();
		let lang =
			Language::load( &[ dir.path().join( "missing.yaml" ) , second.clone() , third ] ).unwrap();
		assert_eq!( lang.get( "app.title" ) , "second" );
		assert_eq!( lang.source() , &Source::File( second ) );
	}

	#[test]
	fn with_no_file_on_disk_the_embedded_copy_is_used() {
		let dir = tempfile::tempdir().unwrap();
		let lang = Language::load( &[ dir.path().join( "missing.yaml" ) ] ).unwrap();
		assert_eq!( lang.source() , &Source::Embedded );
	}

	#[test]
	fn the_shipped_language_file_parses_and_has_the_error_page_group() {
		let text = include_str!( "../config/language.yaml" );
		let lang = language( text );
		assert!( !lang.get( "error_page.not_found_title" ).is_empty() );
		assert!( !lang.get( "error_page.home" ).is_empty() );
	}
}
