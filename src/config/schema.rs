//! What `defaults.yaml` says about its own keys: their type, default, apply
//! mode (CFG-13, CFG-14) and help text (CFG-15), all read from the file and
//! its comments so nothing about a setting is written down twice.

use std::sync::OnceLock;

use super::SettingValue;
use super::yaml::{ self , Kind , Node , Quote };

/// The four types a key can have (CFG-9).
#[derive( Debug , Clone , Copy , PartialEq , Eq , PartialOrd , Ord )]
pub enum KeyType {
	Bool,
	Int,
	Text,
	List,
}

impl KeyType {
	/// The word the API and the Settings screen use.
	pub fn name( self ) -> &'static str {
		match self {
			KeyType::Bool => "bool",
			KeyType::Int => "int",
			KeyType::Text => "string",
			KeyType::List => "list",
		}
	}
}

/// When a changed value takes effect (CFG-13).
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Apply {
	Live,
	Restart,
	Scripts,
}

impl Apply {
	pub fn name( self ) -> &'static str {
		match self {
			Apply::Live => "live",
			Apply::Restart => "restart",
			Apply::Scripts => "scripts",
		}
	}
}

/// Keys that name a path: the Settings screen refuses them (CFG-33).
pub const FILE_ONLY: &[ &str ] = &[
	"server.app_dir",
	"server.static_dir",
	"server.language_file",
	"docker.data_dir",
	"build.output_dir",
];

/// Keys the container image pins (CFG-34, CFG-50).
pub const PINNED_BY_IMAGE: &[ &str ] = &[ "server.host" , "server.app_dir" ];

#[derive( Debug , Clone , PartialEq )]
pub struct KeySchema {
	/// `section.name`.
	pub path: String,
	pub section: String,
	pub name: String,
	pub kind: KeyType,
	pub default: SettingValue,
	pub apply: Apply,
	/// A tag was found in the comments. False means the safe `restart` was
	/// assumed, and the test suite fails until the key is tagged (CFG-14).
	pub tagged: bool,
	pub help: String,
	/// The comment lines directly above the key, each starting at its `#`,
	/// for the editor to copy when it adds the key (CFG-32).
	pub comment_above: Vec<String>,
	/// The comment at the end of the key's line, starting at its `#`.
	pub comment_trailing: Option<String>,
}

impl KeySchema {
	pub fn file_only( &self ) -> bool {
		FILE_ONLY.contains( &self.path.as_str() )
	}

	/// Refused by the Settings screen inside the container (CFG-34).
	pub fn locked_in_container( &self ) -> bool {
		self.apply == Apply::Scripts || PINNED_BY_IMAGE.contains( &self.path.as_str() )
	}
}

#[derive( Debug , Clone )]
pub struct SectionSchema {
	pub name: String,
	pub help: String,
	pub keys: Vec<KeySchema>,
}

#[derive( Debug , Clone )]
pub struct Schema {
	pub sections: Vec<SectionSchema>,
}

impl Schema {
	/// The schema of the embedded `defaults.yaml`.
	pub fn embedded() -> &'static Schema {
		static SCHEMA: OnceLock<Schema> = OnceLock::new();
		SCHEMA.get_or_init( || {
			Schema::build( super::defaults_text() ).expect( "the embedded defaults.yaml is valid" )
		} )
	}

	pub fn keys( &self ) -> impl Iterator<Item = &KeySchema> {
		self.sections.iter().flat_map( |section| section.keys.iter() )
	}

	pub fn key( &self , path: &str ) -> Option<&KeySchema> {
		self.keys().find( |key| key.path == path )
	}

	pub fn section( &self , name: &str ) -> Option<&SectionSchema> {
		self.sections.iter().find( |section| section.name == name )
	}

	/// Reads a defaults file.
	pub fn build( text: &str ) -> Result<Schema , String> {
		let text = without_markers( text );
		let tree = yaml::parse( &text ).map_err( |err| format!( "defaults.yaml: {err}" ) )?;
		let Some( sections ) = tree.entries() else {
			return Err( "defaults.yaml: no sections".into() );
		};
		let lines: Vec<&str> = text.lines().collect();
		let mut result = Vec::new();
		for section in sections {
			let name = &section.key;
			let Some( keys ) = section.value.entries() else {
				return Err( format!( "defaults.yaml: section {name} is not a mapping" ) );
			};
			let header_line = section.key_start.line - 1;
			let header_comments = comment_block_above( &lines , header_line );
			let mut built = Vec::new();
			for entry in keys {
				let path = format!( "{name}.{}" , entry.key );
				if path == "server.secret_key" {
					return Err( "defaults.yaml must not contain server.secret_key (CFG-4)".into() );
				}
				let line_index = entry.key_start.line - 1;
				let kind = infer_type( &entry.value );
				let default =
					decode_value( &path , &entry.value , kind )?.unwrap_or_else( || empty_of( kind ) );
				let own_block = comment_block_above( &lines , line_index );
				let trailing = trailing_comment( lines[ line_index ] , entry.key_end.col );
				// The run of key lines this one belongs to, for rule 3.
				let mut run_start = line_index;
				while run_start > header_line + 1 && is_key_line( lines[ run_start - 1 ] ) {
					run_start -= 1;
				}
				let run_block = comment_block_above( &lines , run_start );

				let from_trailing = trailing.as_deref().and_then( find_tag );
				let from_own = tag_in( &own_block );
				let from_run = if own_block.is_empty() { tag_in( &run_block ) } else { None };
				let from_section = tag_in( &header_comments );
				let found = from_trailing.or( from_own ).or( from_run ).or( from_section );

				let mut help_lines = own_block.clone();
				if own_block.is_empty() {
					help_lines = run_block.clone();
				}
				let mut help = help_text( &help_lines , trailing.as_deref() );
				if help.is_empty() {
					help = help_text( &header_comments , None );
				}
				built.push( KeySchema {
					path,
					section: name.clone(),
					name: entry.key.clone(),
					kind,
					default,
					apply: found.unwrap_or( Apply::Restart ),
					tagged: found.is_some(),
					help,
					comment_above: own_block,
					comment_trailing: trailing,
				} );
			}
			result.push( SectionSchema {
				name: name.clone(),
				help: help_text( &header_comments , None ),
				keys: built,
			} );
		}
		Ok( Schema { sections: result } )
	}
}

/// The text without the lines that open and close a feature's block, which say
/// nothing about the settings.
pub fn without_markers( text: &str ) -> String {
	let mut out = String::with_capacity( text.len() );
	for line in text.split_inclusive( '\n' ) {
		let body = line.trim();
		if body.starts_with( "# >>> feature:" ) || body.starts_with( "# <<< feature:" ) {
			continue;
		}
		out.push_str( line );
	}
	out
}

fn infer_type( default: &Node ) -> KeyType {
	match &default.kind {
		Kind::Seq { .. } => KeyType::List,
		Kind::Scalar { text , quote: Quote::Plain } => {
			if matches!( text.as_str() , "true" | "false" ) {
				KeyType::Bool
			} else if text.parse::<i64>().is_ok() {
				KeyType::Int
			} else {
				KeyType::Text
			}
		}
		_ => KeyType::Text,
	}
}

fn empty_of( kind: KeyType ) -> SettingValue {
	match kind {
		KeyType::Bool => SettingValue::Bool( false ),
		KeyType::Int => SettingValue::Int( 0 ),
		KeyType::Text => SettingValue::Text( String::new() ),
		KeyType::List => SettingValue::List( Vec::new() ),
	}
}

/// Reads one value as the type its key has (CFG-8, CFG-9). `None` is a key
/// written with no value, which reads as if the line were not there (CFG-7).
/// The message starts with the key (CFG-10).
pub fn decode_value(
	path: &str,
	node: &Node,
	kind: KeyType,
) -> Result<Option<SettingValue> , String> {
	let line = node.start.line;
	let found =
		|what: &str| format!( "{path}: expected {what}, found {} (line {line})" , node.describe() );
	match ( &node.kind , kind ) {
		( Kind::Null , KeyType::List ) => Ok( Some( SettingValue::List( Vec::new() ) ) ),
		( Kind::Null , _ ) => Ok( None ),
		( Kind::Scalar { text , quote } , KeyType::Bool ) => match ( quote , text.as_str() ) {
			( Quote::Plain , "true" | "True" | "TRUE" ) => Ok( Some( SettingValue::Bool( true ) ) ),
			( Quote::Plain , "false" | "False" | "FALSE" ) => Ok( Some( SettingValue::Bool( false ) ) ),
			_ => Err( format!( "{path}: expected true or false, found \"{text}\" (line {line})" ) ),
		},
		( Kind::Scalar { text , quote } , KeyType::Int ) => {
			let whole = text.strip_prefix( '+' ).unwrap_or( text );
			let digits = whole.strip_prefix( '-' ).unwrap_or( whole );
			match whole.parse::<i64>() {
				Ok( number )
					if *quote == Quote::Plain
						&& digits.bytes().all( |byte| byte.is_ascii_digit() ) =>
				{
					Ok( Some( SettingValue::Int( number ) ) )
				}
				_ => {
					Err( format!( "{path}: expected a whole number, found \"{text}\" (line {line})" ) )
				}
			}
		}
		( Kind::Scalar { text , .. } , KeyType::Text ) => Ok( Some( SettingValue::Text( text.clone() ) ) ),
		( Kind::Seq { items , .. } , KeyType::List ) => {
			let mut values = Vec::new();
			for item in items {
				match &item.kind {
					Kind::Scalar { text , .. } => values.push( text.clone() ),
					_ => {
						return Err( format!(
							"{path}: a list holds only single values, found {} (line {})",
							item.describe(),
							item.start.line
						) );
					}
				}
			}
			Ok( Some( SettingValue::List( values ) ) )
		}
		( _ , KeyType::Bool ) => Err( found( "true or false" ) ),
		( _ , KeyType::Int ) => Err( found( "a whole number" ) ),
		( _ , KeyType::Text ) => Err( found( "a single value" ) ),
		( _ , KeyType::List ) => Err( found( "a list" ) ),
	}
}

fn is_comment( line: &str ) -> bool {
	line.trim_start().starts_with( '#' )
}

/// A line that holds a key and nothing structural: `name: value`.
fn is_key_line( line: &str ) -> bool {
	let body = line.trim_start();
	!body.is_empty() && !body.starts_with( '#' ) && !body.starts_with( '-' ) && body.contains( ':' )
}

/// The comment lines directly above line `index` (0-based), top first, each
/// trimmed to start at its `#`. A blank line ends the block.
fn comment_block_above( lines: &[ &str ] , index: usize ) -> Vec<String> {
	let mut block = Vec::new();
	let mut at = index;
	while at > 0 && is_comment( lines[ at - 1 ] ) {
		at -= 1;
		block.push( lines[ at ].trim().to_string() );
	}
	block.reverse();
	block
}

fn trailing_comment( line: &str , key_end_col: usize ) -> Option<String> {
	let byte = line.char_indices().nth( key_end_col ).map_or( line.len() , |( at , _ )| at );
	let tail = &line[ byte.. ];
	let start = yaml::comment_start( tail )?;
	Some( tail[ start.. ].trim_end().to_string() )
}

fn find_tag( text: &str ) -> Option<Apply> {
	[ ( "[live]" , Apply::Live ) , ( "[restart]" , Apply::Restart ) , ( "[scripts]" , Apply::Scripts ) ]
		.into_iter()
		.find( |( tag , _ )| text.contains( tag ) )
		.map( |( _ , apply )| apply )
}

fn tag_in( block: &[ String ] ) -> Option<Apply> {
	block.iter().find_map( |line| find_tag( line ) )
}

fn remove_tags( line: &str ) -> String {
	let mut out = line.to_string();
	for tag in [ "[live]" , "[restart]" , "[scripts]" ] {
		out = out.replace( tag , "" );
	}
	out
}

/// CFG-15: the comments of a key as plain text.
fn help_text( block: &[ String ] , trailing: Option<&str> ) -> String {
	let mut out: Vec<String> = Vec::new();
	let mut paragraph = String::new();
	fn flush( paragraph: &mut String , out: &mut Vec<String> ) {
		if !paragraph.is_empty() {
			out.push( std::mem::take( paragraph ) );
		}
	}
	for raw in block {
		let after = raw.trim_start().trim_start_matches( '#' );
		let body = after.strip_prefix( ' ' ).unwrap_or( after );
		if body.trim().is_empty() {
			// A bare `#` separates paragraphs; a line holding only a tag
			// vanishes with the tag.
			if after.trim().is_empty() {
				flush( &mut paragraph , &mut out );
				out.push( String::new() );
			}
			continue;
		}
		let cleaned = remove_tags( body );
		if cleaned.trim().is_empty() {
			continue;
		}
		if cleaned.starts_with( ' ' ) {
			flush( &mut paragraph , &mut out );
			out.push( cleaned.trim_end().to_string() );
		} else {
			if !paragraph.is_empty() {
				paragraph.push( ' ' );
			}
			paragraph.push_str( cleaned.trim() );
		}
	}
	flush( &mut paragraph , &mut out );
	if let Some( comment ) = trailing {
		let after = comment.trim_start_matches( '#' );
		let cleaned = remove_tags( after.strip_prefix( ' ' ).unwrap_or( after ) );
		if !cleaned.trim().is_empty() {
			out.push( cleaned.trim().to_string() );
		}
	}
	let mut text = out.join( "\n" );
	while text.contains( "\n\n\n" ) {
		text = text.replace( "\n\n\n" , "\n\n" );
	}
	text.trim().to_string()
}

#[cfg( test )]
mod tests {
	use super::*;

	const SAMPLE: &str = "\
# top comment

# The section. [live]
auth:
  session_ttl_seconds: 5     # 14 days
  other: 6                   # six

  # Own block, tagged. [restart]
  name: x
  # Second paragraph.
  #
  # Next paragraph that
  # wraps.
  #   an example
  # [scripts]
  shared_a: 1
  shared_b: true
  list: [a, b]
  quoted: \"1\"
";

	#[test]
	fn tag_comes_from_the_first_place_that_has_one() {
		let schema = Schema::build( SAMPLE ).unwrap();
		let apply = |path: &str| schema.key( path ).unwrap().apply;
		// Line end first.
		assert_eq!(
			Schema::build( "a:\n  k: 1 # [restart]\n" ).unwrap().key( "a.k" ).unwrap().apply,
			Apply::Restart
		);
		// Nothing on the line, nothing above: the section header's block.
		assert_eq!( apply( "auth.session_ttl_seconds" ) , Apply::Live );
		assert_eq!( apply( "auth.other" ) , Apply::Live );
		// Own block.
		assert_eq!( apply( "auth.name" ) , Apply::Restart );
		assert_eq!( apply( "auth.shared_a" ) , Apply::Scripts );
		// No block of its own: the block above the run it belongs to.
		assert_eq!( apply( "auth.shared_b" ) , Apply::Scripts );
		assert_eq!( apply( "auth.list" ) , Apply::Scripts );
	}

	#[test]
	fn untagged_key_is_restart_and_not_tagged() {
		let schema = Schema::build( "a:\n  k: 1\n" ).unwrap();
		let key = schema.key( "a.k" ).unwrap();
		assert_eq!( key.apply , Apply::Restart );
		assert!( !key.tagged );
	}

	#[test]
	fn types_come_from_the_default() {
		let schema = Schema::build( SAMPLE ).unwrap();
		assert_eq!( schema.key( "auth.shared_a" ).unwrap().kind , KeyType::Int );
		assert_eq!( schema.key( "auth.shared_b" ).unwrap().kind , KeyType::Bool );
		assert_eq!( schema.key( "auth.list" ).unwrap().kind , KeyType::List );
		assert_eq!( schema.key( "auth.quoted" ).unwrap().kind , KeyType::Text );
		assert_eq!( schema.key( "auth.name" ).unwrap().default , SettingValue::Text( "x".into() ) );
	}

	#[test]
	fn help_joins_paragraphs_and_keeps_examples() {
		let schema = Schema::build( SAMPLE ).unwrap();
		assert_eq!(
			schema.key( "auth.shared_a" ).unwrap().help,
			"Second paragraph.\n\nNext paragraph that wraps.\n  an example"
		);
		assert_eq!( schema.key( "auth.session_ttl_seconds" ).unwrap().help , "14 days" );
		assert_eq!( schema.section( "auth" ).unwrap().help , "The section." );
	}

	#[test]
	fn feature_markers_are_not_comments() {
		// The name is put in here so that pruning does not take this for a block.
		let text = "a:\n  # >>> feature:NAME\n  # Help. [live]\n  k: 1\n  # <<< feature:NAME\n";
		let key = Schema::build( &text.replace( "NAME" , "x" ) ).unwrap().key( "a.k" ).unwrap().clone();
		assert_eq!( key.help , "Help." );
		assert_eq!( key.apply , Apply::Live );
	}

	#[test]
	fn secret_key_in_defaults_is_refused() {
		assert!( Schema::build( "server:\n  secret_key: x\n" ).is_err() );
	}

	#[test]
	fn decoding_is_strict_about_types() {
		let tree = yaml::parse( "a: yes\nb: 1.5\nc: [x, [y]]\nd: \"true\"\n" ).unwrap();
		let get = |name: &str| &tree.get( name ).unwrap().value;
		assert!( decode_value( "k" , get( "a" ) , KeyType::Bool ).is_err() );
		assert!( decode_value( "k" , get( "b" ) , KeyType::Int ).is_err() );
		assert!( decode_value( "k" , get( "c" ) , KeyType::List ).is_err() );
		assert!( decode_value( "k" , get( "d" ) , KeyType::Bool ).is_err() );
		assert_eq!(
			decode_value( "k" , get( "b" ) , KeyType::Text ).unwrap(),
			Some( SettingValue::Text( "1.5".into() ) )
		);
	}
}
