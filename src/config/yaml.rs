//! A small strict YAML reader: the tree of one document with the line and
//! column of every node, so a message can name the line (CFG-8) and the
//! in-place editor can find the text it changes (CFG-32).
//!
//! Strict means these are errors, not quirks: a duplicate key, an anchor, an
//! alias, an explicit tag, a block scalar (`|` or `>`), a key that is not
//! plain text, and a second document.

use saphyr_parser::{ Event , Parser , ScalarStyle , Span };

/// A place in the text. `line` counts from 1, `col` from 0, in characters.
#[derive( Debug , Clone , Copy , PartialEq , Eq , Default )]
pub struct Pos {
	pub line: usize,
	pub col: usize,
}

/// How a scalar was written.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Quote {
	Plain,
	Single,
	Double,
}

#[derive( Debug , Clone )]
pub struct Node {
	pub kind: Kind,
	pub start: Pos,
	/// Where the node stops, exclusive.
	pub end: Pos,
}

#[derive( Debug , Clone )]
pub enum Kind {
	/// An empty value, `~` or `null`.
	Null,
	Scalar {
		text: String,
		quote: Quote,
	},
	Seq {
		items: Vec<Node>,
		flow: bool,
	},
	Map {
		entries: Vec<Entry>,
		flow: bool,
	},
}

#[derive( Debug , Clone )]
pub struct Entry {
	pub key: String,
	pub key_start: Pos,
	pub key_end: Pos,
	pub value: Node,
}

/// Why the text is not accepted, and where.
#[derive( Debug , Clone , PartialEq , Eq , thiserror::Error )]
#[error( "line {line}: {message}" )]
pub struct YamlError {
	pub line: usize,
	pub message: String,
}

fn fail<T>( line: usize , message: impl Into<String> ) -> Result<T , YamlError> {
	Err( YamlError { line , message: message.into() } )
}

impl Node {
	pub fn is_null( &self ) -> bool {
		matches!( self.kind , Kind::Null )
	}

	/// The entries when this is a mapping.
	pub fn entries( &self ) -> Option<&[ Entry ]> {
		match &self.kind {
			Kind::Map { entries , .. } => Some( entries ),
			_ => None,
		}
	}

	pub fn get( &self , key: &str ) -> Option<&Entry> {
		self.entries()?.iter().find( |entry| entry.key == key )
	}

	/// What kind of thing this is, for a message.
	pub fn describe( &self ) -> &'static str {
		match &self.kind {
			Kind::Null => "nothing",
			Kind::Scalar { .. } => "a single value",
			Kind::Seq { .. } => "a list",
			Kind::Map { .. } => "a mapping",
		}
	}
}

/// Where the comment in `text` starts, if there is one: a `#` at the start or
/// after a space or tab, outside quotes.
pub fn comment_start( text: &str ) -> Option<usize> {
	let mut quote: Option<char> = None;
	let mut previous = ' ';
	for ( at , ch ) in text.char_indices() {
		match quote {
			Some( open ) => {
				if ch == open {
					quote = None;
				}
			}
			None => match ch {
				'"' | '\''
					if previous == ' '
						|| previous == '\t'
						|| previous == ':'
						|| previous == '['
						|| previous == ',' =>
				{
					quote = Some( ch )
				}
				'#' if previous == ' ' || previous == '\t' => return Some( at ),
				_ => {}
			},
		}
		previous = ch;
	}
	None
}

enum Frame {
	Seq { items: Vec<Node> , start: Pos , flow: bool },
	Map { entries: Vec<Entry> , start: Pos , flow: bool , key: Option<( String , Pos , Pos )> },
}

fn pos( marker: &saphyr_parser::Marker ) -> Pos {
	Pos { line: marker.line() , col: marker.col() }
}

/// Reads the first document of `text`. No document at all (an empty file, or
/// only comments) is a `Null` node.
pub fn parse( text: &str ) -> Result<Node , YamlError> {
	let lines: Vec<&str> = text.lines().collect();
	let flow_at = |at: Pos , open: char| {
		lines.get( at.line.wrapping_sub( 1 ) ).and_then( |line| line.chars().nth( at.col ) ) == Some( open )
	};
	let mut stack: Vec<Frame> = Vec::new();
	let mut root: Option<Node> = None;
	let mut documents = 0;

	for item in Parser::new_from_str( text ) {
		let ( event , span ) = match item {
			Ok( pair ) => pair,
			Err( err ) => return fail( err.marker().line() , err.info().to_string() ),
		};
		let Span { start , end } = span;
		let line = start.line();
		let finished: Node = match event {
			Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => continue,
			Event::DocumentStart( _ ) => {
				documents += 1;
				if documents > 1 {
					return fail( line , "more than one document in the file" );
				}
				continue;
			}
			Event::Alias( _ ) => return fail( line , "aliases are not supported" ),
			Event::Scalar( value , style , anchor , tag ) => {
				if anchor != 0 {
					return fail( line , "anchors are not supported" );
				}
				if tag.is_some() {
					return fail( line , "explicit tags are not supported" );
				}
				let quote = match style {
					ScalarStyle::Plain => Quote::Plain,
					ScalarStyle::SingleQuoted => Quote::Single,
					ScalarStyle::DoubleQuoted => Quote::Double,
					_ => return fail( line , "block scalars (| and >) are not supported" ),
				};
				let kind = if quote == Quote::Plain
					&& matches!( &*value , "" | "~" | "null" | "Null" | "NULL" )
				{
					Kind::Null
				} else {
					Kind::Scalar { text: value.into_owned() , quote }
				};
				Node { kind , start: pos( &start ) , end: pos( &end ) }
			}
			Event::SequenceStart( anchor , tag ) | Event::MappingStart( anchor , tag )
				if anchor != 0 || tag.is_some() =>
			{
				return fail( line , "anchors and explicit tags are not supported" );
			}
			Event::SequenceStart( .. ) => {
				let start = pos( &start );
				stack.push( Frame::Seq { items: Vec::new() , start , flow: flow_at( start , '[' ) } );
				continue;
			}
			Event::MappingStart( .. ) => {
				let start = pos( &start );
				stack.push( Frame::Map {
					entries: Vec::new(),
					start,
					flow: flow_at( start , '{' ),
					key: None,
				} );
				continue;
			}
			Event::SequenceEnd => match stack.pop() {
				Some( Frame::Seq { items , start , flow } ) => {
					let stop = items.last().map_or( start , |last| last.end );
					let end = if flow { pos( &end ) } else { stop };
					Node { kind: Kind::Seq { items , flow } , start , end }
				}
				_ => return fail( line , "the file is not well formed" ),
			},
			Event::MappingEnd => match stack.pop() {
				Some( Frame::Map { entries , start , flow , .. } ) => {
					let stop = entries.last().map_or( start , |last| last.value.end );
					let end = if flow { pos( &end ) } else { stop };
					Node { kind: Kind::Map { entries , flow } , start , end }
				}
				_ => return fail( line , "the file is not well formed" ),
			},
		};

		match stack.last_mut() {
			None => root = Some( finished ),
			Some( Frame::Seq { items , .. } ) => items.push( finished ),
			Some( Frame::Map { entries , key , .. } ) => match key.take() {
				None => match finished.kind {
					Kind::Scalar { text , .. } => *key = Some( ( text , finished.start , finished.end ) ),
					Kind::Null => *key = Some( ( String::new() , finished.start , finished.end ) ),
					_ => return fail( finished.start.line , "a key must be plain text" ),
				},
				Some( ( name , key_start , key_end ) ) => {
					if entries.iter().any( |entry| entry.key == name ) {
						return fail( key_start.line , format!( "duplicate key `{name}`" ) );
					}
					entries.push( Entry { key: name , key_start , key_end , value: finished } );
				}
			},
		}
	}
	Ok( root.unwrap_or( Node { kind: Kind::Null , start: Pos::default() , end: Pos::default() } ) )
}

#[cfg( test )]
mod tests {
	use super::*;

	fn scalar( node: &Node ) -> &str {
		match &node.kind {
			Kind::Scalar { text , .. } => text,
			other => panic!( "not a scalar: {other:?}" ),
		}
	}

	#[test]
	fn reads_sections_keys_and_lists_with_lines() {
		let tree = parse(
			"server:\n  port: 8080\n  trusted_proxies: [a, \"b\"]\nlogs:\n  x:\n    - 1\n    - 2\n",
		)
		.unwrap();
		let server = tree.get( "server" ).unwrap().value.clone();
		let port = server.get( "port" ).unwrap();
		assert_eq!( port.key_start , Pos { line: 2 , col: 2 } );
		assert_eq!( scalar( &port.value ) , "8080" );
		let Kind::Seq { items , flow } = &server.get( "trusted_proxies" ).unwrap().value.kind else {
			panic!( "not a list" )
		};
		assert!( *flow );
		assert_eq!( items.len() , 2 );
		let x = &tree.get( "logs" ).unwrap().value.get( "x" ).unwrap().value;
		let Kind::Seq { items , flow } = &x.kind else { panic!( "not a list" ) };
		assert!( !flow );
		assert_eq!( items[ 1 ].start.line , 7 );
	}

	#[test]
	fn empty_and_comment_only_text_is_null() {
		assert!( parse( "" ).unwrap().is_null() );
		assert!( parse( "# nothing\n" ).unwrap().is_null() );
	}

	#[test]
	fn empty_value_and_null_words_are_null() {
		let tree = parse( "a:\n  b:\n  c: ~\n  d: \"\"\n" ).unwrap();
		let a = &tree.get( "a" ).unwrap().value;
		assert!( a.get( "b" ).unwrap().value.is_null() );
		assert!( a.get( "c" ).unwrap().value.is_null() );
		assert!( !a.get( "d" ).unwrap().value.is_null() );
	}

	#[test]
	fn duplicate_key_names_the_line() {
		let err = parse( "a:\n  b: 1\n  b: 2\n" ).unwrap_err();
		assert_eq!( err.line , 3 );
		assert!( err.message.contains( "duplicate key `b`" ) );
	}

	#[test]
	fn refuses_what_it_does_not_support() {
		for text in [
			"a: &x 1\n",
			"a: *x\n",
			"a: !!int 1\n",
			"a: |\n  x\n",
			"a: >\n  x\n",
			"a: [\n",
			"a: 1\n---\nb: 2\n",
		] {
			assert!( parse( text ).is_err() , "{text:?} was accepted" );
		}
	}
}
