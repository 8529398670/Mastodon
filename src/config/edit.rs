//! The in-place editor (CFG-31, CFG-32, CFG-36): changes values in the text
//! of `config.yaml` without re-serialising it, so every comment, blank line,
//! key order and quoting style survives, and writes the result safely.

use std::path::{ Path , PathBuf };

use anyhow::{ Context , Result };

use super::layout::{ CONTAINER_CONFIG , Layout , Location };
use super::schema::{ KeySchema , Schema };
use super::yaml::{ self , Entry , Kind , Node , Quote };
use super::{ IN_CONTAINER , SettingValue , Values , decode };

/// The editor will not touch this text; the person has to.
#[derive( Debug , Clone , PartialEq , Eq , thiserror::Error )]
#[error( "{0}" )]
pub struct HandEdit( String );

fn hand<T>( why: impl std::fmt::Display ) -> Result<T , HandEdit> {
	Err( HandEdit( format!( "{why}; edit it by hand" ) ) )
}

/// One value to write.
#[derive( Debug , Clone , PartialEq )]
pub struct Edit {
	/// `section.key`.
	pub path: String,
	pub value: SettingValue,
}

/// The comments `defaults.yaml` has for a key, for the editor to copy when it
/// adds the key: the lines above it and the one at its end.
#[derive( Debug , Clone , Default )]
pub struct KeyComments {
	pub above: Vec<String>,
	pub trailing: Option<String>,
}

/// The note left where the old `server.secret_key` was deleted.
const SECRET_MOVED: [ &str; 2 ] = [
	"# The secret key moved to secret.key, beside this file. Back the two up",
	"# together with the app directory: nothing else can read the database.",
];

/// The file as lines, so an edit can name lines by number.
struct Document {
	bom: bool,
	crlf: bool,
	lines: Vec<String>,
	final_newline: bool,
}

impl Document {
	fn new( text: &str ) -> Document {
		let ( bom , body ) = match text.strip_prefix( '\u{feff}' ) {
			Some( rest ) => ( true , rest ),
			None => ( false , text ),
		};
		let crlf = body.contains( "\r\n" );
		let mut lines: Vec<String> = body
			.split( '\n' )
			.map( |line| line.strip_suffix( '\r' ).unwrap_or( line ).to_string() )
			.collect();
		let final_newline = lines.last().is_some_and( String::is_empty );
		if final_newline {
			lines.pop();
		}
		Document { bom , crlf , lines , final_newline }
	}

	fn joined( &self ) -> String {
		self.lines.join( "\n" )
	}

	fn render( &self ) -> String {
		let newline = if self.crlf { "\r\n" } else { "\n" };
		let mut out = String::new();
		if self.bom {
			out.push( '\u{feff}' );
		}
		out.push_str( &self.lines.join( newline ) );
		if self.final_newline && !self.lines.is_empty() {
			out.push_str( newline );
		}
		out
	}

	fn insert( &mut self , at: usize , new: Vec<String> ) {
		if at >= self.lines.len() {
			self.final_newline = true;
		}
		self.lines.splice( at..at , new );
	}
}

/// Applies edits and deletes to the text, one after another.
pub fn apply(
	text: &str,
	edits: &[ Edit ],
	deletes: &[ &str ],
	comments: &dyn Fn( &str ) -> Option<KeyComments>,
) -> Result<String , HandEdit> {
	let mut doc = Document::new( text );
	check_valid( &doc )?;
	for edit in edits {
		set_one( &mut doc , edit , comments )?;
	}
	for path in deletes {
		delete_one( &mut doc , path )?;
	}
	Ok( doc.render() )
}

fn check_valid( doc: &Document ) -> Result<Node , HandEdit> {
	let tree = match yaml::parse( &doc.joined() ) {
		Ok( tree ) => tree,
		Err( err ) => return hand( format!( "the file cannot be edited in place: {err}" ) ),
	};
	match tree.kind {
		Kind::Null | Kind::Map { flow: false , .. } => Ok( tree ),
		_ => hand( "the file is not a plain mapping of sections" ),
	}
}

fn split_path( path: &str ) -> Result<( &str , &str ) , HandEdit> {
	path.split_once( '.' ).map_or_else( || hand( format!( "`{path}` is not section.key" ) ) , Ok )
}

fn byte_of( line: &str , col: usize ) -> usize {
	line.char_indices().nth( col ).map_or( line.len() , |( at , _ )| at )
}

fn indent_of( line: &str ) -> usize {
	line.chars().take_while( |ch| *ch == ' ' ).count()
}

/// The last line a node occupies, counted from 1.
fn last_line( node: &Node ) -> usize {
	let end_line = || {
		if node.end.col == 0 && node.end.line > node.start.line {
			node.end.line - 1
		} else {
			node.end.line
		}
	};
	match &node.kind {
		Kind::Null => node.start.line,
		Kind::Scalar { .. } => end_line(),
		Kind::Seq { flow: true , .. } | Kind::Map { flow: true , .. } => end_line(),
		Kind::Seq { items , .. } => items.last().map_or( node.start.line , last_line ),
		Kind::Map { entries , .. } => entries.last().map_or( node.start.line , entry_last_line ),
	}
}

/// The last line of a key and its value, counted from 1.
fn entry_last_line( entry: &Entry ) -> usize {
	if entry.value.is_null() {
		entry.key_start.line
	} else {
		last_line( &entry.value ).max( entry.key_start.line )
	}
}

/// Where a value starts and ends in the text after a key's colon, as byte
/// offsets in that text. `None` is no value.
fn value_extent( tail: &str ) -> Result<Option<( usize , usize )> , HandEdit> {
	let start = tail.len() - tail.trim_start().len();
	let rest = &tail[ start.. ];
	let Some( first ) = rest.chars().next() else { return Ok( None ) };
	if first == '#' {
		return Ok( None );
	}
	let end = match first {
		'"' => {
			let mut escaped = false;
			let mut close = None;
			for ( at , ch ) in rest.char_indices().skip( 1 ) {
				if escaped {
					escaped = false;
				} else if ch == '\\' {
					escaped = true;
				} else if ch == '"' {
					close = Some( at + 1 );
					break;
				}
			}
			match close {
				Some( close ) => close,
				None => return hand( "a quoted value is not closed on its line" ),
			}
		}
		'\'' => {
			let bytes = rest.as_bytes();
			let mut at = 1;
			loop {
				match bytes.get( at ) {
					None => return hand( "a quoted value is not closed on its line" ),
					Some( b'\'' ) if bytes.get( at + 1 ) == Some( &b'\'' ) => at += 2,
					Some( b'\'' ) => break at + 1,
					Some( _ ) => at += 1,
				}
			}
		}
		'[' => {
			let mut depth = 0;
			let mut quote: Option<char> = None;
			let mut close = None;
			for ( at , ch ) in rest.char_indices() {
				match quote {
					Some( open ) => {
						if ch == open {
							quote = None;
						}
					}
					None => match ch {
						'"' | '\'' => quote = Some( ch ),
						'[' => depth += 1,
						']' => {
							depth -= 1;
							if depth == 0 {
								close = Some( at + 1 );
								break;
							}
						}
						_ => {}
					},
				}
			}
			match close {
				Some( close ) => close,
				None => return hand( "a list is spread over several lines" ),
			}
		}
		'{' => return hand( "a value written as a {flow: mapping}" ),
		_ => match yaml::comment_start( rest ) {
			Some( at ) => rest[ ..at ].trim_end().len(),
			None => rest.trim_end().len(),
		},
	};
	Ok( Some( ( start , start + end ) ) )
}

/// Where the colon after the key on `line` is, as a byte offset.
fn colon_of( line: &str , key_end_col: usize ) -> Result<usize , HandEdit> {
	let from = byte_of( line , key_end_col );
	match line[ from.. ].find( ':' ) {
		Some( offset ) => Ok( from + offset ),
		None => hand( "a key is not written as `key: value` on one line" ),
	}
}

fn is_word( text: &str , words: &[ &str ] ) -> bool {
	words.iter().any( |word| text.eq_ignore_ascii_case( word ) )
}

fn looks_numeric( text: &str ) -> bool {
	let unsigned = text.strip_prefix( [ '+' , '-' ] ).unwrap_or( text );
	if unsigned.is_empty() {
		return false;
	}
	if is_word( unsigned , &[ ".inf" , ".nan" ] ) {
		return true;
	}
	let first = unsigned.chars().next().unwrap_or( ' ' );
	if !( first.is_ascii_digit() || first == '.' ) {
		return false;
	}
	let plain: String = unsigned.chars().filter( |ch| *ch != '_' ).collect();
	let hex = plain.strip_prefix( "0x" ).or_else( || plain.strip_prefix( "0X" ) );
	plain.parse::<f64>().is_ok()
		|| hex.is_some_and( |digits| {
			!digits.is_empty() && digits.chars().all( |ch| ch.is_ascii_hexdigit() )
		} )
}

/// CFG-32: a bare value is safe only when nothing could read it as another
/// type or as syntax.
fn safe_bare( text: &str ) -> bool {
	!text.is_empty()
		&& text.chars().all( |ch| ch.is_ascii_alphanumeric() || matches!( ch , '_' | '.' | '/' | '-' ) )
		&& text != "-"
		&& !is_word( text , &[ "true" , "false" , "yes" , "no" , "on" , "off" , "y" , "n" , "null" ] )
		&& !looks_numeric( text )
}

fn double_quoted( text: &str ) -> String {
	let mut out = String::from( "\"" );
	for ch in text.chars() {
		match ch {
			'\\' => out.push_str( "\\\\" ),
			'"' => out.push_str( "\\\"" ),
			'\n' => out.push_str( "\\n" ),
			'\r' => out.push_str( "\\r" ),
			'\t' => out.push_str( "\\t" ),
			ch if ( ch as u32 ) < 0x20 || ch as u32 == 0x7f => {
				out.push_str( &format!( "\\x{:02x}" , ch as u32 ) )
			}
			'\u{85}' | '\u{2028}' | '\u{2029}' => out.push_str( &format!( "\\u{:04x}" , ch as u32 ) ),
			ch => out.push( ch ),
		}
	}
	out.push( '"' );
	out
}

/// Text in the style the value had (single stays single, double stays
/// double), or bare when that is safe.
fn render_text( text: &str , style: Quote ) -> String {
	let has_control = text.chars().any( |ch| ch.is_control() );
	match style {
		Quote::Single if !has_control => format!( "'{}'" , text.replace( '\'' , "''" ) ),
		Quote::Single | Quote::Double => double_quoted( text ),
		Quote::Plain => {
			if safe_bare( text ) {
				text.to_string()
			} else {
				double_quoted( text )
			}
		}
	}
}

fn render_item( text: &str ) -> String {
	render_text( text , Quote::Plain )
}

fn render_flow( items: &[ String ] ) -> String {
	format!( "[{}]" , items.iter().map( |item| render_item( item ) ).collect::<Vec<_>>().join( ", " ) )
}

fn render_scalar( value: &SettingValue , style: Quote ) -> String {
	match value {
		SettingValue::Bool( value ) => value.to_string(),
		SettingValue::Int( value ) => value.to_string(),
		SettingValue::Text( text ) => render_text( text , style ),
		SettingValue::List( items ) => render_flow( items ),
	}
}

fn find_entry<'a>(
	tree: &'a Node,
	section: &str,
	key: &str,
) -> ( Option<&'a Entry> , Option<&'a Entry> ) {
	let section_entry = tree.get( section );
	let key_entry = section_entry.and_then( |entry| entry.value.get( key ) );
	( section_entry , key_entry )
}

fn set_one(
	doc: &mut Document,
	edit: &Edit,
	comments: &dyn Fn( &str ) -> Option<KeyComments>,
) -> Result<() , HandEdit> {
	let tree = check_valid( doc )?;
	let ( section_name , key_name ) = split_path( &edit.path )?;
	let ( section , key ) = find_entry( &tree , section_name , key_name );

	let Some( section ) = section else {
		// The section is missing: add it at the end of the file.
		let mut new = Vec::new();
		let blank_before = doc.lines.last().is_some_and( |line| !line.trim().is_empty() );
		if blank_before {
			new.push( String::new() );
		}
		new.push( format!( "{section_name}:" ) );
		new.extend( new_key_lines( &edit.path , key_name , 2 , &edit.value , comments ) );
		let at = doc.lines.len();
		doc.insert( at , new );
		return Ok( () );
	};

	match &section.value.kind {
		Kind::Map { flow: true , .. } => {
			return hand( format!( "section `{section_name}` is written as a {{flow: mapping}}" ) );
		}
		Kind::Map { entries , .. } => {
			if let Some( key ) = key {
				return replace_value( doc , key , &edit.value , &edit.path );
			}
			let indent = entries.first().map_or( 2 , |first| first.key_start.col );
			let last = entries.last().map( entry_last_line ).unwrap_or( section.key_start.line );
			let new = new_key_lines( &edit.path , key_name , indent , &edit.value , comments );
			doc.insert( last , new );
		}
		Kind::Null => {
			// `server:` or `server: ~`: the keys go on the lines below.
			let index = section.key_start.line - 1;
			let line = doc.lines[ index ].clone();
			let colon = colon_of( &line , section.key_end.col )?;
			let tail = &line[ colon + 1.. ];
			if let Some( ( start , end ) ) = value_extent( tail )? {
				doc.lines[ index ] = format!( "{}{}{}" , &line[ ..=colon ] , &tail[ ..start ] , &tail[ end.. ] );
				let trimmed = doc.lines[ index ].trim_end().to_string();
				doc.lines[ index ] = trimmed;
			}
			let new = new_key_lines( &edit.path , key_name , 2 , &edit.value , comments );
			doc.insert( index + 1 , new );
		}
		_ => return hand( format!( "section `{section_name}` is not a mapping of keys" ) ),
	}
	Ok( () )
}

fn new_key_lines(
	path: &str,
	key: &str,
	indent: usize,
	value: &SettingValue,
	comments: &dyn Fn( &str ) -> Option<KeyComments>,
) -> Vec<String> {
	let pad = " ".repeat( indent );
	let documented = comments( path ).unwrap_or_default();
	let mut lines: Vec<String> =
		documented.above.iter().map( |line| format!( "{pad}{line}" ) ).collect();
	let mut line = format!( "{pad}{key}: {}" , render_scalar( value , Quote::Plain ) );
	if let Some( trailing ) = &documented.trailing {
		line.push_str( "  " );
		line.push_str( trailing );
	}
	lines.push( line );
	lines
}

fn replace_value(
	doc: &mut Document,
	entry: &Entry,
	value: &SettingValue,
	path: &str,
) -> Result<() , HandEdit> {
	let index = entry.key_start.line - 1;
	let line = doc.lines[ index ].clone();
	let colon = colon_of( &line , entry.key_end.col )?;
	let before = &line[ ..=colon ];
	let tail = &line[ colon + 1.. ];
	match &entry.value.kind {
		Kind::Map { .. } => hand( format!( "`{path}` is a mapping, not a value" ) ),
		Kind::Null => {
			match value_extent( tail )? {
				Some( ( start , end ) ) => {
					doc.lines[ index ] = format!(
						"{before}{}{}{}",
						&tail[ ..start ],
						render_scalar( value , Quote::Plain ),
						&tail[ end.. ]
					);
				}
				None => {
					doc.lines[ index ] =
						format!( "{before} {}{tail}" , render_scalar( value , Quote::Plain ) );
				}
			}
			Ok( () )
		}
		Kind::Scalar { quote , .. } => {
			if entry.value.start.line != entry.key_start.line
				|| last_line( &entry.value ) != entry.key_start.line
			{
				return hand( format!( "the value of `{path}` is spread over several lines" ) );
			}
			let Some( ( start , end ) ) = value_extent( tail )? else {
				return hand( format!( "cannot find the value of `{path}`" ) );
			};
			doc.lines[ index ] = format!(
				"{before}{}{}{}",
				&tail[ ..start ],
				render_scalar( value , *quote ),
				&tail[ end.. ]
			);
			Ok( () )
		}
		Kind::Seq { flow: true , .. } => {
			if last_line( &entry.value ) != entry.key_start.line {
				return hand( format!( "the list `{path}` is spread over several lines" ) );
			}
			let Some( ( start , end ) ) = value_extent( tail )? else {
				return hand( format!( "cannot find the value of `{path}`" ) );
			};
			doc.lines[ index ] = format!(
				"{before}{}{}{}",
				&tail[ ..start ],
				render_scalar( value , Quote::Plain ),
				&tail[ end.. ]
			);
			Ok( () )
		}
		Kind::Seq { items , flow: false } => {
			let first = items.first().map_or( index + 1 , |item| item.start.line );
			let last = last_line( &entry.value );
			let dash_indent = indent_of( &doc.lines[ first - 1 ] );
			if first - 1 <= index || value_extent( tail )?.is_some() {
				return hand( format!( "the list `{path}` is not written as one item per line" ) );
			}
			match value {
				SettingValue::List( values ) if !values.is_empty() => {
					let pad = " ".repeat( dash_indent );
					let new: Vec<String> =
						values.iter().map( |item| format!( "{pad}- {}" , render_item( item ) ) ).collect();
					doc.lines.splice( first - 1..last , new );
				}
				other => {
					doc.lines.splice( first - 1..last , [] );
					let inline = match other {
						SettingValue::List( _ ) => "[]".to_string(),
						scalar => render_scalar( scalar , Quote::Plain ),
					};
					doc.lines[ index ] = format!( "{before} {inline}{tail}" );
				}
			}
			Ok( () )
		}
	}
}

fn delete_one( doc: &mut Document , path: &str ) -> Result<() , HandEdit> {
	let tree = check_valid( doc )?;
	let ( section_name , key_name ) = split_path( path )?;
	let ( _ , key ) = find_entry( &tree , section_name , key_name );
	let Some( key ) = key else { return Ok( () ) };
	let line = key.key_start.line - 1;
	let last = entry_last_line( key );
	// The comment lines directly above go with the key.
	let mut first = line;
	while first > 0 && doc.lines[ first - 1 ].trim_start().starts_with( '#' ) {
		first -= 1;
	}
	let pad = " ".repeat( key.key_start.col );
	let note: Vec<String> = SECRET_MOVED.iter().map( |text| format!( "{pad}{text}" ) ).collect();
	doc.lines.splice( first..last , note );
	Ok( () )
}

// ---------------------------------------------------------------------------
// Typed changes (CFG-31): the edit, proven before anything is written.

/// Why a set of changes was not made.
#[derive( Debug , Clone , PartialEq )]
pub enum ChangeError {
	/// The editor will not touch this file (CFG-32).
	HandEdit( String ),
	/// The result would not validate; each problem begins with its key.
	Invalid( Vec<String> ),
	/// No such key in `defaults.yaml`.
	Unknown( String ),
	/// The edit did not read back as asked: a bug, and nothing is written.
	Internal( String ),
}

impl std::fmt::Display for ChangeError {
	fn fmt( &self , f: &mut std::fmt::Formatter<'_> ) -> std::fmt::Result {
		match self {
			ChangeError::HandEdit( message ) | ChangeError::Internal( message ) => f.write_str( message ),
			ChangeError::Invalid( problems ) => f.write_str( &problems.join( "; " ) ),
			ChangeError::Unknown( key ) => write!( f , "{key} is not a setting" ),
		}
	}
}

impl std::error::Error for ChangeError {}

/// One key that differs after a change.
#[derive( Debug , Clone , PartialEq )]
pub struct Changed {
	pub key: &'static KeySchema,
	pub old: SettingValue,
	pub new: SettingValue,
}

#[derive( Debug , Clone )]
pub struct Outcome {
	/// The new file text; the old text when nothing changed.
	pub text: String,
	pub changed: Vec<Changed>,
	/// Keys whose value was already what was asked for.
	pub unchanged: Vec<String>,
}

fn comments_from_schema( path: &str ) -> Option<KeyComments> {
	let key = Schema::embedded().key( path )?;
	Some( KeyComments { above: key.comment_above.clone() , trailing: key.comment_trailing.clone() } )
}

/// The values the file at `text` yields, or the defaults when it does not
/// validate (the changes may be what fixes it).
fn current_values( text: &str ) -> ( Values , bool ) {
	match decode( text ) {
		Ok( decoded ) => ( decoded.values , true ),
		Err( _ ) => ( super::default_values() , false ),
	}
}

/// Edits `text` so that each key holds the value asked for, proves the
/// result (every changed key reads back as asked, every other key as it was),
/// and validates it. Nothing is written here.
pub fn change( text: &str , changes: &[ ( String , SettingValue ) ] ) -> Result<Outcome , ChangeError> {
	let schema = Schema::embedded();
	let ( old_values , old_valid ) = current_values( text );
	let mut edits = Vec::new();
	let mut changed = Vec::new();
	let mut unchanged = Vec::new();
	for ( path , value ) in changes {
		let key = schema.key( path ).ok_or_else( || ChangeError::Unknown( path.clone() ) )?;
		if value.kind() != key.kind {
			return Err( ChangeError::Invalid( vec![ format!(
				"{path} must be a {}",
				key.kind.name()
			) ] ) );
		}
		let old = old_values.get( path ).cloned().unwrap_or_else( || key.default.clone() );
		if old_valid && &old == value {
			unchanged.push( path.clone() );
			continue;
		}
		edits.push( Edit { path: path.clone() , value: value.clone() } );
		changed.push( Changed { key: static_key( schema , path ) , old , new: value.clone() } );
	}
	if edits.is_empty() {
		return Ok( Outcome { text: text.to_string() , changed , unchanged } );
	}
	let new_text = apply( text , &edits , &[] , &comments_from_schema )
		.map_err( |err| ChangeError::HandEdit( err.to_string() ) )?;
	let decoded = decode( &new_text ).map_err( ChangeError::Invalid )?;
	for edit in &edits {
		if decoded.values.get( &edit.path ) != Some( &edit.value ) {
			return Err( ChangeError::Internal( format!(
				"the edit of {} did not read back as asked, so nothing was written",
				edit.path
			) ) );
		}
	}
	if old_valid {
		for ( path , value ) in &old_values {
			if !edits.iter().any( |edit| &edit.path == path )
				&& decoded.values.get( path ) != Some( value )
			{
				return Err( ChangeError::Internal( format!(
					"the edit changed {path}, which was not asked for, so nothing was written"
				) ) );
			}
		}
	}
	Ok( Outcome { text: new_text , changed , unchanged } )
}

fn static_key( schema: &'static Schema , path: &str ) -> &'static KeySchema {
	schema.key( path ).expect( "the key was looked up in this schema just before" )
}

// ---------------------------------------------------------------------------
// Writing the file (CFG-36).

/// Where the previous file is kept when it has to be rewritten in place: the
/// container's `config.yaml` is a single-file bind mount that cannot be
/// renamed over.
pub fn in_place_backup( location: &Location , layout: &Layout ) -> Option<PathBuf> {
	( IN_CONTAINER && location.config_file == Path::new( CONTAINER_CONFIG ) )
		.then( || layout.config_backup() )
}

/// Replaces the file with `text`: a temporary file renamed over it, keeping
/// its permission bits and, best effort, its group; or, with `backup`, the
/// old content copied there and the file rewritten in place, written from the
/// start and then truncated so it is never empty.
pub fn write_file( path: &Path , text: &str , backup: Option<&Path> ) -> Result<()> {
	use std::io::{ Seek , Write };
	match backup {
		Some( backup ) => {
			let old = std::fs::read( path ).with_context( || format!( "reading {}" , path.display() ) )?;
			write_private( backup , &old )?;
			let mut file = std::fs::OpenOptions::new()
				.write( true )
				.open( path )
				.with_context( || format!( "opening {}" , path.display() ) )?;
			file.seek( std::io::SeekFrom::Start( 0 ) )?;
			file.write_all( text.as_bytes() )?;
			file.set_len( text.len() as u64 )?;
			file.sync_all()?;
			Ok( () )
		}
		None => {
			let folder = path.parent().unwrap_or( Path::new( "." ) );
			let name =
				path.file_name().map( |name| name.to_string_lossy().to_string() ).unwrap_or_default();
			let temporary =
				folder.join( format!( ".{name}.{}.tmp" , crate::encryption::random_token::<6>() ) );
			let result = ( || -> Result<()> {
				let mut options = std::fs::OpenOptions::new();
				options.write( true ).create_new( true );
				#[cfg( unix )]
				{
					use std::os::unix::fs::OpenOptionsExt;
					options.mode( 0o600 );
				}
				let mut file = options
					.open( &temporary )
					.with_context( || format!( "creating {}" , temporary.display() ) )?;
				file.write_all( text.as_bytes() )?;
				#[cfg( unix )]
				{
					use std::os::unix::fs::{ MetadataExt , PermissionsExt };
					if let Ok( meta ) = std::fs::metadata( path ) {
						file.set_permissions( std::fs::Permissions::from_mode(
							meta.mode() & 0o7777,
						) )?;
						// Best effort: a group the user is not in cannot be given.
						let _ = std::os::unix::fs::fchown( &file , None , Some( meta.gid() ) );
					}
				}
				file.sync_all()?;
				std::fs::rename( &temporary , path )
					.with_context( || format!( "replacing {}" , path.display() ) )?;
				Ok( () )
			} )();
			if result.is_err() {
				let _ = std::fs::remove_file( &temporary );
			}
			result
		}
	}
}

fn write_private( path: &Path , content: &[ u8 ] ) -> Result<()> {
	use std::io::Write;
	let mut options = std::fs::OpenOptions::new();
	options.write( true ).create( true ).truncate( true );
	#[cfg( unix )]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode( 0o600 );
	}
	let mut file = options.open( path ).with_context( || format!( "writing {}" , path.display() ) )?;
	file.write_all( content )?;
	file.sync_all()?;
	Ok( () )
}

/// Whether the file could be replaced, found out without writing anything:
/// the file opens for writing and its folder is not read-only. (A folder that
/// the user lacks write permission on, though it is owned by someone else,
/// shows up as an error when the save is tried.)
pub fn writable( path: &Path , in_place: bool ) -> bool {
	let file_ok = !path.exists() || std::fs::OpenOptions::new().write( true ).open( path ).is_ok();
	if in_place {
		return file_ok;
	}
	let folder = path.parent().unwrap_or( Path::new( "." ) );
	file_ok && std::fs::metadata( folder ).is_ok_and( |meta| !meta.permissions().readonly() )
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn a_new_key_brings_the_comment_defaults_has_for_it() {
		let docs = |path: &str| {
			( path == "server.host" ).then( || KeyComments {
				above: vec![ "# Where to listen.".into() ],
				trailing: Some( "# [restart]".into() ),
			} )
		};
		let text = apply(
			"server:\n    port: 1\n",
			&[ Edit { path: "server.host".into() , value: SettingValue::Text( "0.0.0.0".into() ) } ],
			&[],
			&docs,
		)
		.unwrap();
		assert_eq!(
			text,
			"server:\n    port: 1\n    # Where to listen.\n    host: 0.0.0.0  # [restart]\n"
		);
	}

	#[test]
	fn values_that_could_be_read_as_something_else_are_quoted() {
		for ( text , rendered ) in [
			( "plain" , "plain" ),
			( "a/b-c_d.e" , "a/b-c_d.e" ),
			( "" , "\"\"" ),
			( "yes" , "\"yes\"" ),
			( "No" , "\"No\"" ),
			( "null" , "\"null\"" ),
			( "1.5" , "\"1.5\"" ),
			( "1e3" , "\"1e3\"" ),
			( "0x1f" , "\"0x1f\"" ),
			( "12" , "\"12\"" ),
			( "-" , "\"-\"" ),
			( "a b" , "\"a b\"" ),
			( "a#b" , "\"a#b\"" ),
			( "::" , "\"::\"" ),
			( "256m" , "256m" ),
			( "127.0.0.1" , "127.0.0.1" ),
			( "tab\there" , "\"tab\\there\"" ),
		] {
			assert_eq!( render_text( text , Quote::Plain ) , rendered , "{text:?}" );
		}
	}

	#[test]
	fn single_quoted_text_with_a_line_break_becomes_double_quoted() {
		assert_eq!( render_text( "a\nb" , Quote::Single ) , "\"a\\nb\"" );
		assert_eq!( render_text( "it's" , Quote::Single ) , "'it''s'" );
	}

	#[test]
	fn a_hand_edit_inside_a_value_survives() {
		let text =
			"# Notes\nserver:\n  # the port\n  port: 8080  # keep\n\n  host:   '127.0.0.1'\n";
		let out = apply(
			text,
			&[ Edit { path: "server.host".into() , value: SettingValue::Text( "0.0.0.0".into() ) } ],
			&[],
			&|_| None,
		)
		.unwrap();
		assert_eq!(
			out,
			"# Notes\nserver:\n  # the port\n  port: 8080  # keep\n\n  host:   '0.0.0.0'\n"
		);
	}

	#[test]
	fn change_proves_the_edit_and_reports_old_and_new() {
		let text = defaults_for_test();
		let outcome =
			change( &text , &[ ( "server.announcement".into() , SettingValue::Text( "Hi".into() ) ) ] )
				.unwrap();
		assert_eq!( outcome.changed.len() , 1 );
		assert_eq!( outcome.changed[ 0 ].old , SettingValue::Text( String::new() ) );
		assert_eq!( decode( &outcome.text ).unwrap().config.server.announcement , "Hi" );
		// Only that line differs.
		let before: Vec<&str> = text.lines().collect();
		let after: Vec<&str> = outcome.text.lines().collect();
		assert_eq!( before.len() , after.len() );
		assert_eq!( before.iter().zip( &after ).filter( |( a , b )| a != b ).count() , 1 );
	}

	fn defaults_for_test() -> String {
		super::super::defaults_text().to_string()
	}

	#[test]
	fn change_lists_unchanged_keys_and_writes_nothing_for_them() {
		let text = defaults_for_test();
		let outcome = change( &text , &[ ( "server.port".into() , SettingValue::Int( super::super::default_port() ) ) ] ).unwrap();
		assert!( outcome.changed.is_empty() );
		assert_eq!( outcome.unchanged , [ "server.port" ] );
		assert_eq!( outcome.text , text );
	}

	#[test]
	fn change_refuses_a_result_that_does_not_validate() {
		let text = defaults_for_test();
		let err = change( &text , &[ ( "server.port".into() , SettingValue::Int( 0 ) ) ] ).unwrap_err();
		assert_eq!( err , ChangeError::Invalid( vec![ "server.port must be 1 to 65535".into() ] ) );
		let err =
			change( &text , &[ ( "server.port".into() , SettingValue::Text( "x".into() ) ) ] ).unwrap_err();
		assert!( matches!( err , ChangeError::Invalid( _ ) ) );
		assert!( matches!(
			change( &text , &[ ( "nope.nope".into() , SettingValue::Int( 1 ) ) ] ).unwrap_err(),
			ChangeError::Unknown( _ )
		) );
	}

	#[test]
	fn change_edits_a_sparse_file_by_adding_keys() {
		let outcome = change(
			"# mine\nserver:\n  port: 9000\n",
			&[
				( "server.trusted_proxies".into() , SettingValue::List( vec![ "10.0.0.1".into() ] ) ),
				( "auth.session_ttl_seconds".into() , SettingValue::Int( 60 ) ),
			],
		)
		.unwrap();
		assert!( outcome.text.starts_with( "# mine\nserver:\n  port: 9000\n" ) );
		let decoded = decode( &outcome.text ).unwrap();
		assert_eq!( decoded.config.server.trusted_proxies , [ "10.0.0.1" ] );
		assert_eq!( decoded.config.auth.session_ttl_seconds , 60 );
		assert_eq!( decoded.config.server.port , 9000 );
	}

	#[test]
	fn writing_replaces_the_file_whole_and_keeps_its_mode() {
		let folder = tempfile::tempdir().unwrap();
		let path = folder.path().join( "config.yaml" );
		std::fs::write( &path , "old\n" ).unwrap();
		#[cfg( unix )]
		{
			use std::os::unix::fs::PermissionsExt;
			std::fs::set_permissions( &path , std::fs::Permissions::from_mode( 0o640 ) ).unwrap();
		}
		write_file( &path , "new\n" , None ).unwrap();
		assert_eq!( std::fs::read_to_string( &path ).unwrap() , "new\n" );
		#[cfg( unix )]
		{
			use std::os::unix::fs::PermissionsExt;
			assert_eq!( std::fs::metadata( &path ).unwrap().permissions().mode() & 0o777 , 0o640 );
		}
		let leftovers = std::fs::read_dir( folder.path() ).unwrap().count();
		assert_eq!( leftovers , 1 , "no temporary file is left behind" );
	}

	#[test]
	fn writing_in_place_keeps_a_backup_and_the_same_file() {
		let folder = tempfile::tempdir().unwrap();
		let path = folder.path().join( "config.yaml" );
		let backup = folder.path().join( "config.yaml.bak" );
		std::fs::write( &path , "a longer old content\n" ).unwrap();
		#[cfg( unix )]
		let inode = std::os::unix::fs::MetadataExt::ino( &std::fs::metadata( &path ).unwrap() );
		write_file( &path , "short\n" , Some( &backup ) ).unwrap();
		assert_eq!( std::fs::read_to_string( &path ).unwrap() , "short\n" );
		assert_eq!( std::fs::read_to_string( &backup ).unwrap() , "a longer old content\n" );
		#[cfg( unix )]
		assert_eq!( inode , std::os::unix::fs::MetadataExt::ino( &std::fs::metadata( &path ).unwrap() ) );
	}

	#[test]
	fn writable_is_found_without_writing() {
		let folder = tempfile::tempdir().unwrap();
		let path = folder.path().join( "config.yaml" );
		std::fs::write( &path , "x" ).unwrap();
		assert!( writable( &path , false ) );
		let mut permissions = std::fs::metadata( &path ).unwrap().permissions();
		permissions.set_readonly( true );
		std::fs::set_permissions( &path , permissions ).unwrap();
		// A superuser can write anything, so only the answer's consistency is checked there.
		assert_eq!(
			writable( &path , true ),
			std::fs::OpenOptions::new().write( true ).open( &path ).is_ok()
		);
		assert_eq!( std::fs::read_to_string( &path ).unwrap() , "x" );
	}
}
