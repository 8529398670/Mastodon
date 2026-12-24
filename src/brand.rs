//! The app's look before anyone picks a theme: one accent color and a
//! monogram icon made from the app's name (UI-57 to UI-61).
//!
//! Nothing here is a file to replace. The icon, `favicon.ico`, the
//! home-screen icons, the manifest and `/js/brand.js` are worked out from
//! `app.name`, `app.accent`, `app.initials` and `app.look`, so a new app has
//! its own icon and color from its first run. An app with a real logo puts a
//! square `static/icon.png` in place and every size is made from that.

use std::collections::HashMap;
use std::sync::{ Arc , Mutex , OnceLock };

use bytes::Bytes;
use serde::Serialize;

use crate::assets::{ Conditions , Reply , etag , etag_matches };

/// The file an app puts in `static/` to use its own logo.
pub const OWN_ICON: &str = "icon.png";

/// Every path the brand answers (UI-57). Each page's `<head>` links them.
pub const PATHS: [ &str; 7 ] = [
	"/favicon.ico",
	"/icon.svg",
	"/icon-192.png",
	"/icon-512.png",
	"/apple-touch-icon.png",
	"/site.webmanifest",
	"/js/brand.js",
];

pub const STYLE1: &str = "style1";
pub const STYLE2: &str = "style2";

/// The accents an app gets when `app.accent` is empty, one list per look,
/// picked by a hash of the name.
const PALETTE_STYLE1: [ &str; 10 ] = [
	"#f28fb3" , "#f7a072" , "#f2c14e" , "#7ccf9e" , "#7ab8ef" , "#a99af0" , "#d898e6" , "#f4938a",
	"#6ccfc6" , "#97a7f5",
];
const PALETTE_STYLE2: [ &str; 10 ] = [
	"#4338ca" , "#1d4ed8" , "#0369a1" , "#0f766e" , "#15803d" , "#a16207" , "#b93c0a" , "#be123c",
	"#a21caf" , "#7c3aed",
];

/// The settings as written in `config.yaml`; empty means "work it out".
#[derive( Debug , Clone , Default , PartialEq , Eq )]
pub struct BrandSettings {
	pub name: String,
	pub accent: String,
	pub initials: String,
	pub look: String,
}

/// Everything worked out from the settings. Serialized, it is the object in
/// `/js/brand.js`.
#[derive( Debug , Clone , PartialEq , Eq , Serialize )]
pub struct Brand {
	pub name: String,
	pub initials: String,
	/// The icon's ground and the Mono theme's accent.
	pub accent: String,
	pub look: String,
	/// The initials on the icon.
	pub ink: String,
	/// The Mono theme's second color in light and dark mode.
	pub second: String,
	pub second_dark: String,
}

impl Brand {
	pub fn from( settings: &BrandSettings ) -> Brand {
		let name = settings.name.trim().to_string();
		let look = if settings.look == STYLE2 { STYLE2 } else { STYLE1 };
		let accent = if settings.accent.is_empty() {
			palette_accent( &name , look ).to_string()
		} else {
			settings.accent.to_lowercase()
		};
		let initials = if settings.initials.is_empty() {
			initials( &name )
		} else {
			settings.initials.to_uppercase()
		};
		let ( ink , second , second_dark ) = if look == STYLE2 {
			( ink_on( &accent ) , mix( &accent , "#475569" , 15.0 ) , mix( &accent , "#94a3b8" , 15.0 ) )
		} else {
			( deepen( &accent , 7.0 ) , deepen( &accent , 1.5 ) , mix( "#ffffff" , &accent , 35.0 ) )
		};
		Brand { name , initials , accent , look: look.to_string() , ink , second , second_dark }
	}
}

/// The look's palette color for `name`: the same name always gets the same
/// color. FNV-1a 32-bit of the lowercased, trimmed name, modulo ten.
pub fn palette_accent( name: &str , look: &str ) -> &'static str {
	let mut hash: u32 = 0x811c_9dc5;
	for byte in name.trim().to_lowercase().bytes() {
		hash ^= u32::from( byte );
		hash = hash.wrapping_mul( 0x0100_0193 );
	}
	let palette = if look == STYLE2 { &PALETTE_STYLE2 } else { &PALETTE_STYLE1 };
	palette[ ( hash % 10 ) as usize ]
}

/// The first letters of the name's first two words, where a capital inside a
/// word starts a new one: `Todo board` and `TodoBoard` are both `TB`,
/// `inventory` is `I`, and `A` when nothing is left. Only `A-Z` and `0-9` have
/// outlines, so an accented Latin letter is written without its accent and a
/// word that starts with any other letter is skipped.
pub fn initials( name: &str ) -> String {
	let mut words: Vec<String> = Vec::new();
	let mut current = String::new();
	let mut previous = ' ';
	for character in name.chars() {
		let letter = character.is_alphanumeric();
		let starts = letter && character.is_uppercase() && previous.is_lowercase();
		if ( !letter || starts ) && !current.is_empty() {
			words.push( std::mem::take( &mut current ) );
		}
		if letter {
			current.push( character );
		}
		previous = character;
	}
	if !current.is_empty() {
		words.push( current );
	}
	let result: String = words
		.iter()
		.take( 2 )
		.filter_map( |word| word.chars().next() )
		.filter_map( plain_letter )
		.collect();
	if result.is_empty() { "A".to_string() } else { result }
}

/// The `A-Z` or `0-9` a character is written as, or `None`.
fn plain_letter( character: char ) -> Option<char> {
	if character.is_ascii_alphanumeric() {
		return Some( character.to_ascii_uppercase() );
	}
	let base = match character.to_lowercase().next()? {
		'à'..='å' | 'ā' | 'ă' | 'ą' => 'A',
		'ç' | 'ć' | 'č' | 'ĉ' | 'ċ' => 'C',
		'ď' | 'đ' => 'D',
		'è'..='ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'E',
		'ğ' | 'ĝ' | 'ġ' | 'ģ' => 'G',
		'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => 'I',
		'ł' | 'ĺ' | 'ľ' | 'ļ' => 'L',
		'ñ' | 'ń' | 'ň' | 'ņ' => 'N',
		'ò'..='ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => 'O',
		'ŕ' | 'ř' | 'ŗ' => 'R',
		'ś' | 'š' | 'ş' | 'ŝ' => 'S',
		'ť' | 'ţ' => 'T',
		'ù'..='ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => 'U',
		'ý' | 'ÿ' => 'Y',
		'ź' | 'ž' | 'ż' => 'Z',
		_ => return None,
	};
	Some( base )
}

/// `app.accent` is empty or `#rrggbb`.
pub fn valid_accent( value: &str ) -> bool {
	value.is_empty()
		|| ( value.len() == 7
			&& value.starts_with( '#' )
			&& value[ 1.. ].bytes().all( |byte| byte.is_ascii_hexdigit() ) )
}

/// `app.initials` is empty, or one to three of `A-Z`, `a-z`, `0-9`.
pub fn valid_initials( value: &str ) -> bool {
	value.len() <= 3 && value.bytes().all( |byte| byte.is_ascii_alphanumeric() )
}

/// `app.look` is empty, `style1` or `style2`.
pub fn valid_look( value: &str ) -> bool {
	value.is_empty() || value == STYLE1 || value == STYLE2
}

// ---- Color ----

fn rgb( hex: &str ) -> [ f64; 3 ] {
	let value = u32::from_str_radix( hex.trim_start_matches( '#' ) , 16 ).unwrap_or( 0 );
	[ f64::from( value >> 16 & 0xff ) , f64::from( value >> 8 & 0xff ) , f64::from( value & 0xff ) ]
}

/// `percent` of `over`, the rest `under`.
fn mix( over: &str , under: &str , percent: f64 ) -> String {
	let ( a , b ) = ( rgb( over ) , rgb( under ) );
	let channel = |index: usize| {
		( a[ index ] * percent / 100.0 + b[ index ] * ( 100.0 - percent ) / 100.0 ).round() as u32
	};
	format!( "#{:02x}{:02x}{:02x}" , channel( 0 ) , channel( 1 ) , channel( 2 ) )
}

/// WCAG relative luminance.
fn luminance( hex: &str ) -> f64 {
	let weights = [ 0.2126 , 0.7152 , 0.0722 ];
	rgb( hex )
		.iter()
		.zip( weights )
		.map( |( channel , weight )| {
			let value = channel / 255.0;
			let linear =
				if value <= 0.03928 { value / 12.92 } else { ( ( value + 0.055 ) / 1.055 ).powf( 2.4 ) };
			linear * weight
		} )
		.sum()
}

fn contrast( first: &str , second: &str ) -> f64 {
	let ( a , b ) = ( luminance( first ) , luminance( second ) );
	( a.max( b ) + 0.05 ) / ( a.min( b ) + 0.05 )
}

/// `color` mixed toward near-black until it has at least `ratio` contrast
/// with the color itself.
fn deepen( color: &str , ratio: f64 ) -> String {
	let mut result = color.to_string();
	for percent in ( 0..=100 ).step_by( 2 ) {
		result = mix( "#16121c" , color , f64::from( percent ) );
		if contrast( &result , color ) >= ratio {
			break;
		}
	}
	result
}

/// White when it reads on `color`, else near-black.
fn ink_on( color: &str ) -> String {
	if contrast( "#ffffff" , color ) < 4.5 { "#16121c".into() } else { "#ffffff".into() }
}

// ---- Drawing ----

/// The icon is drawn in a 1000-unit square, then scaled to each size.
const CANVAS: f32 = 1000.0;

#[derive( Debug , Clone , Copy )]
enum Step {
	Move( f32 , f32 ),
	Line( f32 , f32 ),
	Quad( f32 , f32 , f32 , f32 ),
	Cube( f32 , f32 , f32 , f32 , f32 , f32 ),
}

type Outline = Vec<Step>;

struct Glyph {
	advance: f32,
	outline: Outline,
}

const GLYPH_UNITS: f32 = 2048.0;

fn glyphs() -> &'static HashMap<char , Glyph> {
	static GLYPHS: OnceLock<HashMap<char , Glyph>> = OnceLock::new();
	GLYPHS.get_or_init( || {
		include_str!( "brand_glyphs.txt" )
			.lines()
			.filter( |line| !line.starts_with( '#' ) && !line.is_empty() )
			.filter_map( |line| {
				let mut parts = line.splitn( 3 , ' ' );
				let character = parts.next()?.chars().next()?;
				let advance = parts.next()?.parse().ok()?;
				Some( ( character , Glyph { advance , outline: parse_outline( parts.next()? ) } ) )
			} )
			.collect()
	} )
}

fn parse_outline( text: &str ) -> Outline {
	let mut steps = Vec::new();
	let mut tokens = text.split( ' ' ).peekable();
	while let Some( token ) = tokens.next() {
		let ( letter , first ) = token.split_at( 1 );
		let mut number = |first: Option<&str>| -> f32 {
			first
				.map( str::to_string )
				.or_else( || tokens.next().map( str::to_string ) )
				.and_then( |text| text.parse().ok() )
				.unwrap_or( 0.0 )
		};
		match letter {
			"M" => {
				let x = number( Some( first ) );
				steps.push( Step::Move( x , number( None ) ) );
			}
			"L" => {
				let x = number( Some( first ) );
				steps.push( Step::Line( x , number( None ) ) );
			}
			"Q" => {
				let ( x1 , y1 ) = ( number( Some( first ) ) , number( None ) );
				steps.push( Step::Quad( x1 , y1 , number( None ) , number( None ) ) );
			}
			_ => {}
		}
	}
	steps
}

/// The rounded square the initials sit on, or the whole square for the
/// home-screen icon, which the phone rounds itself.
fn background( rounded: bool ) -> Outline {
	if !rounded {
		return vec![
			Step::Move( 0.0 , 0.0 ),
			Step::Line( CANVAS , 0.0 ),
			Step::Line( CANVAS , CANVAS ),
			Step::Line( 0.0 , CANVAS ),
		];
	}
	const RADIUS: f32 = 230.0;
	// 1 - 0.5523: a quarter circle as a cubic.
	const HANDLE: f32 = RADIUS * 0.4477;
	vec![
		Step::Move( RADIUS , 0.0 ),
		Step::Line( CANVAS - RADIUS , 0.0 ),
		Step::Cube( CANVAS - HANDLE , 0.0 , CANVAS , HANDLE , CANVAS , RADIUS ),
		Step::Line( CANVAS , CANVAS - RADIUS ),
		Step::Cube( CANVAS , CANVAS - HANDLE , CANVAS - HANDLE , CANVAS , CANVAS - RADIUS , CANVAS ),
		Step::Line( RADIUS , CANVAS ),
		Step::Cube( HANDLE , CANVAS , 0.0 , CANVAS - HANDLE , 0.0 , CANVAS - RADIUS ),
		Step::Line( 0.0 , RADIUS ),
		Step::Cube( 0.0 , HANDLE , HANDLE , 0.0 , RADIUS , 0.0 ),
	]
}

/// The initials' outlines, centered: one letter large, two or three smaller
/// so they still fit inside the rounded corners.
fn letters( initials: &str ) -> Outline {
	let size = match initials.chars().count() {
		1 => 600.0,
		2 => 470.0,
		_ => 360.0,
	};
	let scale = size / GLYPH_UNITS;
	let table = glyphs();
	let mut pen = 0.0;
	let mut shape: Outline = Vec::new();
	for character in initials.chars() {
		let Some( glyph ) = table.get( &character.to_ascii_uppercase() ) else { continue };
		shape.extend( glyph.outline.iter().map( |step| shifted( *step , pen , 0.0 , scale ) ) );
		pen += glyph.advance * scale;
	}
	let Some( ( min , max ) ) = bounds( &shape ) else { return shape };
	let shift_x = CANVAS / 2.0 - ( min.0 + max.0 ) / 2.0;
	let shift_y = CANVAS / 2.0 - ( min.1 + max.1 ) / 2.0;
	shape.iter().map( |step| shifted( *step , shift_x , shift_y , 1.0 ) ).collect()
}

/// `step` scaled by `scale`, then moved by (`dx`, `dy`).
fn shifted( step: Step , dx: f32 , dy: f32 , scale: f32 ) -> Step {
	let x = |value: f32| value * scale + dx;
	let y = |value: f32| value * scale + dy;
	// A glyph is in font units until `scale` brings it to the canvas.
	match step {
		Step::Move( a , b ) => Step::Move( x( a ) , y( b ) ),
		Step::Line( a , b ) => Step::Line( x( a ) , y( b ) ),
		Step::Quad( a , b , c , d ) => Step::Quad( x( a ) , y( b ) , x( c ) , y( d ) ),
		Step::Cube( a , b , c , d , e , f ) => Step::Cube( x( a ) , y( b ) , x( c ) , y( d ) , x( e ) , y( f ) ),
	}
}

/// The box around the drawn points (control points included, which holds
/// for the glyphs: their curves stay close to them).
fn bounds( shape: &Outline ) -> Option<( ( f32 , f32 ) , ( f32 , f32 ) )> {
	let mut points = Vec::new();
	for step in shape {
		match *step {
			Step::Move( a , b ) | Step::Line( a , b ) => points.push( ( a , b ) ),
			Step::Quad( a , b , c , d ) => points.extend( [ ( a , b ) , ( c , d ) ] ),
			Step::Cube( a , b , c , d , e , f ) => points.extend( [ ( a , b ) , ( c , d ) , ( e , f ) ] ),
		}
	}
	let first = *points.first()?;
	let ( mut min , mut max ) = ( first , first );
	for ( x , y ) in points {
		min = ( min.0.min( x ) , min.1.min( y ) );
		max = ( max.0.max( x ) , max.1.max( y ) );
	}
	Some( ( min , max ) )
}

/// The outline as an SVG path's `d`.
fn path_data( shape: &Outline ) -> String {
	let mut out = String::new();
	for ( index , step ) in shape.iter().enumerate() {
		match *step {
			Step::Move( a , b ) => {
				if index > 0 {
					out.push( 'Z' );
				}
				out.push_str( &format!( "M{a:.1} {b:.1}" ) );
			}
			Step::Line( a , b ) => out.push_str( &format!( "L{a:.1} {b:.1}" ) ),
			Step::Quad( a , b , c , d ) => out.push_str( &format!( "Q{a:.1} {b:.1} {c:.1} {d:.1}" ) ),
			Step::Cube( a , b , c , d , e , f ) => {
				out.push_str( &format!( "C{a:.1} {b:.1} {c:.1} {d:.1} {e:.1} {f:.1}" ) );
			}
		}
	}
	out.push( 'Z' );
	out
}

/// The outline as closed polygons in canvas units, curves cut into short lines.
fn flatten( shape: &Outline ) -> Vec<Vec<( f32 , f32 )>> {
	const PIECES: usize = 16;
	let mut contours: Vec<Vec<( f32 , f32 )>> = Vec::new();
	let mut at = ( 0.0 , 0.0 );
	for step in shape {
		match *step {
			Step::Move( x , y ) => {
				contours.push( vec![ ( x , y ) ] );
				at = ( x , y );
			}
			Step::Line( x , y ) => {
				if let Some( contour ) = contours.last_mut() {
					contour.push( ( x , y ) );
				}
				at = ( x , y );
			}
			Step::Quad( cx , cy , x , y ) => {
				if let Some( contour ) = contours.last_mut() {
					for piece in 1..=PIECES {
						let t = piece as f32 / PIECES as f32;
						let u = 1.0 - t;
						contour.push( (
							u * u * at.0 + 2.0 * u * t * cx + t * t * x,
							u * u * at.1 + 2.0 * u * t * cy + t * t * y,
						) );
					}
				}
				at = ( x , y );
			}
			Step::Cube( c1x , c1y , c2x , c2y , x , y ) => {
				if let Some( contour ) = contours.last_mut() {
					for piece in 1..=PIECES {
						let t = piece as f32 / PIECES as f32;
						let u = 1.0 - t;
						contour.push( (
							u * u * u * at.0
								+ 3.0 * u * u * t * c1x
								+ 3.0 * u * t * t * c2x
								+ t * t * t * x,
							u * u * u * at.1
								+ 3.0 * u * u * t * c1y
								+ 3.0 * u * t * t * c2y
								+ t * t * t * y,
						) );
					}
				}
				at = ( x , y );
			}
		}
	}
	contours
}

/// A square picture, 8 bits a channel, not premultiplied.
#[derive( Clone )]
struct Picture {
	size: usize,
	pixels: Vec<u8>,
}

impl Picture {
	fn blank( size: usize ) -> Picture {
		Picture { size , pixels: vec![ 0; size * size * 4 ] }
	}

	/// Paints `shape` (canvas units) in `paint`, with the nonzero rule.
	fn fill( &mut self , shape: &Outline , paint: [ u8; 3 ] ) {
		const ACROSS: usize = 8;
		let size = self.size;
		let scale = size as f32 / CANVAS;
		let edges: Vec<( ( f32 , f32 ) , ( f32 , f32 ) )> = flatten( shape )
			.iter()
			.flat_map( |contour| {
				( 0..contour.len() ).map( move |index| {
					let from = contour[ index ];
					let to = contour[ ( index + 1 ) % contour.len() ];
					( ( from.0 * scale , from.1 * scale ) , ( to.0 * scale , to.1 * scale ) )
				} )
			} )
			.filter( |( from , to )| from.1 != to.1 )
			.collect();
		let mut coverage = vec![ 0.0_f32; size ];
		let mut crossings: Vec<( f32 , i32 )> = Vec::new();
		for row in 0..size {
			coverage.iter_mut().for_each( |value| *value = 0.0 );
			for sub in 0..ACROSS {
				let y = row as f32 + ( sub as f32 + 0.5 ) / ACROSS as f32;
				crossings.clear();
				for ( from , to ) in &edges {
					let ( low , high , direction ) =
						if from.1 < to.1 { ( from , to , 1 ) } else { ( to , from , -1 ) };
					if y >= low.1 && y < high.1 {
						let x = low.0 + ( y - low.1 ) * ( high.0 - low.0 ) / ( high.1 - low.1 );
						crossings.push( ( x , direction ) );
					}
				}
				crossings.sort_by( |a , b| a.0.total_cmp( &b.0 ) );
				let mut winding = 0;
				for pair in crossings.windows( 2 ) {
					winding += pair[ 0 ].1;
					if winding != 0 {
						add_span( &mut coverage , pair[ 0 ].0 , pair[ 1 ].0 , 1.0 / ACROSS as f32 );
					}
				}
			}
			for ( column , amount ) in coverage.iter().enumerate() {
				if *amount > 0.0 {
					self.paint_pixel( column , row , paint , amount.min( 1.0 ) );
				}
			}
		}
	}

	/// `paint` over what is there, `amount` of it.
	fn paint_pixel( &mut self , column: usize , row: usize , paint: [ u8; 3 ] , amount: f32 ) {
		let at = ( row * self.size + column ) * 4;
		let below = self.pixels[ at + 3 ] as f32 / 255.0;
		let alpha = amount + below * ( 1.0 - amount );
		for channel in 0..3 {
			let mixed = f32::from( paint[ channel ] ) * amount
				+ f32::from( self.pixels[ at + channel ] ) * below * ( 1.0 - amount );
			self.pixels[ at + channel ] = ( mixed / alpha ).round().clamp( 0.0 , 255.0 ) as u8;
		}
		self.pixels[ at + 3 ] = ( alpha * 255.0 ).round().clamp( 0.0 , 255.0 ) as u8;
	}

	fn png( &self ) -> Vec<u8> {
		let mut out = Vec::new();
		let mut encoder = png::Encoder::new( &mut out , self.size as u32 , self.size as u32 );
		encoder.set_color( png::ColorType::Rgba );
		encoder.set_depth( png::BitDepth::Eight );
		encoder.set_compression( png::Compression::Fast );
		let written =
			encoder.write_header().and_then( |mut writer| writer.write_image_data( &self.pixels ) );
		if written.is_err() {
			out.clear();
		}
		out
	}
}

/// Adds `weight` to every pixel's share of the span from `start` to `end`.
fn add_span( coverage: &mut [ f32 ] , start: f32 , end: f32 , weight: f32 ) {
	let start = start.max( 0.0 );
	let end = end.min( coverage.len() as f32 );
	if end <= start {
		return;
	}
	let first = start as usize;
	let last = ( end.ceil() as usize ).min( coverage.len() );
	for column in first..last {
		let from = start.max( column as f32 );
		let to = end.min( column as f32 + 1.0 );
		coverage[ column ] += ( to - from ).max( 0.0 ) * weight;
	}
}

fn paint_of( hex: &str ) -> [ u8; 3 ] {
	let channels = rgb( hex );
	[ channels[ 0 ] as u8 , channels[ 1 ] as u8 , channels[ 2 ] as u8 ]
}

impl Brand {
	/// The monogram as an SVG document.
	fn svg( &self ) -> String {
		format!(
			"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1000 1000\"><path fill=\"{}\" d=\"{}\"/><path fill=\"{}\" d=\"{}\"/></svg>\n",
			self.accent,
			path_data( &background( true ) ),
			self.ink,
			path_data( &letters( &self.initials ) )
		)
	}

	/// The monogram `size` pixels square. `rounded` false fills the whole
	/// square, for the home-screen icon.
	fn picture( &self , size: usize , rounded: bool ) -> Picture {
		let mut picture = Picture::blank( size );
		picture.fill( &background( rounded ) , paint_of( &self.accent ) );
		picture.fill( &letters( &self.initials ) , paint_of( &self.ink ) );
		picture
	}
}

// ---- An app's own icon.png ----

/// The PNG decoded, or `None` when it is not one.
fn decode( bytes: &[ u8 ] ) -> Option<( usize , usize , Vec<u8> )> {
	let mut decoder = png::Decoder::new( std::io::Cursor::new( bytes ) );
	decoder.set_transformations( png::Transformations::EXPAND | png::Transformations::STRIP_16 );
	let mut reader = decoder.read_info().ok()?;
	let mut buffer = vec![ 0; reader.output_buffer_size()? ];
	let info = reader.next_frame( &mut buffer ).ok()?;
	let ( width , height ) = ( info.width as usize , info.height as usize );
	let data = &buffer[ ..info.buffer_size() ];
	let rgba: Vec<u8> = match info.color_type {
		png::ColorType::Rgba => data.to_vec(),
		png::ColorType::Rgb => data.chunks( 3 ).flat_map( |p| [ p[ 0 ] , p[ 1 ] , p[ 2 ] , 255 ] ).collect(),
		png::ColorType::Grayscale => data.iter().flat_map( |g| [ *g , *g , *g , 255 ] ).collect(),
		png::ColorType::GrayscaleAlpha => {
			data.chunks( 2 ).flat_map( |p| [ p[ 0 ] , p[ 0 ] , p[ 0 ] , p[ 1 ] ] ).collect()
		}
		png::ColorType::Indexed => return None,
	};
	( width > 0 && height > 0 && rgba.len() == width * height * 4 ).then_some( ( width , height , rgba ) )
}

/// The picture at `size` pixels square: each new pixel is the average of the
/// source area it covers (a box filter), which keeps a large logo sharp when
/// it is made small and smooth when it is made larger.
fn scaled( width: usize , height: usize , pixels: &[ u8 ] , size: usize ) -> Picture {
	let mut out = Picture::blank( size );
	for row in 0..size {
		let top = row * height / size;
		let bottom = ( ( ( row + 1 ) * height ).div_ceil( size ) ).clamp( top + 1 , height );
		for column in 0..size {
			let left = column * width / size;
			let right = ( ( ( column + 1 ) * width ).div_ceil( size ) ).clamp( left + 1 , width );
			let ( mut sum , mut alpha_sum , mut count ) = ( [ 0.0_f32; 3 ] , 0.0_f32 , 0.0_f32 );
			for y in top..bottom {
				for x in left..right {
					let at = ( y * width + x ) * 4;
					let alpha = f32::from( pixels[ at + 3 ] ) / 255.0;
					for channel in 0..3 {
						sum[ channel ] += f32::from( pixels[ at + channel ] ) * alpha;
					}
					alpha_sum += alpha;
					count += 1.0;
				}
			}
			let at = ( row * size + column ) * 4;
			if alpha_sum > 0.0 {
				for channel in 0..3 {
					out.pixels[ at + channel ] = ( sum[ channel ] / alpha_sum ).round() as u8;
				}
			}
			out.pixels[ at + 3 ] = ( alpha_sum / count * 255.0 ).round() as u8;
		}
	}
	out
}

/// An SVG that only shows a PNG: what `/icon.svg` answers for an app with its
/// own icon, so every page can link the one name.
fn wrap_png( encoded: &[ u8 ] ) -> String {
	format!(
		"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\"><image width=\"512\" height=\"512\" href=\"data:image/png;base64,{}\"/></svg>\n",
		crate::encryption::base64( encoded )
	)
}

/// PNGs packed into a `.ico`, which every browser reads.
fn ico( pictures: &[ Picture ] ) -> Vec<u8> {
	let encoded: Vec<Vec<u8>> = pictures.iter().map( Picture::png ).collect();
	let mut out = Vec::new();
	out.extend_from_slice( &0_u16.to_le_bytes() );
	out.extend_from_slice( &1_u16.to_le_bytes() );
	out.extend_from_slice( &( pictures.len() as u16 ).to_le_bytes() );
	let mut offset = 6 + 16 * pictures.len();
	for ( picture , data ) in pictures.iter().zip( &encoded ) {
		let side = if picture.size >= 256 { 0 } else { picture.size as u8 };
		out.extend_from_slice( &[ side , side , 0 , 0 ] );
		out.extend_from_slice( &1_u16.to_le_bytes() );
		out.extend_from_slice( &32_u16.to_le_bytes() );
		out.extend_from_slice( &( data.len() as u32 ).to_le_bytes() );
		out.extend_from_slice( &( offset as u32 ).to_le_bytes() );
		offset += data.len();
	}
	for data in &encoded {
		out.extend_from_slice( data );
	}
	out
}

// ---- The files ----

struct File {
	body: Bytes,
	content_type: &'static str,
	etag: String,
}

/// Every brand file for one set of settings.
pub struct Icons {
	files: HashMap<&'static str , File>,
}

impl Icons {
	/// Makes every file. `own` is the bytes of `static/icon.png`; one that is
	/// not a PNG is ignored (UI-60).
	pub fn build( brand: Brand , own: Option<&[ u8 ]> ) -> Icons {
		let source = own.and_then( decode );
		let picture = |size: usize , rounded: bool| match &source {
			Some( ( width , height , pixels ) ) => scaled( *width , *height , pixels , size ),
			None => brand.picture( size , rounded ),
		};
		let svg = match &source {
			Some( ( width , height , pixels ) ) => wrap_png( &scaled( *width , *height , pixels , 512 ).png() ),
			None => brand.svg(),
		};
		let manifest = serde_json::to_string_pretty( &serde_json::json!( {
			"name": brand.name,
			"short_name": brand.name,
			"start_url": "/",
			"display": "standalone",
			"theme_color": brand.accent,
			"background_color": "#ffffff",
			"icons": [
				{ "src": "/icon-192.png" , "sizes": "192x192" , "type": "image/png" },
				{ "src": "/icon-512.png" , "sizes": "512x512" , "type": "image/png" },
				{ "src": "/icon.svg" , "sizes": "any" , "type": "image/svg+xml" },
			],
		} ) )
		.expect( "a JSON value always serializes" );
		let mut files = HashMap::new();
		let mut add = |path: &'static str , body: Vec<u8> , content_type: &'static str| {
			let etag = etag( &body );
			files.insert( path , File { body: Bytes::from( body ) , content_type , etag } );
		};
		add(
			"/favicon.ico",
			ico( &[ picture( 16 , true ) , picture( 32 , true ) , picture( 48 , true ) ] ),
			"image/x-icon",
		);
		add( "/icon.svg" , svg.into_bytes() , "image/svg+xml" );
		add( "/icon-192.png" , picture( 192 , true ).png() , "image/png" );
		add( "/icon-512.png" , picture( 512 , true ).png() , "image/png" );
		add( "/apple-touch-icon.png" , picture( 180 , false ).png() , "image/png" );
		add( "/site.webmanifest" , format!( "{manifest}\n" ).into_bytes() , "application/manifest+json" );
		add( "/js/brand.js" , brand_script( &brand ).into_bytes() , "text/javascript; charset=utf-8" );
		Icons { files }
	}

	/// The answer for one of [`PATHS`]: always fresh text-style (UI-57),
	/// `private, no-cache` and a tag, 304 when it still matches.
	pub fn reply( &self , path: &str , conditions: &Conditions ) -> Option<Reply> {
		let file = self.files.get( path )?;
		let headers =
			vec![ ( "Cache-Control" , "private, no-cache".to_string() ) , ( "ETag" , file.etag.clone() ) ];
		if etag_matches( conditions.if_none_match , &file.etag ) {
			return Some( Reply { status: 304 , headers , body: Bytes::new() } );
		}
		let mut headers = headers;
		headers.push( ( "Content-Type" , file.content_type.to_string() ) );
		Some( Reply { status: 200 , headers , body: file.body.clone() } )
	}
}

/// `/js/brand.js`: the brand as an object, and the look on `<html>`. `<`, `>`
/// and `&` are escaped so a name cannot close the script.
fn brand_script( brand: &Brand ) -> String {
	let json = serde_json::to_string( brand )
		.expect( "a brand always serializes" )
		.replace( '<' , "\\u003c" )
		.replace( '>' , "\\u003e" )
		.replace( '&' , "\\u0026" );
	format!(
		"// The app's accent, monogram and look (src/brand.rs), read by theme.js.\nconst Brand = {json};\ndocument.documentElement.setAttribute( \"data-look\" , Brand.look );\n"
	)
}

/// Makes the files on first ask and keeps them until a setting or
/// `static/icon.png` changes (UI-57).
#[derive( Default )]
pub struct BrandCache {
	current: Mutex<Option<( String , Arc<Icons> )>>,
}

impl BrandCache {
	/// The files for these settings. `own_icon` is `static/icon.png` as read
	/// now, or `None`.
	pub fn icons( &self , settings: &BrandSettings , own_icon: Option<&[ u8 ]> ) -> Arc<Icons> {
		let brand = Brand::from( settings );
		let key = format!(
			"{}\0{}\0{}\0{}\0{}",
			brand.name,
			brand.initials,
			brand.accent,
			brand.look,
			own_icon.map( etag ).unwrap_or_default()
		);
		let mut current = self.current.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
		if let Some( ( known , icons ) ) = current.as_ref()
			&& *known == key
		{
			return icons.clone();
		}
		let icons = Arc::new( Icons::build( brand , own_icon ) );
		*current = Some( ( key , icons.clone() ) );
		icons
	}
}
