//! The banner and picture of someone who uploaded none, in a color they
//! chose. The color is in the file's name, so any app can load them and a
//! new color is never an old copy: `/img/header-3a6ea5.png`.

use std::io::Cursor;

use bytes::Bytes;
use image::{ DynamicImage , ImageFormat , Rgb , RgbImage };

/// The banner's color when nobody chose one. Must match `img/header.png`.
pub const DEFAULT_COLOR: &str = "#90959c";
/// The background and the figure of `img/avatar.png`, by their red.
const BEHIND: f32 = 0x76 as f32;
const FIGURE: f32 = 0xee as f32;
const LIGHT: [ u8; 3 ] = [ 0xee , 0xf0 , 0xf2 ];
const DARK: [ u8; 3 ] = [ 0x3c , 0x40 , 0x46 ];
/// How bright a background may be before the figure on it is dark.
const BRIGHT: f32 = 160.0;

/// `#rrggbb` in lower case, or `None` for anything else.
pub fn parse( text: &str ) -> Option<String> {
	let digits = text.strip_prefix( '#' )?;
	rgb( &digits.to_ascii_lowercase() ).map( |_| text.to_ascii_lowercase() )
}

fn rgb( digits: &str ) -> Option<[ u8; 3 ]> {
	if digits.len() != 6 || !digits.bytes().all( |byte| matches!( byte , b'0'..=b'9' | b'a'..=b'f' ) ) {
		return None;
	}
	let part = |at: usize| u8::from_str_radix( &digits[ at..at + 2 ] , 16 ).ok();
	Some( [ part( 0 )? , part( 2 )? , part( 4 )? ] )
}

pub fn avatar_path( color: &str ) -> String {
	format!( "/img/avatar-{}.png" , color.trim_start_matches( '#' ) )
}

pub fn header_path( color: &str ) -> String {
	format!( "/img/header-{}.png" , color.trim_start_matches( '#' ) )
}

/// The file such a path names. `plain_avatar` is `img/avatar.png`.
pub fn file( path: &str , plain_avatar: impl FnOnce() -> Option<Bytes> ) -> Option<Bytes> {
	let name = path.strip_prefix( "/img/" )?.strip_suffix( ".png" )?;
	let picture = if let Some( digits ) = name.strip_prefix( "header-" ) {
		RgbImage::from_pixel( 600 , 200 , Rgb( rgb( digits )? ) )
	} else {
		avatar( rgb( name.strip_prefix( "avatar-" )? )? , &plain_avatar()? )?
	};
	let mut out = Cursor::new( Vec::new() );
	DynamicImage::ImageRgb8( picture ).write_to( &mut out , ImageFormat::Png ).ok()?;
	Some( out.into_inner().into() )
}

fn avatar( color: [ u8; 3 ] , plain: &[ u8 ] ) -> Option<RgbImage> {
	// A little darker than the banner it sits on.
	let behind = color.map( |part| f32::from( part ) * 0.82 );
	let brightness = 0.299 * behind[ 0 ] + 0.587 * behind[ 1 ] + 0.114 * behind[ 2 ];
	let figure = if brightness > BRIGHT { DARK } else { LIGHT };
	let mut picture = image::load_from_memory_with_format( plain , ImageFormat::Png ).ok()?.to_rgb8();
	for pixel in picture.pixels_mut() {
		let amount = ( ( f32::from( pixel[ 0 ] ) - BEHIND ) / ( FIGURE - BEHIND ) ).clamp( 0.0 , 1.0 );
		for part in 0..3 {
			let mixed = behind[ part ] + ( f32::from( figure[ part ] ) - behind[ part ] ) * amount;
			pixel[ part ] = mixed.round() as u8;
		}
	}
	Some( picture )
}

#[cfg( test )]
mod tests {
	use super::*;

	const PLAIN_AVATAR: &[ u8 ] = include_bytes!( "../static/img/avatar.png" );
	const PLAIN_HEADER: &[ u8 ] = include_bytes!( "../static/img/header.png" );

	fn made( path: &str ) -> Option<RgbImage> {
		let bytes = file( path , || Some( Bytes::from_static( PLAIN_AVATAR ) ) )?;
		Some( image::load_from_memory( &bytes ).unwrap().to_rgb8() )
	}

	#[test]
	fn only_a_color_is_a_color() {
		assert_eq!( parse( "#3A6eA5" ).as_deref() , Some( "#3a6ea5" ) );
		for bad in [ "" , "3a6ea5" , "#3a6ea" , "#3a6ea5f" , "#3a6eg5" , "red" , "#é1234" ] {
			assert_eq!( parse( bad ) , None , "{bad}" );
		}
	}

	#[test]
	fn the_pictures_are_in_the_color() {
		let header = made( &header_path( "#3a6ea5" ) ).unwrap();
		assert_eq!( ( header.dimensions() , header.get_pixel( 0 , 0 ).0 ) , ( ( 600 , 200 ) , [ 0x3a , 0x6e , 0xa5 ] ) );
		let avatar = made( &avatar_path( "#3a6ea5" ) ).unwrap();
		assert_eq!( ( avatar.get_pixel( 0 , 0 ).0 , avatar.get_pixel( 100 , 78 ).0 ) , ( [ 48 , 90 , 135 ] , LIGHT ) );
		let pale = made( &avatar_path( "#ffffff" ) ).unwrap();
		assert_eq!( pale.get_pixel( 100 , 78 ).0 , DARK );
		for bad in [ "/img/header-red.png" , "/img/avatar-3A6EA5.png" , "/img/header-3a6ea5.jpg" , "/img/other-3a6ea5.png" ] {
			assert!( made( bad ).is_none() , "{bad}" );
		}
	}

	#[test]
	fn the_default_color_is_the_plain_banner() {
		let plain = image::load_from_memory( PLAIN_HEADER ).unwrap().to_rgb8();
		assert_eq!( made( &header_path( DEFAULT_COLOR ) ).unwrap().get_pixel( 0 , 0 ) , plain.get_pixel( 0 , 0 ) );
	}
}
