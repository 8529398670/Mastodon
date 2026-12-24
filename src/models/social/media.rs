//! Pictures and videos. A picture is decoded and written again, which leaves
//! behind where it was taken and by what. A video is kept as it was sent.
//!
//! One from another server is a record with an address: its bytes come the
//! first time someone here looks at it, and may be dropped again.

use std::io::Cursor;
use std::path::Path;

use image::{ AnimationDecoder , DynamicImage , GenericImageView , ImageDecoder , ImageFormat , ImageReader };
use serde::{ Deserialize , Serialize };

use super::{ new_id , no_record , unprocessable };
use crate::db::{ SOCIAL_MEDIA , SealedField , Store , Tx };
use crate::encryption::{ Key , random_token };
use crate::errors::{ Result , conflict };
use crate::models::files::{ self , Dirs , File , Reader , Staged , Staging };
use crate::time::Time;

pub const SEALED_FIELDS: [ SealedField; 2 ] = [
	SealedField { bucket: SOCIAL_MEDIA , field: "key" , purpose: "files" },
	SealedField { bucket: SOCIAL_MEDIA , field: "small_key" , purpose: "files" },
];

pub const MAX_DESCRIPTION: usize = 1500;
/// A picture of more pixels is refused before it is decoded.
pub const MAX_PIXELS: u64 = 40_000_000;
/// A larger one is made this size.
const KEPT_PIXELS: u64 = 3840 * 2160;
const SMALL_PIXELS: u64 = 640 * 360;
const MOST_MEMORY: u64 = 200 << 20;
/// The frames of an animation together.
const ANIMATED_PIXELS: u64 = 120_000_000;
/// What nothing shows is kept this long, for a post being written again.
const LOOSE_HOURS: i64 = 24;

pub const TYPES: &[ &str ] = &[
	"image/jpeg",
	"image/png",
	"image/gif",
	"image/webp",
	"video/mp4",
	"video/quicktime",
	"video/webm",
];

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Media {
	pub id: u64,
	pub account_id: u64,
	/// `image`, `video` or `unknown`.
	pub kind: String,
	pub content_type: String,
	/// What makes its address impossible to guess.
	pub token: String,
	pub description: String,
	pub focus: Option<( f64 , f64 )>,
	pub blurhash: String,
	pub width: u32,
	pub height: u32,
	pub small_width: u32,
	pub small_height: u32,

	/// The bytes: the file's name, length and sealed key. No name, no bytes.
	pub file: String,
	pub size: u64,
	pub key: String,
	pub small: String,
	pub small_size: u64,
	pub small_type: String,
	pub small_key: String,

	/// Where it is on the server it came from.
	pub remote_url: String,
	pub used_at: Option<Time>,

	/// The post, or the profile, that shows it. 0 for none.
	pub shown_by: u64,
	pub loose_since: Option<Time>,
	pub created_at: Option<Time>,
}

impl Media {
	pub fn is_local( &self ) -> bool {
		self.remote_url.is_empty()
	}

	pub fn bytes( &self ) -> u64 {
		self.size + self.small_size
	}

	/// The last part of its address.
	pub fn name( &self ) -> String {
		format!( "{}-{}" , self.id , self.token )
	}

	fn stored( &self , small: bool ) -> File {
		let ( id , size , key ) = if small {
			( &self.small , self.small_size , &self.small_key )
		} else {
			( &self.file , self.size , &self.key )
		};
		File {
			id: id.clone(),
			size,
			chunks: files::chunks_for( size ),
			key: key.clone(),
			..File::default()
		}
	}
}

/// A file that was checked and is ready to be kept.
#[derive( Debug , Default )]
pub struct Prepared {
	pub kind: &'static str,
	pub content_type: &'static str,
	pub bytes: Vec<u8>,
	pub small_type: &'static str,
	pub small: Vec<u8>,
	pub width: u32,
	pub height: u32,
	pub small_width: u32,
	pub small_height: u32,
	pub blurhash: String,
}

fn unsupported() -> anyhow::Error {
	unprocessable( "Validation failed: File content type is invalid. Send a JPEG, PNG, GIF, WebP, MP4 or WebM" ).into()
}

fn too_large( most: u64 ) -> anyhow::Error {
	unprocessable( format!( "Validation failed: File size must be less than {} MB" , most >> 20 ) ).into()
}

/// The type a file has by its first bytes. What the sender calls it does not
/// count.
fn sniff( bytes: &[ u8 ] ) -> Option<&'static str> {
	if bytes.starts_with( b"\xff\xd8\xff" ) {
		return Some( "image/jpeg" );
	}
	if bytes.starts_with( b"\x89PNG\r\n\x1a\n" ) {
		return Some( "image/png" );
	}
	if bytes.starts_with( b"GIF87a" ) || bytes.starts_with( b"GIF89a" ) {
		return Some( "image/gif" );
	}
	if bytes.starts_with( b"RIFF" ) && bytes.get( 8..12 ) == Some( b"WEBP" ) {
		return Some( "image/webp" );
	}
	if bytes.starts_with( b"\x1a\x45\xdf\xa3" ) {
		return Some( "video/webm" );
	}
	if bytes.get( 4..8 ) == Some( b"ftyp" ) {
		return match bytes.get( 8..12 )? {
			b"qt  " => Some( "video/quicktime" ),
			b"isom" | b"iso2" | b"iso4" | b"iso5" | b"iso6" | b"mp41" | b"mp42" | b"avc1"
			| b"M4V " | b"M4VP" | b"dash" | b"MSNV" => Some( "video/mp4" ),
			_ => None,
		};
	}
	None
}

/// Checks a file and makes what is kept of it. Slow: never inside a
/// transaction.
pub fn prepare( bytes: &[ u8 ] , max_image: u64 , max_video: u64 ) -> Result<Prepared> {
	let kind = sniff( bytes ).ok_or_else( unsupported )?;
	let is_video = kind.starts_with( "video/" );
	let most = if is_video { max_video } else { max_image };
	if bytes.len() as u64 > most {
		return Err( too_large( most ) );
	}
	if is_video {
		return Ok( Prepared { kind: "video" , content_type: kind , bytes: bytes.to_vec() , ..Prepared::default() } );
	}
	if kind == "image/gif"
		&& let Some( animation ) = animation( bytes )?
	{
		return Ok( animation );
	}
	let picture = decode( bytes , kind )?;
	let picture = within( picture , KEPT_PIXELS );
	let keeps_png = kind == "image/png" || kind == "image/gif" || picture.color().has_alpha();
	let ( content_type , kept ) = if keeps_png { png( &picture )? } else { jpeg( &picture , 88 )? };
	finish( &picture , "image" , content_type , kept )
}

/// A square picture for a profile, or a wide one for its top.
pub fn prepare_profile( bytes: &[ u8 ] , width: u32 , height: u32 , max_image: u64 ) -> Result<Prepared> {
	let kind = sniff( bytes ).filter( |kind| kind.starts_with( "image/" ) ).ok_or_else( unsupported )?;
	if bytes.len() as u64 > max_image {
		return Err( too_large( max_image ) );
	}
	let picture = decode( bytes , kind )?;
	let picture = picture.resize_to_fill( width , height , image::imageops::FilterType::Lanczos3 );
	let ( content_type , kept ) =
		if picture.color().has_alpha() { png( &picture )? } else { jpeg( &picture , 88 )? };
	finish( &picture , "image" , content_type , kept )
}

fn finish(
	picture: &DynamicImage,
	kind: &'static str,
	content_type: &'static str,
	bytes: Vec<u8>,
) -> Result<Prepared> {
	let ( width , height ) = picture.dimensions();
	let small = within( picture.clone() , SMALL_PIXELS );
	let ( small_width , small_height ) = small.dimensions();
	let ( small_type , small_bytes ) =
		if small.color().has_alpha() { png( &small )? } else { jpeg( &small , 80 )? };
	let tiny = small.thumbnail( 32 , 32 ).to_rgba8();
	let blurhash = blurhash::encode( 4 , 3 , tiny.width() , tiny.height() , tiny.as_raw() ).unwrap_or_default();
	Ok( Prepared {
		kind,
		content_type,
		bytes,
		small_type,
		small: small_bytes,
		width,
		height,
		small_width,
		small_height,
		blurhash,
	} )
}

fn limits() -> image::Limits {
	let mut limits = image::Limits::default();
	limits.max_alloc = Some( MOST_MEMORY );
	limits.max_image_width = Some( 20_000 );
	limits.max_image_height = Some( 20_000 );
	limits
}

fn unreadable() -> anyhow::Error {
	unprocessable( "Validation failed: the picture could not be read, or is too large" ).into()
}

fn decode( bytes: &[ u8 ] , kind: &str ) -> Result<DynamicImage> {
	let format = ImageFormat::from_mime_type( kind ).ok_or_else( unsupported )?;
	let mut reader = ImageReader::with_format( Cursor::new( bytes ) , format );
	reader.limits( limits() );
	let mut decoder = reader.into_decoder().map_err( |_| unreadable() )?;
	let ( width , height ) = decoder.dimensions();
	if u64::from( width ) * u64::from( height ) > MAX_PIXELS || width == 0 || height == 0 {
		return Err( unreadable() );
	}
	let turned = decoder.orientation().unwrap_or( image::metadata::Orientation::NoTransforms );
	let mut picture = DynamicImage::from_decoder( decoder ).map_err( |_| unreadable() )?;
	picture.apply_orientation( turned );
	Ok( picture )
}

fn within( picture: DynamicImage , most: u64 ) -> DynamicImage {
	let ( width , height ) = picture.dimensions();
	let pixels = u64::from( width ) * u64::from( height );
	if pixels <= most {
		return picture;
	}
	let scale = ( most as f64 / pixels as f64 ).sqrt();
	let side = |side: u32| ( ( f64::from( side ) * scale ).round() as u32 ).max( 1 );
	picture.resize_exact( side( width ) , side( height ) , image::imageops::FilterType::Triangle )
}

fn png( picture: &DynamicImage ) -> Result<( &'static str , Vec<u8> )> {
	let mut out = Cursor::new( Vec::new() );
	// 8 bits a colour are all a screen shows of it.
	let flat = if picture.color().has_alpha() {
		DynamicImage::ImageRgba8( picture.to_rgba8() )
	} else {
		DynamicImage::ImageRgb8( picture.to_rgb8() )
	};
	flat.write_to( &mut out , ImageFormat::Png )?;
	Ok( ( "image/png" , out.into_inner() ) )
}

fn jpeg( picture: &DynamicImage , quality: u8 ) -> Result<( &'static str , Vec<u8> )> {
	let mut out = Vec::new();
	let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality( &mut out , quality );
	picture.to_rgb8().write_with_encoder( encoder )?;
	Ok( ( "image/jpeg" , out ) )
}

/// A GIF that moves, frame by frame. `None` for one that does not.
fn animation( bytes: &[ u8 ] ) -> Result<Option<Prepared>> {
	let mut decoder =
		image::codecs::gif::GifDecoder::new( Cursor::new( bytes ) ).map_err( |_| unreadable() )?;
	decoder.set_limits( limits() ).map_err( |_| unreadable() )?;
	let ( width , height ) = decoder.dimensions();
	let pixels = u64::from( width ) * u64::from( height );
	if pixels == 0 || pixels > MAX_PIXELS {
		return Err( unreadable() );
	}
	let mut out = Vec::new();
	let mut first = None;
	let mut count = 0_u64;
	{
		let mut encoder = image::codecs::gif::GifEncoder::new_with_speed( &mut out , 20 );
		encoder.set_repeat( image::codecs::gif::Repeat::Infinite )?;
		for frame in decoder.into_frames() {
			let frame = frame.map_err( |_| unreadable() )?;
			count += 1;
			if count * pixels > ANIMATED_PIXELS {
				return Err( unprocessable( "Validation failed: the animation is too long. Send it as a video" ).into() );
			}
			first.get_or_insert_with( || frame.buffer().clone() );
			encoder.encode_frame( frame )?;
		}
	}
	match first {
		Some( first ) if count > 1 => {
			finish( &DynamicImage::ImageRgba8( first ) , "image" , "image/gif" , out ).map( Some )
		}
		_ => Ok( None ),
	}
}

/// Seals the bytes and makes the record. `make` finishes it in the same
/// transaction: whose it is, what shows it.
pub fn keep(
	store: &Store,
	dirs: &Dirs,
	prepared: Prepared,
	quota: Option<u64>,
	make: impl FnOnce( &Tx , &mut Media ) -> Result<()>,
) -> Result<Media> {
	let staging = Staging::new( dirs );
	let file = stage( &staging , &prepared.bytes )?;
	let small = if prepared.small.is_empty() { None } else { Some( stage( &staging , &prepared.small )? ) };
	let media = store.write( |tx| {
		let mut media = Media {
			id: new_id(),
			token: random_token::<16>(),
			created_at: Some( Time::now() ),
			loose_since: Some( Time::now() ),
			..Media::default()
		};
		fill_in( tx , &mut media , &prepared , &file , small.as_ref() );
		make( tx , &mut media )?;
		if let Some( quota ) = quota {
			let used = used_bytes( tx , media.account_id )?;
			if used.saturating_add( media.bytes() ) > quota {
				return Err( conflict( "file_quota" ).into() );
			}
		}
		tx.put( SOCIAL_MEDIA , media.id , &media )?;
		Ok( media )
	} )?;
	staging.commit()?;
	Ok( media )
}

fn stage( staging: &Staging , bytes: &[ u8 ] ) -> Result<Staged> {
	staging.stage_from( &mut Cursor::new( bytes ) , bytes.len() as u64 )
}

fn fill_in( tx: &Tx , media: &mut Media , prepared: &Prepared , file: &Staged , small: Option<&Staged> ) {
	let seal = |key: &Key| files::seal_file_key( &tx.key( "files" ) , key );
	media.kind = prepared.kind.into();
	media.content_type = prepared.content_type.into();
	media.width = prepared.width;
	media.height = prepared.height;
	media.small_width = prepared.small_width;
	media.small_height = prepared.small_height;
	if !prepared.blurhash.is_empty() {
		media.blurhash.clone_from( &prepared.blurhash );
	}
	media.file.clone_from( &file.id );
	media.size = file.size;
	media.key = seal( &file.key );
	if let Some( small ) = small {
		media.small.clone_from( &small.id );
		media.small_size = small.size;
		media.small_type = prepared.small_type.into();
		media.small_key = seal( &small.key );
	}
}

/// Adds the bytes of one from another server, fetched because someone looked.
pub fn cache( store: &Store , dirs: &Dirs , id: u64 , prepared: Prepared ) -> Result<Media> {
	let staging = Staging::new( dirs );
	let file = stage( &staging , &prepared.bytes )?;
	let small = if prepared.small.is_empty() { None } else { Some( stage( &staging , &prepared.small )? ) };
	let ( media , is_new ) = store.write( |tx| {
		let mut media = get( tx , id )?.ok_or_else( no_record )?;
		if !media.file.is_empty() {
			return Ok( ( media , false ) );
		}
		fill_in( tx , &mut media , &prepared , &file , small.as_ref() );
		media.used_at = Some( Time::now() );
		tx.put( SOCIAL_MEDIA , id , &media )?;
		Ok( ( media , true ) )
	} )?;
	if is_new {
		staging.commit()?;
	}
	Ok( media )
}

/// A record of something on another server.
pub fn remote( tx: &Tx , account: u64 , url: &str , kind: &str , described: &str , shown_by: u64 ) -> Result<Media> {
	let media = Media {
		id: new_id(),
		account_id: account,
		kind: kind.into(),
		token: random_token::<16>(),
		description: described.chars().take( MAX_DESCRIPTION ).collect(),
		remote_url: url.into(),
		shown_by,
		created_at: Some( Time::now() ),
		..Media::default()
	};
	tx.put( SOCIAL_MEDIA , media.id , &media )?;
	Ok( media )
}

pub fn get( tx: &Tx , id: u64 ) -> Result<Option<Media>> {
	tx.get( SOCIAL_MEDIA , id )
}

pub fn put( tx: &Tx , media: &Media ) -> Result<()> {
	tx.put( SOCIAL_MEDIA , media.id , media )
}

/// By the last part of its address.
pub fn by_name( tx: &Tx , name: &str ) -> Result<Media> {
	let found = match name.split_once( '-' ) {
		Some( ( id , token ) ) => match id.parse() {
			Ok( id ) => get( tx , id )?.filter( |media| crate::encryption::same( &media.token , token ) ),
			Err( _ ) => None,
		},
		None => None,
	};
	found.ok_or_else( || no_record().into() )
}

/// One's own.
pub fn own( tx: &Tx , owner: u64 , id: u64 ) -> Result<Media> {
	get( tx , id )?.filter( |media| media.account_id == owner ).ok_or_else( || no_record().into() )
}

/// Whether these can go on a post: one's own, and on no other.
pub fn check_attachable( tx: &Tx , owner: u64 , ids: &[ u64 ] , status: Option<u64> ) -> Result<()> {
	for ( index , id ) in ids.iter().enumerate() {
		let media = get( tx , *id )?.filter( |media| media.account_id == owner );
		let is_free = media.is_some_and( |media| media.shown_by == 0 || Some( media.shown_by ) == status );
		if !is_free || ids[ ..index ].contains( id ) {
			return Err( unprocessable( "Validation failed: a file is not there, or is on another post" ).into() );
		}
	}
	Ok( () )
}

pub fn attach( tx: &Tx , owner: u64 , ids: &[ u64 ] , shown_by: u64 ) -> Result<()> {
	for id in ids {
		own( tx , owner , *id )?;
		tx.update::<Media>( SOCIAL_MEDIA , *id , |media| {
			media.shown_by = shown_by;
			media.loose_since = None;
			Ok( () )
		} )?;
	}
	Ok( () )
}

/// Nothing shows it any more. It goes a day later, unless something does.
pub fn detach( tx: &Tx , id: u64 ) -> Result<()> {
	if id != 0 {
		tx.update::<Media>( SOCIAL_MEDIA , id , |media| {
			media.shown_by = 0;
			media.loose_since = Some( Time::now() );
			Ok( () )
		} )?;
	}
	Ok( () )
}

pub fn describe(
	tx: &Tx,
	owner: u64,
	id: u64,
	description: Option<String>,
	focus: Option<( f64 , f64 )>,
) -> Result<Media> {
	own( tx , owner , id )?;
	if description.as_ref().is_some_and( |text| text.chars().count() > MAX_DESCRIPTION ) {
		return Err( unprocessable( "Validation failed: Description is longer than 1500 characters" ).into() );
	}
	tx.update::<Media>( SOCIAL_MEDIA , id , |media| {
		if let Some( description ) = description {
			media.description = description.trim().to_string();
		}
		media.focus = focus.or( media.focus );
		Ok( () )
	} )?
	.ok_or_else( || no_record().into() )
}

/// `0.5,-0.2`, as apps send it.
pub fn parse_focus( text: &str ) -> Option<( f64 , f64 )> {
	let ( x , y ) = text.split_once( ',' )?;
	let read = |text: &str| text.trim().parse::<f64>().ok().filter( |n| n.is_finite() );
	Some( ( read( x )?.clamp( -1.0 , 1.0 ) , read( y )?.clamp( -1.0 , 1.0 ) ) )
}

/// What someone's uploads take. What came from other servers is nobody's.
pub fn used_bytes( tx: &Tx , owner: u64 ) -> Result<u64> {
	Ok( tx
		.list::<Media>( SOCIAL_MEDIA )?
		.iter()
		.filter( |media| media.account_id == owner && media.is_local() )
		.map( Media::bytes )
		.sum() )
}

pub fn total_used_bytes( tx: &Tx ) -> Result<u64> {
	Ok( tx.list::<Media>( SOCIAL_MEDIA )?.iter().map( Media::bytes ).sum() )
}

/// Opens the bytes for reading: their type, their length, and the reader.
pub fn open( store: &Store , dirs: &Dirs , media: &Media , small: bool ) -> Result<( String , u64 , Reader )> {
	let small = small && !media.small.is_empty();
	let file = media.stored( small );
	if file.id.is_empty() {
		return Err( no_record().into() );
	}
	let key = store.read( |tx| files::key_of( tx , &file ) )?;
	let reader = files::open_plain( dirs , &file , key ).ok_or_else( no_record )?;
	let kind = if small { &media.small_type } else { &media.content_type };
	Ok( ( kind.clone() , file.size , reader ) )
}

/// Removes what nothing shows, what the cache has no room for, and bytes
/// without a record.
pub fn sweep( store: &Store , dirs: &Dirs , cache_bytes: u64 ) -> Result<usize> {
	let mut doomed: Vec<String> = Vec::new();
	store.write( |tx| {
		let oldest = Time::now().plus_seconds( -LOOSE_HOURS * 3600 );
		let mut cached = Vec::new();
		for media in tx.list::<Media>( SOCIAL_MEDIA )? {
			if media.loose_since.is_some_and( |since| since < oldest ) {
				tx.delete( SOCIAL_MEDIA , media.id )?;
				doomed.extend( [ media.file , media.small ] );
			} else if !media.is_local() && !media.file.is_empty() {
				cached.push( media );
			}
		}
		cached.sort_by_key( |media| std::cmp::Reverse( media.used_at ) );
		let mut total = 0;
		for mut media in cached {
			total += media.bytes();
			if total > cache_bytes {
				doomed.extend( [ std::mem::take( &mut media.file ) , std::mem::take( &mut media.small ) ] );
				( media.size , media.small_size ) = ( 0 , 0 );
				media.key.clear();
				media.small_key.clear();
				put( tx , &media )?;
			}
		}
		Ok( () )
	} )?;
	doomed.retain( |id| !id.is_empty() );
	for id in &doomed {
		files::remove_bytes( dirs , id )?;
	}
	Ok( doomed.len() + remove_strays( store , dirs )? )
}

fn remove_strays( store: &Store , dirs: &Dirs ) -> Result<usize> {
	let oldest = std::time::SystemTime::now() - std::time::Duration::from_secs( 24 * 3600 );
	let is_old = |path: &Path| {
		path.metadata().is_ok_and( |info| info.is_file() && info.modified().is_ok_and( |at| at < oldest ) )
	};
	let mut found = Vec::new();
	for folder in [ dirs.uploads() , dirs.finished() ] {
		let Ok( entries ) = std::fs::read_dir( folder ) else { continue };
		found.extend( entries.flatten().map( |entry| entry.path() ).filter( |path| is_old( path ) ) );
	}
	if found.is_empty() {
		return Ok( 0 );
	}
	let known: std::collections::HashSet<String> = store
		.read( |tx| tx.list::<Media>( SOCIAL_MEDIA ) )?
		.into_iter()
		.flat_map( |media| [ media.file , media.small ] )
		.collect();
	found.retain( |path| {
		let name = path.file_name().unwrap_or_default().to_string_lossy();
		!known.contains( name.as_ref() ) && std::fs::remove_file( path ).is_ok()
	} );
	Ok( found.len() )
}

#[cfg( test )]
mod tests {
	use std::io::Read;

	use super::super::test_support::Town;
	use super::*;

	fn picture( width: u32 , height: u32 ) -> DynamicImage {
		DynamicImage::ImageRgb8( image::RgbImage::from_fn( width , height , |x , y| {
			image::Rgb( [ ( x % 256 ) as u8 , ( y % 256 ) as u8 , 90 ] )
		} ) )
	}

	/// A JPEG that says it lies on its side and where it was taken.
	fn jpeg_with_exif() -> Vec<u8> {
		let plain = jpeg( &picture( 60 , 40 ) , 90 ).unwrap().1;
		let mut exif = b"Exif\0\0II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0\0\0\0\0".to_vec();
		exif.extend( b"GPS 47.6N 122.3W" );
		let length = u16::try_from( exif.len() + 2 ).unwrap().to_be_bytes();
		[ &plain[ ..2 ] , &[ 0xff , 0xe1 ] , &length , &exif , &plain[ 2.. ] ].concat()
	}

	fn find( bytes: &[ u8 ] , what: &[ u8 ] ) -> bool {
		bytes.windows( what.len() ).any( |window| window == what )
	}

	#[test]
	fn a_picture_loses_where_it_was_taken_and_stands_upright() {
		let sent = jpeg_with_exif();
		assert!( find( &sent , b"GPS" ) );
		let kept = prepare( &sent , 1 << 24 , 1 << 24 ).unwrap();
		assert!( !find( &kept.bytes , b"GPS" ) && !find( &kept.bytes , b"Exif" ) && !find( &kept.small , b"GPS" ) );
		assert_eq!( ( kept.width , kept.height ) , ( 40 , 60 ) );
		assert!( !kept.blurhash.is_empty() );
	}

	#[test]
	fn a_large_picture_is_made_smaller() {
		let kept = prepare( &png( &picture( 4000 , 3000 ) ).unwrap().1 , 1 << 26 , 0 ).unwrap();
		assert!( u64::from( kept.width ) * u64::from( kept.height ) <= KEPT_PIXELS + 4000 );
		assert!( u64::from( kept.small_width ) * u64::from( kept.small_height ) <= SMALL_PIXELS + 640 );
		assert_eq!( kept.content_type , "image/png" );
	}

	#[test]
	fn what_is_not_a_picture_or_a_video_is_refused() {
		for bad in [ &b"<svg onload=x>"[ .. ] , b"\xff\xd8\xff" , b"GIF89a" , b"\0\0\0\x18ftypheic" , b"" , b"%PDF" ] {
			assert!( prepare( bad , 1 << 20 , 1 << 20 ).is_err() , "{bad:?}" );
		}
		assert_eq!( prepare( b"\0\0\0\x18ftypmp42...." , 9 , 99 ).unwrap().kind , "video" );
		assert!( prepare( b"\0\0\0\x18ftypmp42...." , 99 , 9 ).is_err() , "too large" );
	}

	#[test]
	fn an_animation_goes_on_moving() {
		let mut gif = Vec::new();
		{
			let mut encoder = image::codecs::gif::GifEncoder::new( &mut gif );
			for shade in [ 0 , 200 ] {
				let frame = image::RgbaImage::from_pixel( 8 , 8 , image::Rgba( [ shade , 0 , 0 , 255 ] ) );
				encoder.encode_frame( image::Frame::new( frame ) ).unwrap();
			}
		}
		let kept = prepare( &gif , 1 << 20 , 0 ).unwrap();
		assert_eq!( kept.content_type , "image/gif" );
		let decoder = image::codecs::gif::GifDecoder::new( Cursor::new( &kept.bytes ) ).unwrap();
		assert_eq!( decoder.into_frames().count() , 2 );
	}

	#[test]
	fn bytes_are_sealed_read_back_from_anywhere_and_swept() {
		let town = Town::new();
		let ann = town.person( "ann" );
		let folder = tempfile::tempdir().unwrap();
		let dirs = Dirs::social( folder.path() );
		let bytes: Vec<u8> = b"\0\0\0\x18ftypmp42"
			.iter()
			.copied()
			.chain( ( 0..2_000_000_u32 ).map( |n| ( n % 251 ) as u8 ) )
			.collect();
		let made = keep(
			&town.store,
			&dirs,
			prepare( &bytes , 0 , 1 << 24 ).unwrap(),
			Some( 1 << 24 ),
			|_ , media| {
				media.account_id = ann.id;
				Ok( () )
			},
		)
		.unwrap();
		let on_disk = std::fs::read( dirs.finished().join( &made.file ) ).unwrap();
		assert!( !find( &on_disk , b"ftypmp42" ) );
		for from in [ 0 , 5 , 786_431 , 786_432 , 1_999_999 ] {
			let ( _ , size , mut reader ) = open( &town.store , &dirs , &made , false ).unwrap();
			assert_eq!( size , bytes.len() as u64 );
			reader.skip_to( from ).unwrap();
			let mut rest = Vec::new();
			reader.read_to_end( &mut rest ).unwrap();
			assert!( rest == bytes[ from as usize.. ] , "from {from}" );
		}
		assert!( town.read( |cx| by_name( cx.tx , &made.name() ) ).id == made.id );
		assert!( town.write( |cx| by_name( cx.tx , &format!( "{}-x" , made.id ) ) ).is_err() );
		assert_eq!( sweep( &town.store , &dirs , 0 ).unwrap() , 0 );
		town.write( |cx| {
			let mut media = made.clone();
			media.loose_since = Some( Time::now().plus_days( -2 ) );
			put( cx.tx , &media )
		} )
		.unwrap();
		assert_eq!( sweep( &town.store , &dirs , 0 ).unwrap() , 1 );
		assert!( !dirs.finished().join( &made.file ).exists() );
	}

	#[test]
	fn a_file_goes_on_one_post_of_its_owner() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let media = town.write( |cx| remote( cx.tx , ann.id , "https://x.example/a" , "image" , "" , 0 ) ).unwrap();
		let check = |who: u64 , ids: &[ u64 ] , status| {
			town.write( |cx| check_attachable( cx.tx , who , ids , status ) ).is_ok()
		};
		assert!( check( ann.id , &[ media.id ] , None ) );
		assert!( !check( ann.id , &[ media.id , media.id ] , None ) );
		assert!( !check( bob.id , &[ media.id ] , None ) );
		town.write( |cx| attach( cx.tx , ann.id , &[ media.id ] , 9 ) ).unwrap();
		assert!( !check( ann.id , &[ media.id ] , None ) );
		assert!( check( ann.id , &[ media.id ] , Some( 9 ) ) );
	}
}
