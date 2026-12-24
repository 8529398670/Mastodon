use axum::http::{ HeaderName , header };
use macros::route;
use serde_json::Value;

use super::{ me , read , write };
use crate::errors::Result;
use crate::http::wire::Params;
use crate::http::{ Ctx , Response };
use crate::models::social::entities::Render;
use crate::models::social::media::{ self , Media };
use crate::models::social::visibility::Viewer;
use crate::models::social::unprocessable;
use crate::social;

fn upload( c: &Ctx , p: &Params ) -> Result<Value> {
	let own = read( c , |cx| Ok( me( c , cx )?.id ) )?;
	let upload = c
		.uploads
		.borrow()
		.iter()
		.find( |( name , _ )| name == "file" )
		.map( |( _ , upload )| upload.clone() )
		.ok_or_else( || unprocessable( "Validation failed: File can't be blank" ) )?;
	let config = c.config();
	let description = p.text( "description" ).unwrap_or_default();
	if description.chars().count() > media::MAX_DESCRIPTION {
		return Err( unprocessable( "Validation failed: Description is longer than 1500 characters" ).into() );
	}
	let focus = p.text( "focus" ).and_then( |text| media::parse_focus( &text ) );
	let prepared = media::prepare(
		&upload.bytes,
		config.social.max_image_bytes.max( 0 ) as u64,
		config.social.max_video_bytes.max( 0 ) as u64,
	)?;
	let scope = c.scope()?;
	let quota = config.files.quota_bytes_per_user.max( 0 ) as u64;
	let kept = media::keep( &scope.store , &social::dirs( &scope ) , prepared , Some( quota ) , |_ , media| {
		media.account_id = own;
		media.description = description.trim().to_string();
		media.focus = focus;
		Ok( () )
	} )?;
	read( c , |cx| Ok( Render::new( cx , Viewer::Account( own ) )?.media( &kept ) ) )
}

/// Answers once the file is ready, so an app never has to ask again.
#[route(
	"POST /api/v2/media",
	summary = "Upload a picture or a video",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:media",
)]
fn upload_v2( c: &Ctx , p: Params ) -> Result<Value> {
	upload( c , &p )
}

#[route(
	"POST /api/v1/media",
	summary = "Upload a picture or a video, for older apps",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:media",
)]
fn upload_v1( c: &Ctx , p: Params ) -> Result<Value> {
	upload( c , &p )
}

#[route(
	"GET /api/v1/media/{id}",
	summary = "An uploaded file",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:media",
)]
fn one( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?.id;
		let found = media::own( cx.tx , own , p.id()? )?;
		Ok( Render::new( cx , Viewer::Account( own ) )?.media( &found ) )
	} )
}

#[route(
	"PUT /api/v1/media/{id}",
	summary = "Describe an uploaded file",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:media",
)]
fn describe( c: &Ctx , p: Params ) -> Result<Value> {
	let focus = p.text( "focus" ).and_then( |text| media::parse_focus( &text ) );
	write( c , |cx| {
		let own = me( c , cx )?.id;
		let found = media::describe( cx.tx , own , p.id()? , p.text( "description" ) , focus )?;
		Ok( Render::new( cx , Viewer::Account( own ) )?.media( &found ) )
	} )
}

/// `bytes=5-9`, as the first and the last byte. `None` for what is not one
/// plain range: the whole file answers that.
fn range_of( text: &str , size: u64 ) -> Option<Result<( u64 , u64 ) , ()>> {
	let ( first , last ) = text.strip_prefix( "bytes=" )?.split_once( '-' )?;
	if last.contains( ',' ) || size == 0 {
		return None;
	}
	let ( first , last ) = match ( first.parse::<u64>().ok() , last.parse::<u64>().ok() ) {
		( Some( first ) , last ) => ( first , last.unwrap_or( size - 1 ).min( size - 1 ) ),
		( None , Some( count ) ) => ( size.saturating_sub( count ) , size - 1 ),
		( None , None ) => return None,
	};
	Some( if first <= last && first < size { Ok( ( first , last ) ) } else { Err( () ) } )
}

fn send( c: &Ctx , p: &Params , small: bool ) -> Result<Response> {
	let scope = c.scope()?;
	let dirs = social::dirs( &scope );
	let name = p.text( "name" ).unwrap_or_default();
	let mut found: Media = scope.store.read( |tx| media::by_name( tx , &name ) )?;
	if found.file.is_empty() && !found.is_local() {
		found = crate::federation::fetch::media( &c.app , &scope , &found )?;
	}
	let ( kind , size , mut reader ) = media::open( &scope.store , &dirs , &found , small )?;
	let asked = c.header( "range" ).and_then( |text| range_of( text , size ) );
	let mut response = match asked {
		Some( Err( () ) ) => {
			return Ok( Response::new( 416 ).header( header::CONTENT_RANGE , format!( "bytes */{size}" ) ) );
		}
		Some( Ok( ( first , last ) ) ) => {
			reader.skip_to( first )?;
			let length = last - first + 1;
			let mut part = Response::reader( &kind , std::io::Read::take( reader , length ) )
				.header( header::CONTENT_RANGE , format!( "bytes {first}-{last}/{size}" ) )
				.header( header::CONTENT_LENGTH , length.to_string() );
			part.status = 206;
			part
		}
		None => Response::reader( &kind , reader ).header( header::CONTENT_LENGTH , size.to_string() ),
	};
	if c.method == "HEAD" {
		response.body = crate::http::Body::Empty;
	}
	Ok( response
		.header( header::ACCEPT_RANGES , "bytes" )
		// Its address is the only way to it and never means anything else. It
		// stays with whoever looked: a shared cache would keep it past its
		// deletion.
		.header( header::CACHE_CONTROL , "private, max-age=604800, immutable" )
		.header( header::X_CONTENT_TYPE_OPTIONS , "nosniff" )
		.header( HeaderName::from_static( "content-security-policy" ) , "default-src 'none'; sandbox" ) )
}

#[route(
	"GET /media/{name}",
	summary = "A picture or a video",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn original( c: &Ctx , p: Params ) -> Result<Response> {
	send( c , &p , false )
}

#[route(
	"GET /media/{name}/small",
	summary = "A picture, made small",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn small( c: &Ctx , p: Params ) -> Result<Response> {
	send( c , &p , true )
}

#[cfg( test )]
mod tests {
	use super::range_of;

	#[test]
	fn a_range_stays_inside_the_file() {
		assert_eq!( range_of( "bytes=0-1" , 10 ) , Some( Ok( ( 0 , 1 ) ) ) );
		assert_eq!( range_of( "bytes=5-" , 10 ) , Some( Ok( ( 5 , 9 ) ) ) );
		assert_eq!( range_of( "bytes=5-99" , 10 ) , Some( Ok( ( 5 , 9 ) ) ) );
		assert_eq!( range_of( "bytes=-3" , 10 ) , Some( Ok( ( 7 , 9 ) ) ) );
		assert_eq!( range_of( "bytes=10-" , 10 ) , Some( Err( () ) ) );
		assert_eq!( range_of( "bytes=0-1,3-4" , 10 ) , None );
		assert_eq!( range_of( "lines=0-1" , 10 ) , None );
	}
}
