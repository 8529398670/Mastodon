//! An account's own posts and pictures as one file, in the layout of the
//! archive Mastodon itself gives people: a tar.gz of `actor.json`,
//! `outbox.json` and the files the posts show.

use std::io::{ self , Read , Write };

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{ Value , json };
use tar::{ Builder , Header };

use super::media::{ self , Media };
use super::statuses;
use super::{ Account , Cx , Effects , Env };
use crate::db::{ ACCOUNT_STATUSES , Store };
use crate::errors::Result;
use crate::federation::objects;
use crate::models::files::Dirs;
use crate::time::Time;

fn end_of( content_type: &str ) -> &'static str {
	match content_type {
		"image/jpeg" => "jpg",
		"image/png" => "png",
		"image/gif" => "gif",
		"image/webp" => "webp",
		"video/mp4" => "mp4",
		"video/quicktime" => "mov",
		"video/webm" => "webm",
		_ => "bin",
	}
}

fn path_of( file: &Media ) -> String {
	format!( "media_attachments/files/{}.{}" , file.id , end_of( &file.content_type ) )
}

fn header( size: u64 ) -> Header {
	let mut header = Header::new_gnu();
	header.set_size( size );
	header.set_mode( 0o644 );
	header.set_mtime( Time::now().unix_millis().max( 0 ) as u64 / 1000 );
	header
}

/// One post as `outbox.json` has it, its files named by where they are in the
/// archive. Nothing for one that is gone.
fn entry( cx: &Cx , author: &Account , id: u64 ) -> Result<Option<Value>> {
	let Some( status ) = statuses::get( cx.tx , id )? else { return Ok( None ) };
	let mut made = objects::made( cx , author , &status )?;
	if let Some( shown ) = made[ "object" ][ "attachment" ].as_array_mut() {
		// As `objects::note` lists them: without the ones that are gone.
		let mut files = Vec::new();
		for id in &status.media {
			files.extend( media::get( cx.tx , *id )? );
		}
		for ( shown , file ) in shown.iter_mut().zip( &files ) {
			shown[ "url" ] = format!( "/{}" , path_of( file ) ).into();
		}
	}
	Ok( Some( made ) )
}

/// `outbox.json`, made one post at a time as it is read. A tar says how long a
/// file is before the file, so it is read twice: once only to be measured.
struct Outbox<'a> {
	cx: Cx<'a>,
	author: &'a Account,
	ids: &'a [ u64 ],
	next: usize,
	piece: Vec<u8>,
	at: usize,
	over: bool,
}

impl<'a> Outbox<'a> {
	fn new( cx: Cx<'a> , author: &'a Account , ids: &'a [ u64 ] ) -> Outbox<'a> {
		let start = format!(
			"{{\"@context\":{},\"id\":\"outbox.json\",\"type\":\"OrderedCollection\",\"totalItems\":{},\"orderedItems\":[",
			objects::context(),
			ids.len(),
		);
		Outbox { cx , author , ids , next: 0 , piece: start.into_bytes() , at: 0 , over: false }
	}

	fn refill( &mut self ) -> Result<()> {
		self.at = 0;
		self.piece.clear();
		if let Some( id ) = self.ids.get( self.next ) {
			if self.next > 0 {
				self.piece.push( b',' );
			}
			self.next += 1;
			let made = entry( &self.cx , self.author , *id )?.unwrap_or( Value::Null );
			serde_json::to_writer( &mut self.piece , &made )?;
		} else {
			self.piece.extend_from_slice( b"]}" );
			self.over = true;
		}
		Ok( () )
	}
}

impl Read for Outbox<'_> {
	fn read( &mut self , into: &mut [ u8 ] ) -> io::Result<usize> {
		if self.at == self.piece.len() {
			if self.over {
				return Ok( 0 );
			}
			self.refill().map_err( io::Error::other )?;
		}
		let count = into.len().min( self.piece.len() - self.at );
		into[ ..count ].copy_from_slice( &self.piece[ self.at..self.at + count ] );
		self.at += count;
		Ok( count )
	}
}

/// The account's page about itself, its two pictures named by where they are.
fn about( cx: &Cx , author: &Account ) -> Result<( Value , Vec<( String , Media )> )> {
	let mut own = objects::actor( cx , author , "" )?;
	let mut pictures = Vec::new();
	for ( field , name , id ) in [ ( "icon" , "avatar" , author.avatar ) , ( "image" , "header" , author.header ) ] {
		if let Some( file ) = media::get( cx.tx , id )? {
			let path = format!( "{name}.{}" , end_of( &file.content_type ) );
			own[ field ][ "url" ] = path.clone().into();
			pictures.push( ( path , file ) );
		}
	}
	if let Some( fields ) = own.as_object_mut() {
		fields.remove( "publicKey" );
	}
	own[ "outbox" ] = json!( "outbox.json" );
	Ok( ( objects::alone( own ) , pictures ) )
}

/// Writes the whole archive. Only what the account itself posted is in it.
pub fn write( store: &Store , dirs: &Dirs , env: &Env , author: &Account , out: impl Write ) -> Result<()> {
	let mut tar = Builder::new( GzEncoder::new( out , Compression::fast() ) );
	let fx = Effects::default();
	// The posts come from one moment, whatever is posted meanwhile.
	let files = store.read( |tx| {
		let cx = Cx { tx , env , fx: &fx };
		let ( own , mut files ) = about( &cx , author )?;
		let own = serde_json::to_vec( &own )?;
		tar.append_data( &mut header( own.len() as u64 ) , "actor.json" , own.as_slice() )?;

		let mut ids: Vec<u64> = tx
			.keys_from( ACCOUNT_STATUSES , &author.id.to_be_bytes() )?
			.iter()
			.filter_map( |key| Some( u64::from_be_bytes( key.get( 8.. )?.try_into().ok()? ) ) )
			.collect();
		ids.sort_unstable();
		let size = io::copy( &mut Outbox::new( cx , author , &ids ) , &mut io::sink() )?;
		tar.append_data( &mut header( size ) , "outbox.json" , Outbox::new( cx , author , &ids ) )?;

		for id in ids {
			let Some( status ) = statuses::get( tx , id )? else { continue };
			if status.reblog_of.is_none() {
				for id in &status.media {
					files.extend( media::get( tx , *id )?.map( |file| ( path_of( &file ) , file ) ) );
				}
			}
		}
		Ok( files )
	} )?;
	for ( path , file ) in files {
		// One deleted since then is left out.
		let Ok( ( _ , size , reader ) ) = media::open( store , dirs , &file , false ) else { continue };
		tar.append_data( &mut header( size ) , &path , reader )?;
	}
	tar.into_inner()?.finish()?.flush()?;
	Ok( () )
}

#[cfg( test )]
mod tests {
	use std::collections::HashMap;

	use super::super::Visibility;
	use super::super::test_support::Town;
	use super::*;

	fn unpacked( town: &Town , who: &Account , dirs: &Dirs ) -> HashMap<String , Vec<u8>> {
		let mut out = Vec::new();
		write( &town.store , dirs , &town.env , who , &mut out ).unwrap();
		let mut tar = tar::Archive::new( flate2::read::GzDecoder::new( out.as_slice() ) );
		tar.entries()
			.unwrap()
			.map( |entry| {
				let mut entry = entry.unwrap();
				let mut bytes = Vec::new();
				entry.read_to_end( &mut bytes ).unwrap();
				( entry.path().unwrap().display().to_string() , bytes )
			} )
			.collect()
	}

	#[test]
	fn an_archive_holds_ones_own_posts_and_files_and_nobody_elses() {
		let folder = tempfile::tempdir().unwrap();
		let dirs = Dirs::social( folder.path() );
		let town = Town::new();
		let ( ann , bob ) = ( town.person( "ann" ) , town.person( "bob" ) );
		let first = town.post( &ann , "first \"one\"" , Visibility::Private );
		town.post( &bob , "not hers" , Visibility::Public );
		let second = town.post( &ann , "second" , Visibility::Public );

		let mut picture = io::Cursor::new( Vec::new() );
		image::DynamicImage::new_rgb8( 20 , 20 ).write_to( &mut picture , image::ImageFormat::Png ).unwrap();
		let prepared = media::prepare( picture.get_ref() , 1 << 20 , 1 << 20 ).unwrap();
		let kept = media::keep( &town.store , &dirs , prepared , None , |_ , media| {
			media.account_id = ann.id;
			Ok( () )
		} )
		.unwrap();
		town.write( |cx| {
			media::attach( cx.tx , ann.id , &[ kept.id ] , second.id )?;
			statuses::update( cx.tx , second.id , |status| {
				status.media = vec![ kept.id ];
				Ok( () )
			} )
		} )
		.unwrap();

		let files = unpacked( &town , &ann , &dirs );
		let outbox: Value = serde_json::from_slice( &files[ "outbox.json" ] ).unwrap();
		let items = outbox[ "orderedItems" ].as_array().unwrap();
		assert_eq!( items.len() , 2 );
		assert_eq!( items[ 0 ][ "object" ][ "content" ] , "<p>first &quot;one&quot;</p>" );
		assert!( items[ 0 ][ "object" ][ "id" ].as_str().unwrap().ends_with( &first.id.to_string() ) );
		let url = items[ 1 ][ "object" ][ "attachment" ][ 0 ][ "url" ].as_str().unwrap();
		assert!( files[ url.trim_start_matches( '/' ) ].starts_with( b"\x89PNG" ) );
		let actor: Value = serde_json::from_slice( &files[ "actor.json" ] ).unwrap();
		assert_eq!( actor[ "preferredUsername" ] , "ann" );
		assert!( actor.get( "publicKey" ).is_none() );
		assert_eq!( files.len() , 3 );
	}
}
