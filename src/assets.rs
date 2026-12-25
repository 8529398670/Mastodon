//! The frontend's static files (UI-46 to UI-51, HTTP-23, HTTP-24).
//!
//! One serving rule: markup and code are never stale, images are cached hard.
//! Text assets are read on every request and sent with `private, no-cache`
//! and a weak ETag, so a deploy is live on the next load. Everything else
//! gets seven days.
//!
//! The files come from `server.static_dir` when that exists, else from the
//! copy built into the binary. Answers are a plain [`Reply`], so nothing here
//! depends on a web framework.

use std::collections::HashMap;
use std::path::{ Component , Path , PathBuf };
use std::sync::{ Arc , Mutex };

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use include_dir::{ Dir , include_dir };

use crate::tint;

/// The frontend, which the scaffolder copies into the project.
static EMBEDDED: Dir = include_dir!( "$CARGO_MANIFEST_DIR/static" );

const BINARY_MAX_AGE: u32 = 7 * 24 * 60 * 60;
const INDEX: &str = "index.html";
/// Shown for `/robots.txt` when the frontend has no such file (UI-51).
const ROBOTS: &str = "User-agent: *\nDisallow: /\n";
const SIGNED_OUT: [ &str; 3 ] = [ "signed-out/invalid" , "signed-out/expired" , "signed-out/ended" ];

/// An answer: status, headers and body. The caller adds the headers every
/// response has (HTTP-13) and strips the body for `HEAD`.
#[derive( Debug , Clone , PartialEq , Eq )]
pub struct Reply {
	pub status: u16,
	pub headers: Vec<( &'static str , String )>,
	pub body: Bytes,
}

impl Reply {
	#[cfg( test )]
	pub fn header( &self , name: &str ) -> Option<&str> {
		self.headers
			.iter()
			.find( |( known , _ )| known.eq_ignore_ascii_case( name ) )
			.map( |( _ , value )| value.as_str() )
	}
}

/// What of the request decides the answer.
#[derive( Debug , Clone , Copy , Default )]
pub struct Conditions<'a> {
	/// The `Accept-Encoding` header, or empty.
	pub accept_encoding: &'a str,
	/// The `If-None-Match` header, or empty.
	pub if_none_match: &'a str,
}

/// How a page served by its own route is sent (UI-50).
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Page {
	/// `/login/<credential>` and `/join/<credential>`: `index.html`.
	Credential,
	/// `/docs/api` and `/docs/mcp`: `docs.html`.
	Docs,
}

enum Root {
	Disk( PathBuf ),
	Embedded,
}

/// A text asset built in: its gzip and tag are made once.
struct Prepared {
	gzip: Bytes,
	etag: String,
}

pub struct Assets {
	root: Root,
	prepared: Mutex<HashMap<String , Arc<Prepared>>>,
}

impl Assets {
	/// Serves `static_dir` when it is a directory, else the built-in copy.
	pub fn new( static_dir: Option<&Path> ) -> Assets {
		let root = match static_dir.filter( |dir| dir.is_dir() ) {
			Some( dir ) => Root::Disk( dir.to_path_buf() ),
			None => Root::Embedded,
		};
		Assets { root , prepared: Mutex::new( HashMap::new() ) }
	}

	/// The built-in copy only, for tests.
	#[cfg( test )]
	pub fn embedded() -> Assets {
		Assets::new( None )
	}

	/// The folder being served, when it is on disk (live reload watches it,
	/// the brand reads `icon.png` from it).
	pub fn disk_root( &self ) -> Option<&Path> {
		match &self.root {
			Root::Disk( dir ) => Some( dir ),
			Root::Embedded => None,
		}
	}

	/// The bytes of a file, read fresh. `None` for a file that is not there
	/// or not allowed.
	pub fn read( &self , name: &str ) -> Option<Bytes> {
		let name = resolve( name )?;
		self.read_resolved( &name )
	}

	fn read_resolved( &self , name: &str ) -> Option<Bytes> {
		match &self.root {
			Root::Embedded => {
				EMBEDDED.get_file( name ).map( |file| Bytes::from_static( file.contents() ) )
			}
			Root::Disk( root ) => {
				let path = inside( root , name )?;
				std::fs::read( path ).ok().map( Bytes::from )
			}
		}
	}

	/// The file a request path names (already percent-decoded), or the
	/// screen it stands for. `None` is
	/// a real 404: a browser gets the error page, a script or stylesheet
	/// request gets [`not_found_text`].
	pub fn serve( &self , request_path: &str , conditions: &Conditions ) -> Option<Reply> {
		let page = request_path.trim_matches( '/' );
		let named = if request_path.is_empty() || request_path.ends_with( '/' ) {
			format!( "{}{INDEX}" , request_path.trim_start_matches( '/' ) )
		} else {
			request_path.to_string()
		};
		let mut name = resolve( &named ).filter( |name| self.is_file( name ) );
		if name.is_none() && ( SIGNED_OUT.contains( &page ) || self.is_screen( page ) ) {
			name = Some( INDEX.to_string() );
		}
		let name = match name {
			Some( name ) => name,
			None if page == "robots.txt" => return Some( robots( conditions ) ),
			None => {
				let made = tint::file( request_path , || self.read_resolved( "img/avatar.png" ) )?;
				return Some( binary_reply( request_path , made ) );
			}
		};
		let body = self.read_resolved( &name )?;
		if is_text( &name ) {
			Some( self.text_reply( &name , body , conditions ) )
		} else {
			Some( binary_reply( &name , body ) )
		}
	}

	/// A page its own route serves (UI-50): never stored, no tag.
	pub fn page( &self , kind: Page , conditions: &Conditions ) -> Option<Reply> {
		let name = match kind {
			Page::Credential => INDEX,
			Page::Docs => "docs.html",
		};
		let body = self.read_resolved( name )?;
		let mut headers = vec![
			( "Content-Type" , content_type( name ).to_string() ),
			( "Cache-Control" , "no-store, private".to_string() ),
			( "Vary" , "Accept-Encoding".to_string() ),
			( "Referrer-Policy" , "no-referrer".to_string() ),
		];
		if kind == Page::Docs {
			headers.push( ( "X-Robots-Tag" , "noindex".to_string() ) );
		}
		let ( body , gzipped ) = compress_if_accepted( body , conditions );
		if gzipped {
			headers.push( ( "Content-Encoding" , "gzip".to_string() ) );
		}
		Some( Reply { status: 200 , headers , body } )
	}

	fn is_file( &self , name: &str ) -> bool {
		match &self.root {
			Root::Embedded => EMBEDDED.get_file( name ).is_some(),
			Root::Disk( root ) => inside( root , name ).is_some_and( |path| path.is_file() ),
		}
	}

	/// Whether `index.html` declares `page` (no leading slash) as a screen's
	/// `data-path` (UI-49). `index.html` is read each time, so a screen that
	/// is pruned or added needs nothing registered.
	pub fn is_screen( &self , page: &str ) -> bool {
		if page.is_empty() {
			return false;
		}
		let Some( index ) = self.read_resolved( INDEX ) else { return false };
		declared_paths( &String::from_utf8_lossy( &index ) ).iter().any( |path| path == page )
	}

	fn text_reply( &self , name: &str , body: Bytes , conditions: &Conditions ) -> Reply {
		let ( etag , gzip ) = match &self.root {
			Root::Embedded => {
				let prepared = self.prepare( name , &body );
				( prepared.etag.clone() , Some( prepared.gzip.clone() ) )
			}
			Root::Disk( _ ) => ( etag( &body ) , None ),
		};
		let mut headers = vec![
			( "Cache-Control" , "private, no-cache".to_string() ),
			( "ETag" , etag.clone() ),
			( "Vary" , "Accept-Encoding".to_string() ),
		];
		// Checked before compressing: an unchanged file costs no bytes.
		if etag_matches( conditions.if_none_match , &etag ) {
			return Reply { status: 304 , headers , body: Bytes::new() };
		}
		headers.push( ( "Content-Type" , content_type( name ).to_string() ) );
		let body = if accepts_gzip( conditions.accept_encoding ) {
			headers.push( ( "Content-Encoding" , "gzip".to_string() ) );
			match gzip {
				Some( gzip ) => gzip,
				None => gzip_bytes( &body ).unwrap_or( body ),
			}
		} else {
			body
		};
		Reply { status: 200 , headers , body }
	}

	fn prepare( &self , name: &str , body: &Bytes ) -> Arc<Prepared> {
		let mut prepared = self.prepared.lock().unwrap_or_else( |poisoned| poisoned.into_inner() );
		prepared
			.entry( name.to_string() )
			.or_insert_with( || {
				Arc::new( Prepared {
					gzip: gzip_bytes( body ).unwrap_or_else( || body.clone() ),
					etag: etag( body ),
				} )
			} )
			.clone()
	}
}

/// The plain answer for a path with nothing behind it that is not a page
/// request, so a missing script or stylesheet reads clearly in the console.
pub fn not_found_text() -> Reply {
	Reply {
		status: 404,
		headers: vec![ ( "Content-Type" , "text/plain; charset=utf-8".to_string() ) ],
		body: Bytes::from_static( b"Not found" ),
	}
}

fn robots( conditions: &Conditions ) -> Reply {
	let body = Bytes::from_static( ROBOTS.as_bytes() );
	let tag = etag( &body );
	let headers = vec![
		( "Cache-Control" , "private, no-cache".to_string() ),
		( "ETag" , tag.clone() ),
		( "Vary" , "Accept-Encoding".to_string() ),
		( "Content-Type" , "text/plain; charset=utf-8".to_string() ),
	];
	if etag_matches( conditions.if_none_match , &tag ) {
		return Reply { status: 304 , headers , body: Bytes::new() };
	}
	Reply { status: 200 , headers , body }
}

fn binary_reply( name: &str , body: Bytes ) -> Reply {
	Reply {
		status: 200,
		headers: vec![
			( "Content-Type" , content_type( name ).to_string() ),
			( "Cache-Control" , format!( "public, max-age={BINARY_MAX_AGE}" ) ),
			( "Vary" , "Accept-Encoding".to_string() ),
		],
		body,
	}
}

// ---- Paths ----

/// A request path as a name under the static root: no leading slash, no `.`
/// or `..`, and no segment that starts with a dot, except `.well-known` first
/// (UI-48). `None` for anything else.
pub fn resolve( request_path: &str ) -> Option<String> {
	let normal = request_path.replace( '\\' , "/" );
	let mut parts = Vec::new();
	for part in normal.split( '/' ) {
		match part {
			"" | "." => continue,
			".." => return None,
			".well-known" if parts.is_empty() => parts.push( part ),
			_ if part.starts_with( '.' ) => return None,
			_ if part.contains( '\0' ) => return None,
			_ => parts.push( part ),
		}
	}
	( !parts.is_empty() ).then( || parts.join( "/" ) )
}

/// `root/name` when it stays inside `root` once symlinks are followed.
fn inside( root: &Path , name: &str ) -> Option<PathBuf> {
	if Path::new( name ).components().any( |part| !matches!( part , Component::Normal( _ ) ) ) {
		return None;
	}
	let canonical_root = root.canonicalize().ok()?;
	let path = canonical_root.join( name ).canonicalize().ok()?;
	path.starts_with( &canonical_root ).then_some( path )
}

/// The paths `index.html` declares as `data-path="/a/b"` (UI-49).
fn declared_paths( html: &str ) -> Vec<String> {
	const MARK: &str = "data-path=\"/";
	let mut found = Vec::new();
	let mut rest = html;
	while let Some( at ) = rest.find( MARK ) {
		rest = &rest[ at + MARK.len().. ];
		let Some( end ) = rest.find( '"' ) else { break };
		let path = &rest[ ..end ];
		let segments_ok = !path.is_empty()
			&& path.split( '/' ).all( |segment| {
				!segment.is_empty()
					&& segment.bytes().all( |byte| {
						byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
					} )
			} );
		if segments_ok {
			found.push( path.to_string() );
		}
	}
	found
}

/// Refuses a static directory that would hand a secret to anyone (UI-48,
/// CFG-33): everything in it is served without signing in. `protected` is the
/// config folder, the app folder, `secret.key` and the database. The static
/// directory may not be one of them, sit inside one, or hold one. A directory
/// that does not exist is fine: the built-in copy is served.
pub fn check_static_dir( static_dir: &Path , protected: &[ &Path ] ) -> Result<() , String> {
	if !static_dir.is_dir() {
		return Ok( () );
	}
	let served = static_dir.canonicalize().map_err( |err| format!( "server.static_dir: {err}" ) )?;
	for item in protected {
		let Ok( item_path ) = item.canonicalize() else { continue };
		if item_path.starts_with( &served ) || served.starts_with( &item_path ) {
			return Err( format!(
				"refusing to start: server.static_dir ({}) would serve {} to anyone; point it at the frontend files only, in config.yaml",
				served.display(),
				item_path.display()
			) );
		}
	}
	Ok( () )
}

// ---- Types, tags, compression ----

const TEXT_EXTENSIONS: [ &str; 13 ] = [
	"html",
	"htm",
	"css",
	"js",
	"mjs",
	"json",
	"svg",
	"txt",
	"map",
	"xml",
	"webmanifest",
	"yaml",
	"yml",
];

fn extension( name: &str ) -> String {
	Path::new( name )
		.extension()
		.and_then( |extension| extension.to_str() )
		.unwrap_or_default()
		.to_ascii_lowercase()
}

/// Text assets must never go stale (UI-46).
pub fn is_text( name: &str ) -> bool {
	TEXT_EXTENSIONS.contains( &extension( name ).as_str() )
}

pub fn content_type( name: &str ) -> &'static str {
	match extension( name ).as_str() {
		"html" | "htm" => "text/html; charset=utf-8",
		"css" => "text/css; charset=utf-8",
		"js" | "mjs" => "text/javascript; charset=utf-8",
		"json" | "map" => "application/json",
		"svg" => "image/svg+xml",
		"txt" => "text/plain; charset=utf-8",
		"xml" => "text/xml; charset=utf-8",
		"webmanifest" => "application/manifest+json",
		"yaml" | "yml" => "application/yaml",
		"png" => "image/png",
		"jpg" | "jpeg" => "image/jpeg",
		"gif" => "image/gif",
		"webp" => "image/webp",
		"avif" => "image/avif",
		"ico" => "image/x-icon",
		"woff2" => "font/woff2",
		"woff" => "font/woff",
		"ttf" => "font/ttf",
		"otf" => "font/otf",
		"pdf" => "application/pdf",
		"wasm" => "application/wasm",
		"mp3" => "audio/mpeg",
		"mp4" => "video/mp4",
		"webm" => "video/webm",
		_ => "application/octet-stream",
	}
}

/// The validator for a text asset: a hash of its bytes, so it changes exactly
/// when the file does. Weak, because the plain and gzipped bodies share it.
pub fn etag( body: &[ u8 ] ) -> String {
	let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
	for byte in body {
		hash ^= u64::from( *byte );
		hash = hash.wrapping_mul( 0x0100_0000_01b3 );
	}
	format!( "W/\"{hash:016x}\"" )
}

/// `If-None-Match` compared weakly: any listed tag equal to ours once the
/// `W/` prefixes are set aside, or `*`.
pub fn etag_matches( header: &str , tag: &str ) -> bool {
	let wanted = tag.trim_start_matches( "W/" );
	header
		.split( ',' )
		.map( str::trim )
		.any( |candidate| candidate == "*" || candidate.trim_start_matches( "W/" ) == wanted )
}

fn accepts_gzip( header: &str ) -> bool {
	header.split( ',' ).any( |item| {
		let mut parts = item.split( ';' );
		let coding = parts.next().unwrap_or_default().trim();
		let refused = parts.any( |param| param.trim().replace( ' ' , "" ) == "q=0" );
		( coding.eq_ignore_ascii_case( "gzip" ) || coding == "*" ) && !refused
	} )
}

fn gzip_bytes( body: &[ u8 ] ) -> Option<Bytes> {
	use std::io::Write;
	let mut encoder = GzEncoder::new( Vec::new() , Compression::fast() );
	encoder.write_all( body ).ok()?;
	encoder.finish().ok().map( Bytes::from )
}

fn compress_if_accepted( body: Bytes , conditions: &Conditions ) -> ( Bytes , bool ) {
	if accepts_gzip( conditions.accept_encoding )
		&& let Some( gzip ) = gzip_bytes( &body )
	{
		return ( gzip , true );
	}
	( body , false )
}
