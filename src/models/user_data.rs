//! What belongs to an account, as a registry of **parts** (AUTH-57): one part
//! per kind of record a person keeps. Copy, mirror, export, import and "left"
//! (AUTH-89) all walk it, so a record kind added here follows an account
//! everywhere.
//!
//! An app adds its own records in [`app_parts`], and nowhere else.

use std::collections::{ BTreeMap , HashSet };
use std::sync::LazyLock;

use macros::schema;
use serde::de::DeserializeOwned;
use serde_json::{ Map , Value , json };

use super::mirrors::MirrorPart;
use super::{ By , Kind , User };
use crate::db::{ Bucket , Store , Tx , USERS };
use crate::encryption;
use crate::errors::{ Result , code , conflict , invalid , not_found , refuse };
use crate::models::files;
use crate::models::webhooks;

/// At most this many clashing names are listed in a report (AUTH-60).
const CLASHES_LISTED: usize = 50;

/// Where the bytes of an account's data live on disk.
#[derive( Debug , Clone )]
pub struct Places {
	pub files: files::Dirs,
}

impl Places {
	pub fn new( app_dir: &std::path::Path ) -> Places {
		let _ = app_dir;
		Places {
			files: files::Dirs::new( app_dir ),
		}
	}
}

/// What to do with a record whose name the target already has (AUTH-59).
#[derive( Debug , Clone , Copy , PartialEq , Eq , Default )]
pub enum OnNameClash {
	#[default]
	Suffix,
	Merge,
	Skip,
}

impl OnNameClash {
	/// Reads the request's word, or answers the 400 of AUTH-56.
	pub fn parse( text: &str ) -> std::result::Result<OnNameClash , crate::errors::Refusal> {
		match text {
			"suffix" => Ok( OnNameClash::Suffix ),
			"merge" => Ok( OnNameClash::Merge ),
			"skip" => Ok( OnNameClash::Skip ),
			_ => Err( invalid( "on_name_clash must be suffix, merge or skip" ).field( "on_name_clash" ) ),
		}
	}

	pub fn as_str( self ) -> &'static str {
		match self {
			OnNameClash::Suffix => "suffix",
			OnNameClash::Merge => "merge",
			OnNameClash::Skip => "skip",
		}
	}
}

/// What one part did (AUTH-60, AUTH-86). `done` is the copied or imported count.
#[derive( Debug , Clone , Default , PartialEq , Eq )]
pub struct PartReport {
	pub name: String,
	pub done: u64,
	pub merged: u64,
	pub skipped: u64,
	pub clashes: Vec<String>,
}

impl PartReport {
	pub fn new( name: &str ) -> PartReport {
		PartReport { name: name.to_string() , ..PartReport::default() }
	}

	/// Notes a name the target had already.
	pub fn clash( &mut self , name: &str ) {
		if self.clashes.len() < CLASHES_LISTED && !self.clashes.iter().any( |seen| seen == name ) {
			self.clashes.push( name.to_string() );
		}
	}

	pub fn copied( &self ) -> CopiedPart {
		CopiedPart {
			name: self.name.clone(),
			copied: self.done,
			merged: self.merged,
			skipped: self.skipped,
			clashes: self.clashes.clone(),
		}
	}

	pub fn imported( &self ) -> ImportedPart {
		ImportedPart {
			name: self.name.clone(),
			imported: self.done,
			merged: self.merged,
			skipped: self.skipped,
			clashes: self.clashes.clone(),
		}
	}
}

/// A part's counts in a copy's reply.
#[schema( name = "UserDataPart" )]
pub struct CopiedPart {
	/// The part: a kind of record, as the app registered it.
	pub name: String,
	/// Records copied as new ones.
	pub copied: u64,
	/// Records whose items went into the target's record of the same name.
	pub merged: u64,
	/// Records not copied: a name clash under skip, or what the target already had of its own.
	pub skipped: u64,
	/// The source's names the target already had, at most 50.
	pub clashes: Vec<String>,
}

/// A part's counts in an import's reply.
#[schema( name = "TransferPart" )]
pub struct ImportedPart {
	pub name: String,
	/// Records imported as new ones.
	pub imported: u64,
	pub merged: u64,
	/// Records not imported: a name clash under skip, what the account already
	/// had, or a file whose bytes the bundle does not hold.
	pub skipped: u64,
	pub clashes: Vec<String>,
}

/// A part that is not copied or not transferred, and why.
#[schema( name = "UserDataNotCopied" )]
pub struct NotCopied {
	pub name: String,
	pub reason: String,
}

/// Source id to new id, per part, so a later part can point its copies at an
/// earlier part's (AUTH-57).
#[derive( Debug , Default )]
pub struct IdMap( BTreeMap<( String , String ) , String> );

impl IdMap {
	#[allow( dead_code )] // extension point: a later part reads an earlier part's new ids
	pub fn get( &self , part: &str , old: &str ) -> Option<&str> {
		self.0.get( &( part.to_string() , old.to_string() ) ).map( String::as_str )
	}

	pub fn set( &mut self , part: &str , old: &str , new: &str ) {
		self.0.insert( ( part.to_string() , old.to_string() ) , new.to_string() );
	}
}

/// What a part's functions work with.
pub struct Context<'a> {
	pub source: &'a User,
	pub target: &'a User,
	pub on_name_clash: OnNameClash,
	/// A dry run writes nothing, bytes included.
	pub dry_run: bool,
	pub ids: IdMap,
	pub staging: &'a files::Staging,
	/// An import's file bytes, already sealed into `uploads/`, by source id.
	pub staged: BTreeMap<String , files::Staged>,
}

/// Writes a part's records for an export, one JSON object each (AUTH-81).
#[derive( Debug , Default )]
pub struct PartWriter {
	pub( crate ) lines: Vec<Value>,
}

impl PartWriter {
	pub fn write( &mut self , record: &impl serde::Serialize ) -> Result<()> {
		let value = serde_json::to_value( record )?;
		anyhow::ensure!( value.is_object() , "a part's record must be a JSON object" );
		self.lines.push( value );
		Ok( () )
	}
}

/// Reads a part's records in an import.
#[derive( Debug )]
pub struct PartReader {
	lines: std::vec::IntoIter<Value>,
}

impl PartReader {
	pub fn new( lines: Vec<Value> ) -> PartReader {
		PartReader { lines: lines.into_iter() }
	}

	pub fn next_value( &mut self ) -> Option<Value> {
		self.lines.next()
	}

	/// The next record as `T`, or `None` at the end. A line that is not a `T`
	/// makes the bundle bad (AUTH-82).
	pub fn next<T: DeserializeOwned>( &mut self ) -> Result<Option<T>> {
		let Some( line ) = self.lines.next() else { return Ok( None ) };
		serde_json::from_value( line ).map( Some ).map_err( |_| {
			refuse( 400 , "a part's record is not what the part reads" ).code( code::BAD_BUNDLE ).into()
		} )
	}
}

pub type CopyFn = fn( &Tx , &mut Context ) -> Result<PartReport>;
pub type ExportFn = fn( &Tx , &User , &mut PartWriter ) -> Result<()>;
pub type ImportFn = fn( &Tx , &mut Context , &mut PartReader ) -> Result<PartReport>;
pub type LeftFn = fn( &Tx , &Places , &User ) -> Result<()>;

/// How a part is mirrored (AUTH-71).
#[derive( Clone )]
pub enum Mirroring {
	Mirrored( MirrorPart ),
	/// Why not: shown under `not_mirrored`.
	No( &'static str ),
}

/// The functions of a part that is not one of the common case.
#[derive( Clone )]
pub struct Custom {
	pub copy: CopyFn,
	pub export: Option<ExportFn>,
	pub import: Option<ImportFn>,
	pub left: Option<LeftFn>,
	pub mirror: Mirroring,
}

#[derive( Clone )]
enum How {
	/// Records with `user_id` and `name` in one bucket: the helper does it all.
	#[allow( dead_code )] // built by Part::records, which an app calls
	Records {
		bucket: Bucket,
		name_limit: usize,
	},
	Custom( Custom ),
	/// Records shared between people: never copied.
	#[allow( dead_code )] // built by Part::not_copied, which an app calls
	NotCopied {
		reason: &'static str,
		export: Option<ExportFn>,
		import: Option<ImportFn>,
		left: Option<LeftFn>,
	},
}

/// One kind of record a person keeps.
#[derive( Clone )]
pub struct Part {
	pub name: &'static str,
	how: How,
}

impl Part {
	/// The common case: records in `bucket` that carry `id`, `user_id` and
	/// `name` (at most `name_limit` characters). Copied, exported, imported,
	/// removed at the source and mirrored with no more code.
	#[allow( dead_code )] // extension point: an app lists its own parts with this
	pub fn records( name: &'static str , bucket: Bucket , name_limit: usize ) -> Part {
		Part { name , how: How::Records { bucket , name_limit } }
	}

	/// A part with functions of its own.
	pub fn custom( name: &'static str , custom: Custom ) -> Part {
		Part { name , how: How::Custom( custom ) }
	}

	/// A part that is never copied: records shared between people. It may
	/// still move with an export and an import (AUTH-87).
	#[allow( dead_code )] // extension point: an app lists shared records with this
	pub fn not_copied(
		name: &'static str,
		reason: &'static str,
		export: Option<ExportFn>,
		import: Option<ImportFn>,
		left: Option<LeftFn>,
	) -> Part {
		Part { name , how: How::NotCopied { reason , export , import , left } }
	}

	/// Why it is not copied, when it is not.
	pub fn not_copied_reason( &self ) -> Option<&'static str> {
		match &self.how {
			How::NotCopied { reason , .. } => Some( reason ),
			_ => None,
		}
	}

	pub fn copy( &self , tx: &Tx , ctx: &mut Context ) -> Result<PartReport> {
		match &self.how {
			How::Records { bucket , name_limit } => {
				records_copy( self.name , *bucket , *name_limit , tx , ctx )
			}
			How::Custom( custom ) => ( custom.copy )( tx , ctx ),
			How::NotCopied { .. } => Ok( PartReport::new( self.name ) ),
		}
	}

	/// Whether this part can both leave and enter an instance (AUTH-87).
	pub fn transferable( &self ) -> bool {
		match &self.how {
			How::Records { .. } => true,
			How::Custom( custom ) => custom.export.is_some() && custom.import.is_some(),
			How::NotCopied { export , import , .. } => export.is_some() && import.is_some(),
		}
	}

	pub fn export( &self , tx: &Tx , user: &User , out: &mut PartWriter ) -> Result<()> {
		match &self.how {
			How::Records { bucket , .. } => {
				for record in records_of( tx , *bucket , user.id )? {
					out.write( &record )?;
				}
				Ok( () )
			}
			How::Custom( Custom { export: Some( export ) , .. } )
			| How::NotCopied { export: Some( export ) , .. } => export( tx , user , out ),
			_ => Ok( () ),
		}
	}

	pub fn import( &self , tx: &Tx , ctx: &mut Context , input: &mut PartReader ) -> Result<PartReport> {
		match &self.how {
			How::Records { bucket , name_limit } => {
				records_import( self.name , *bucket , *name_limit , tx , ctx , input )
			}
			How::Custom( Custom { import: Some( import ) , .. } )
			| How::NotCopied { import: Some( import ) , .. } => import( tx , ctx , input ),
			_ => Ok( PartReport::new( self.name ) ),
		}
	}

	pub fn left( &self , tx: &Tx , places: &Places , user: &User ) -> Result<()> {
		match &self.how {
			How::Records { bucket , .. } => {
				tx.delete_where::<Value>( *bucket , |record| owner_of( record ) == user.id )?;
				Ok( () )
			}
			How::Custom( Custom { left: Some( left ) , .. } )
			| How::NotCopied { left: Some( left ) , .. } => left( tx , places , user ),
			_ => Ok( () ),
		}
	}

	pub fn mirroring( &self ) -> Mirroring {
		match &self.how {
			How::Records { bucket , name_limit } => {
				Mirroring::Mirrored( MirrorPart::records( self.name , *bucket , *name_limit ) )
			}
			How::Custom( custom ) => custom.mirror.clone(),
			How::NotCopied { .. } => {
				Mirroring::No( "records shared between people are not mirrored" )
			}
		}
	}
}

// ---------------------------------------------------------------------------
// The registry

static PARTS: LazyLock<Vec<Part>> = LazyLock::new( || {
	let mut parts = Vec::new();
	parts.push( themes_part() );
	parts.push( shortcuts_part() );
	parts.push( files::part() );
	parts.extend( app_parts() );
	let mut seen = HashSet::new();
	for part in &parts {
		assert!( seen.insert( part.name ) , "the part {} is registered twice" , part.name );
	}
	parts
} );

/// Every part, in registration order: the template's own, then the app's.
pub fn parts() -> &'static [ Part ] {
	&PARTS
}

/// THE place an app lists the records its people keep. Each entry is one
/// [`Part`]; the order here is the order copies and bundles use, so a part that
/// points at another's records comes after it.
///
/// ```ignore
/// vec![
///     Part::records("playlists", PLAYLISTS, 80),
///     Part::not_copied("games", "shared with other players", None, None, None),
/// ]
/// ```
fn app_parts() -> Vec<Part> {
	#[allow( unused_mut )]
	let mut parts = vec![
		// Followers, replies and other servers point at these by name and
		// number, so a second copy under another account would be a forgery.
		Part::not_copied( "posts" , "other people's follows, replies and boosts point at them" , None , None , None ),
		Part::not_copied( "social_profile" , "a name on this server belongs to one account for good" , None , None , None ),
	];
	// A part of the common case, so the tests can walk one.
	#[cfg( test )]
	parts.push( Part::records( "test_notes" , crate::db::IP_NAMES , 20 ) );
	parts
}

// ---------------------------------------------------------------------------
// Common-case records

/// The account a record belongs to.
fn owner_of( record: &Value ) -> u64 {
	record.get( "user_id" ).and_then( Value::as_u64 ).unwrap_or( 0 )
}

/// A record's id, whether it is text or a number.
pub( crate ) fn id_of( record: &Value ) -> String {
	match record.get( "id" ) {
		Some( Value::String( text ) ) => text.clone(),
		Some( Value::Number( number ) ) => number.to_string(),
		_ => String::new(),
	}
}

pub( crate ) fn name_of( record: &Value ) -> &str {
	record.get( "name" ).and_then( Value::as_str ).unwrap_or( "" )
}

fn is_deleted( record: &Value ) -> bool {
	record.get( "deleted_at" ).is_some_and( |at| !at.is_null() )
}

/// Every record of an account in a bucket, deleted ones left out, in key order.
fn records_of( tx: &Tx , bucket: Bucket , user_id: u64 ) -> Result<Vec<Value>> {
	Ok( tx
		.list::<Value>( bucket )?
		.into_iter()
		.filter( |record| owner_of( record ) == user_id && !is_deleted( record ) )
		.collect() )
}

/// Names compare trimmed and in any case (AUTH-59).
pub( crate ) fn same_name( name: &str ) -> String {
	name.trim().to_lowercase()
}

/// The name a clashing record takes under `suffix`: ` (from <who>)` added,
/// then numbered (` (from Alice 2)`) while that is taken too, the whole cut to
/// `limit`. `before_extension` puts the suffix ahead of a file's extension.
pub( crate ) fn suffixed(
	name: &str,
	who: &str,
	taken: &HashSet<String>,
	limit: usize,
	limit_in_bytes: bool,
	before_extension: bool,
) -> String {
	let ( stem , extension ) = match name.rfind( '.' ).filter( |at| before_extension && *at > 0 ) {
		Some( at ) => name.split_at( at ),
		None => ( name , "" ),
	};
	let fits = |text: &str| {
		if limit_in_bytes { text.len() <= limit } else { text.chars().count() <= limit }
	};
	for number in 1.. {
		let mark =
			if number == 1 { format!( " (from {who})" ) } else { format!( " (from {who} {number})" ) };
		let mut stem: String = stem.trim_end().to_string();
		while !stem.is_empty() && !fits( &format!( "{stem}{mark}{extension}" ) ) {
			stem.pop();
		}
		let candidate = format!( "{stem}{mark}{extension}" );
		if !taken.contains( &same_name( &candidate ) ) {
			return candidate;
		}
	}
	unreachable!( "the numbers do not run out" )
}

fn new_id_like( tx: &Tx , bucket: Bucket , old: &Value ) -> Result<Value> {
	Ok( match old.get( "id" ) {
		Some( Value::Number( _ ) ) => json!( tx.next_id( bucket )? ),
		_ => json!( encryption::random_token::<12>() ),
	} )
}

fn names_in( tx: &Tx , bucket: Bucket , user_id: u64 ) -> Result<HashSet<String>> {
	Ok( records_of( tx , bucket , user_id )?.iter().map( |record| same_name( name_of( record ) ) ).collect() )
}

/// Makes one new record owned by the target from `record`, named `name`.
fn place(
	tx: &Tx,
	bucket: Bucket,
	part: &str,
	ctx: &mut Context,
	record: &Value,
	name: &str,
) -> Result<()> {
	let mut made = record.clone();
	let Value::Object( fields ) = &mut made else { anyhow::bail!( "a record must be a JSON object" ) };
	let old = id_of( record );
	let new = new_id_like( tx , bucket , record )?;
	ctx.ids.set( part , &old , &id_text( &new ) );
	fields.insert( "id".into() , new.clone() );
	fields.insert( "user_id".into() , json!( ctx.target.id ) );
	fields.insert( "name".into() , json!( name ) );
	fields.remove( "deleted_at" );
	fields.remove( "deleted_by" );
	tx.put( bucket , key_of( &new ) , &made )
}

/// The key a record with this id is stored under: a number is a sequence id.
pub( crate ) fn key_of( id: &Value ) -> Vec<u8> {
	match id {
		Value::Number( number ) => number.as_u64().unwrap_or( 0 ).to_be_bytes().to_vec(),
		other => id_text( other ).into_bytes(),
	}
}

/// The stored key of the record with this id (as text), when there is one.
pub( crate ) fn find_key( tx: &Tx , bucket: Bucket , id: &str ) -> Result<Option<Vec<u8>>> {
	if tx.get::<Value>( bucket , id )?.is_some() {
		return Ok( Some( id.as_bytes().to_vec() ) );
	}
	let Ok( number ) = id.parse::<u64>() else { return Ok( None ) };
	Ok( tx.get::<Value>( bucket , number )?.map( |_| number.to_be_bytes().to_vec() ) )
}

fn id_text( id: &Value ) -> String {
	match id {
		Value::String( text ) => text.clone(),
		other => other.to_string(),
	}
}

/// Puts each record in as a new one, settling name clashes (AUTH-59).
fn place_all(
	tx: &Tx,
	bucket: Bucket,
	part: &str,
	limit: usize,
	ctx: &mut Context,
	incoming: Vec<Value>,
) -> Result<PartReport> {
	let mut report = PartReport::new( part );
	let mut taken = names_in( tx , bucket , ctx.target.id )?;
	for record in incoming {
		let mut name = name_of( &record ).trim().to_string();
		if taken.contains( &same_name( &name ) ) {
			report.clash( &name );
			if ctx.on_name_clash == OnNameClash::Skip {
				report.skipped += 1;
				continue;
			}
			name = suffixed( &name , &ctx.source.display_name , &taken , limit , false , false );
		}
		if !ctx.dry_run {
			place( tx , bucket , part , ctx , &record , &name )?;
		}
		taken.insert( same_name( &name ) );
		report.done += 1;
	}
	Ok( report )
}

fn records_copy(
	part: &str,
	bucket: Bucket,
	limit: usize,
	tx: &Tx,
	ctx: &mut Context,
) -> Result<PartReport> {
	let incoming = records_of( tx , bucket , ctx.source.id )?;
	place_all( tx , bucket , part , limit , ctx , incoming )
}

fn records_import(
	part: &str,
	bucket: Bucket,
	limit: usize,
	tx: &Tx,
	ctx: &mut Context,
	input: &mut PartReader,
) -> Result<PartReport> {
	let mut incoming = Vec::new();
	while let Some( record ) = input.next_value() {
		incoming.push( record );
	}
	place_all( tx , bucket , part , limit , ctx , incoming )
}

/// For a mirror: one new record owned by `to`, named `name`. Answers its id.
pub( crate ) fn place_for_mirror(
	tx: &Tx,
	bucket: Bucket,
	part: &str,
	to: &User,
	record: &Value,
	name: &str,
) -> Result<String> {
	let mut made = record.clone();
	let Value::Object( fields ) = &mut made else { anyhow::bail!( "a record must be a JSON object" ) };
	let new = new_id_like( tx , bucket , record )?;
	fields.insert( "id".into() , new.clone() );
	fields.insert( "user_id".into() , json!( to.id ) );
	fields.insert( "name".into() , json!( name ) );
	let _ = part;
	tx.put( bucket , key_of( &new ) , &made )?;
	Ok( id_text( &new ) )
}

// ---------------------------------------------------------------------------
// The template's own parts: themes and shortcuts live on the account record.

fn themes_part() -> Part {
	Part::custom(
		"themes",
		Custom {
			copy: themes_copy,
			export: Some( themes_export ),
			import: Some( themes_import ),
			left: Some( themes_left ),
			mirror: Mirroring::No( "each account keeps its own settings" ),
		},
	)
}

fn shortcuts_part() -> Part {
	Part::custom(
		"shortcuts",
		Custom {
			copy: shortcuts_copy,
			export: Some( shortcuts_export ),
			import: Some( shortcuts_import ),
			left: Some( shortcuts_left ),
			mirror: Mirroring::No( "each account keeps its own settings" ),
		},
	)
}

/// The theme fields of an account, as one record.
fn themes_record( user: &User ) -> Option<Value> {
	( !user.themes.is_empty() ).then( || {
		json!( { "themes": user.themes , "themes_builtins": user.themes_builtins , "theme_id": user.theme_id } )
	} )
}

/// Themes go only to an account with none of its own (AUTH-58).
fn themes_set( tx: &Tx , ctx: &Context , record: &Value ) -> Result<PartReport> {
	let mut report = PartReport::new( "themes" );
	let target = tx.get::<User>( USERS , ctx.target.id )?.ok_or_else( || not_found( "no such user" ) )?;
	if !target.themes.is_empty() {
		report.skipped += 1;
		return Ok( report );
	}
	if !ctx.dry_run {
		let themes = record.get( "themes" ).and_then( Value::as_array ).cloned().unwrap_or_default();
		let builtins = record.get( "themes_builtins" ).and_then( Value::as_i64 ).unwrap_or( 0 ) as i32;
		let theme_id = record.get( "theme_id" ).and_then( Value::as_str ).unwrap_or( "" ).to_string();
		tx.update::<User>( USERS , ctx.target.id , |user| {
			user.themes = themes;
			user.themes_builtins = builtins;
			user.theme_id = theme_id;
			Ok( () )
		} )?;
	}
	report.done += 1;
	Ok( report )
}

fn themes_copy( tx: &Tx , ctx: &mut Context ) -> Result<PartReport> {
	let source = tx.get::<User>( USERS , ctx.source.id )?.ok_or_else( || not_found( "no such user" ) )?;
	match themes_record( &source ) {
		Some( record ) => themes_set( tx , ctx , &record ),
		None => Ok( PartReport::new( "themes" ) ),
	}
}

fn themes_export( _: &Tx , user: &User , out: &mut PartWriter ) -> Result<()> {
	themes_record( user ).map_or( Ok( () ) , |record| out.write( &record ) )
}

fn themes_import( tx: &Tx , ctx: &mut Context , input: &mut PartReader ) -> Result<PartReport> {
	match input.next_value() {
		Some( record ) => themes_set( tx , ctx , &record ),
		None => Ok( PartReport::new( "themes" ) ),
	}
}

fn themes_left( tx: &Tx , _: &Places , user: &User ) -> Result<()> {
	tx.update::<User>( USERS , user.id , |user| {
		user.themes.clear();
		user.themes_builtins = 0;
		user.theme_id.clear();
		Ok( () )
	} )?;
	Ok( () )
}

fn shortcuts_record( user: &User ) -> Option<Value> {
	( !user.shortcuts.is_empty() ).then( || json!( { "shortcuts": user.shortcuts } ) )
}

/// Shortcuts go only to an account with none of its own (AUTH-58).
fn shortcuts_set( tx: &Tx , ctx: &Context , record: &Value ) -> Result<PartReport> {
	let mut report = PartReport::new( "shortcuts" );
	let target = tx.get::<User>( USERS , ctx.target.id )?.ok_or_else( || not_found( "no such user" ) )?;
	if !target.shortcuts.is_empty() {
		report.skipped += 1;
		return Ok( report );
	}
	if !ctx.dry_run {
		let map: Map<String , Value> =
			record.get( "shortcuts" ).and_then( Value::as_object ).cloned().unwrap_or_default();
		let shortcuts = map
			.into_iter()
			.filter_map( |( action , binding )| {
				binding.as_str().map( |binding| ( action , binding.to_string() ) )
			} )
			.collect();
		tx.update::<User>( USERS , ctx.target.id , |user| {
			user.shortcuts = shortcuts;
			Ok( () )
		} )?;
	}
	report.done += 1;
	Ok( report )
}

fn shortcuts_copy( tx: &Tx , ctx: &mut Context ) -> Result<PartReport> {
	let source = tx.get::<User>( USERS , ctx.source.id )?.ok_or_else( || not_found( "no such user" ) )?;
	match shortcuts_record( &source ) {
		Some( record ) => shortcuts_set( tx , ctx , &record ),
		None => Ok( PartReport::new( "shortcuts" ) ),
	}
}

fn shortcuts_export( _: &Tx , user: &User , out: &mut PartWriter ) -> Result<()> {
	shortcuts_record( user ).map_or( Ok( () ) , |record| out.write( &record ) )
}

fn shortcuts_import( tx: &Tx , ctx: &mut Context , input: &mut PartReader ) -> Result<PartReport> {
	match input.next_value() {
		Some( record ) => shortcuts_set( tx , ctx , &record ),
		None => Ok( PartReport::new( "shortcuts" ) ),
	}
}

fn shortcuts_left( tx: &Tx , _: &Places , user: &User ) -> Result<()> {
	tx.update::<User>( USERS , user.id , |user| {
		user.shortcuts.clear();
		Ok( () )
	} )?;
	Ok( () )
}

// ---------------------------------------------------------------------------
// Rules both a copy and a move share

/// The accounts an operation may take data from or give data to: they exist,
/// are not the owner, an owner seat or a service account, and the caller may
/// act on them (AUTH-56, AUTH-80). Answers the account.
pub fn ensure_movable( tx: &Tx , by: &By , user_id: u64 ) -> Result<User> {
	let user = tx.get::<User>( USERS , user_id )?.ok_or_else( || not_found( "no such user" ) )?;
	let owner = super::owner::owner_id( tx )?;
	if owner == Some( user_id ) || matches!( user.kind , Kind::Owner | Kind::Service ) {
		return Err( conflict(
			"the owner's account, an owner seat and a service account are never copied to or from",
		)
		.into() );
	}
	super::owner::guard( tx , by , &user , super::owner::Act::Other )?;
	Ok( user )
}

/// What a copy answers (AUTH-60).
#[schema( name = "UserDataCopied" )]
pub struct CopyReply {
	pub dry_run: bool,
	pub parts: Vec<CopiedPart>,
	pub not_copied: Vec<NotCopied>,
}

/// Copies one account's data into another, all parts in one transaction
/// (AUTH-55 to AUTH-61). A dry run runs every part and throws the transaction
/// away.
pub fn copy_data(
	store: &Store,
	places: &Places,
	by: &By,
	to_user_id: u64,
	from_user_id: u64,
	on_name_clash: OnNameClash,
	dry_run: bool,
) -> Result<CopyReply> {
	if from_user_id == to_user_id {
		return Err( invalid( "from_user_id must be another account" ).field( "from_user_id" ).into() );
	}
	let _ = places;
	let staging = files::Staging::new( &places.files );
	let work = |tx: &Tx| -> Result<CopyReply> {
		let from = ensure_movable( tx , by , from_user_id )?;
		let to = ensure_movable( tx , by , to_user_id )?;
		let mut ctx = Context {
			source: &from,
			target: &to,
			on_name_clash,
			dry_run,
			ids: IdMap::default(),
			staging: &staging,
			staged: BTreeMap::new(),
		};
		let mut reply = CopyReply { dry_run , parts: Vec::new() , not_copied: Vec::new() };
		for part in parts() {
			if let Some( reason ) = part.not_copied_reason() {
				reply
					.not_copied
					.push( NotCopied { name: part.name.to_string() , reason: reason.to_string() } );
			} else {
				reply.parts.push( part.copy( tx , &mut ctx )?.copied() );
			}
		}
		if !dry_run {
			let counts: Vec<Value> = reply
				.parts
				.iter()
				.map( |part| json!( { "name": part.name , "copied": part.copied , "merged": part.merged , "skipped": part.skipped } ) )
				.collect();
			webhooks::emit(
				tx,
				by,
				webhooks::event::USER_DATA_COPIED,
				json!( { "from_user_id": from_user_id , "to_user_id": to_user_id , "parts": counts } ),
			);
		}
		Ok( reply )
	};
	if dry_run {
		return store.dry_run( work );
	}
	let reply = store.write( work )?;
	staging.commit()?;
	Ok( reply )
}

/// What a move leaves behind at the source (AUTH-89): each part removes what
/// its export carried. Called in the delete's own transaction, before the
/// account goes; bytes are removed once it is kept.
pub fn left( tx: &Tx , places: &Places , user: &User ) -> Result<()> {
	for part in parts() {
		part.left( tx , places , user )?;
	}
	Ok( () )
}
