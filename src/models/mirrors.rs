//! Mirrors (AUTH-69 to AUTH-76): one account's data kept copied into another,
//! and the copies kept current.

use std::collections::{ HashMap , HashSet };

use macros::schema;
use serde_json::{ Value , json };

use super::user_data::{
	self , Mirroring , NotCopied , OnNameClash , Places , find_key , id_of , name_of , same_name , suffixed,
};
use super::{ By , User };
use crate::db::{ Bucket , MIRROR_LINKS , MIRRORS , Store , Tx };
use crate::encryption;
use crate::errors::{ Result , conflict , invalid , not_found };
use crate::models::files;
use crate::models::webhooks;
use crate::time::{ self , Time };

/// What a part's mirror functions work with.
pub struct MirrorEnv<'a> {
	pub places: &'a Places,
	pub staging: &'a files::Staging,
}

pub type ListFn = fn( &Tx , u64 ) -> Result<Vec<Value>>;
pub type GetFn = fn( &Tx , &str ) -> Result<Option<Value>>;
/// Makes a copy owned by the account, named as given. `None` when it cannot be
/// made now: it is tried again at the next sync.
pub type CreateFn = fn( &Tx , &MirrorEnv , &User , &Value , &str ) -> Result<Option<String>>;
/// Writes the original's changes over a copy; a name only when the original's
/// changed.
pub type UpdateFn = fn( &Tx , &MirrorEnv , &str , &Value , Option<&str> ) -> Result<()>;
pub type DeleteFn = fn( &Tx , &MirrorEnv , &str ) -> Result<()>;
/// What a sync compares to see that a record changed: the record without what
/// differs between a record and its copy.
pub type ComparableFn = fn( &Value ) -> Value;

/// What a part must do to be mirrored: list an account's records, write one,
/// delete one (AUTH-71).
#[derive( Clone )]
pub struct MirrorFns {
	pub list: ListFn,
	pub get: GetFn,
	pub create: CreateFn,
	pub update: UpdateFn,
	pub delete: DeleteFn,
	pub comparable: ComparableFn,
	pub name_limit: usize,
	pub limit_in_bytes: bool,
	pub before_extension: bool,
}

#[derive( Clone )]
enum Kind {
	Records( Bucket ),
	Custom( MirrorFns ),
}

/// One mirrored part.
#[derive( Clone )]
pub struct MirrorPart {
	pub name: &'static str,
	kind: Kind,
	name_limit: usize,
}

impl MirrorPart {
	/// The common case: records with `id`, `user_id` and `name`.
	pub fn records( name: &'static str , bucket: Bucket , name_limit: usize ) -> MirrorPart {
		MirrorPart { name , kind: Kind::Records( bucket ) , name_limit }
	}

	pub fn custom( name: &'static str , fns: MirrorFns ) -> MirrorPart {
		let name_limit = fns.name_limit;
		MirrorPart { name , kind: Kind::Custom( fns ) , name_limit }
	}

	fn list( &self , tx: &Tx , user_id: u64 ) -> Result<Vec<Value>> {
		match &self.kind {
			Kind::Records( bucket ) => Ok( tx
				.list::<Value>( *bucket )?
				.into_iter()
				.filter( |record| {
					record.get( "user_id" ).and_then( Value::as_u64 ) == Some( user_id )
						&& record.get( "deleted_at" ).is_none_or( Value::is_null )
				} )
				.collect() ),
			Kind::Custom( fns ) => ( fns.list )( tx , user_id ),
		}
	}

	fn get( &self , tx: &Tx , id: &str ) -> Result<Option<Value>> {
		match &self.kind {
			Kind::Records( bucket ) => match find_key( tx , *bucket , id )? {
				Some( key ) => tx.get::<Value>( *bucket , key ),
				None => Ok( None ),
			},
			Kind::Custom( fns ) => ( fns.get )( tx , id ),
		}
	}

	fn create(
		&self,
		tx: &Tx,
		env: &MirrorEnv,
		to: &User,
		record: &Value,
		name: &str,
	) -> Result<Option<String>> {
		match &self.kind {
			Kind::Records( bucket ) => {
				user_data::place_for_mirror( tx , *bucket , self.name , to , record , name ).map( Some )
			}
			Kind::Custom( fns ) => ( fns.create )( tx , env , to , record , name ),
		}
	}

	fn update(
		&self,
		tx: &Tx,
		env: &MirrorEnv,
		id: &str,
		source: &Value,
		name: Option<&str>,
	) -> Result<()> {
		match &self.kind {
			Kind::Records( bucket ) => {
				let Some( key ) = find_key( tx , *bucket , id )? else { return Ok( () ) };
				tx.update::<Value>( *bucket , key , |copy| {
					let ( Some( copy ) , Some( source ) ) = ( copy.as_object_mut() , source.as_object() )
					else {
						return Ok( () );
					};
					for ( field , value ) in source {
						if !matches!( field.as_str() , "id" | "user_id" | "name" ) {
							copy.insert( field.clone() , value.clone() );
						}
					}
					if let Some( name ) = name {
						copy.insert( "name".into() , json!( name ) );
					}
					Ok( () )
				} )?;
				Ok( () )
			}
			Kind::Custom( fns ) => ( fns.update )( tx , env , id , source , name ),
		}
	}

	fn delete( &self , tx: &Tx , env: &MirrorEnv , id: &str ) -> Result<()> {
		match &self.kind {
			Kind::Records( bucket ) => {
				if let Some( key ) = find_key( tx , *bucket , id )? {
					tx.delete( *bucket , key )?;
				}
				Ok( () )
			}
			Kind::Custom( fns ) => ( fns.delete )( tx , env , id ),
		}
	}

	fn comparable( &self , record: &Value ) -> Value {
		match &self.kind {
			Kind::Records( _ ) => without( record , &[ "id" , "user_id" , "name" ] ),
			Kind::Custom( fns ) => ( fns.comparable )( record ),
		}
	}

	fn limits( &self ) -> ( usize , bool , bool ) {
		match &self.kind {
			Kind::Records( _ ) => ( self.name_limit , false , false ),
			Kind::Custom( fns ) => ( fns.name_limit , fns.limit_in_bytes , fns.before_extension ),
		}
	}
}

/// A record's JSON without some of its fields.
pub fn without( record: &Value , fields: &[ &str ] ) -> Value {
	let mut kept = record.clone();
	if let Some( object ) = kept.as_object_mut() {
		for field in fields {
			object.remove( *field );
		}
	}
	kept
}

fn hash_of( part: &MirrorPart , record: &Value ) -> String {
	encryption::sha256_hex( part.comparable( record ).to_string().as_bytes() )
}

fn updated_at( record: &Value ) -> Option<Time> {
	record.get( "updated_at" ).and_then( Value::as_str ).and_then( Time::parse )
}

// ---------------------------------------------------------------------------
// Records

/// A mirror (AUTH-70).
#[schema( name = "Mirror" )]
pub struct Mirror {
	pub id: u64,
	pub from_user_id: u64,
	pub to_user_id: u64,
	pub two_way: bool,
	pub on_name_clash: String,
	pub created_by: u64,
	pub created_at: Time,
	pub last_sync_at: Option<Time>,
	pub last_report: Vec<MirrorPartReport>,
	pub not_mirrored: Vec<NotCopied>,
	pub last_error: String,
}

/// What one part did in the last sync.
#[schema( name = "MirrorPart" )]
pub struct MirrorPartReport {
	pub name: String,
	/// New records copied to the other side.
	pub copied: u64,
	/// Copies brought up to date.
	pub updated: u64,
	/// Copies deleted because their record was.
	pub deleted: u64,
	/// Two-way: records changed on both sides; the later change won.
	pub conflicts: u64,
	/// Records left out: a name clash under skip, or one the part could not
	/// copy now.
	pub skipped: u64,
}

/// A mirror as it is stored (`mirrors` bucket, keyed by its id).
#[derive( Debug , Clone , Default , serde::Serialize , serde::Deserialize )]
#[serde( default )]
pub struct Stored {
	pub id: u64,
	pub from_user_id: u64,
	pub to_user_id: u64,
	pub two_way: bool,
	pub on_name_clash: String,
	pub created_by: u64,
	pub created_at: Option<Time>,
	#[serde( deserialize_with = "time::never" )]
	pub last_sync_at: Option<Time>,
	pub last_report: Vec<StoredReport>,
	pub not_mirrored: Vec<StoredNotMirrored>,
	pub last_error: String,
}

#[derive( Debug , Clone , Default , serde::Serialize , serde::Deserialize )]
#[serde( default )]
pub struct StoredReport {
	pub name: String,
	pub copied: u64,
	pub updated: u64,
	pub deleted: u64,
	pub conflicts: u64,
	pub skipped: u64,
}

#[derive( Debug , Clone , Default , serde::Serialize , serde::Deserialize )]
#[serde( default )]
pub struct StoredNotMirrored {
	pub name: String,
	pub reason: String,
}

impl Stored {
	pub fn view( &self ) -> Mirror {
		Mirror {
			id: self.id,
			from_user_id: self.from_user_id,
			to_user_id: self.to_user_id,
			two_way: self.two_way,
			on_name_clash: self.on_name_clash.clone(),
			created_by: self.created_by,
			created_at: self.created_at.unwrap_or( Time::ZERO ),
			last_sync_at: self.last_sync_at,
			last_report: self
				.last_report
				.iter()
				.map( |row| MirrorPartReport {
					name: row.name.clone(),
					copied: row.copied,
					updated: row.updated,
					deleted: row.deleted,
					conflicts: row.conflicts,
					skipped: row.skipped,
				} )
				.collect(),
			not_mirrored: self
				.not_mirrored
				.iter()
				.map( |row| NotCopied { name: row.name.clone() , reason: row.reason.clone() } )
				.collect(),
			last_error: self.last_error.clone(),
		}
	}
}

/// Which side of a mirror a record is on: `a` is `from_user_id`'s, `b` is
/// `to_user_id`'s.
#[derive( Debug , Clone , Copy , PartialEq , Eq , serde::Serialize , serde::Deserialize , Default )]
#[serde( rename_all = "snake_case" )]
enum Side {
	#[default]
	A,
	B,
}

impl Side {
	fn other( self ) -> Side {
		match self {
			Side::A => Side::B,
			Side::B => Side::A,
		}
	}
}

/// A record and its copy (`mirror_links` bucket).
#[derive( Debug , Clone , Default , serde::Serialize , serde::Deserialize )]
#[serde( default )]
struct Link {
	mirror_id: u64,
	part: String,
	a: String,
	b: String,
	a_hash: String,
	b_hash: String,
	a_name: String,
	b_name: String,
	/// The side that made the record; the other side holds the copy.
	origin: Side,
	/// The copy was deleted by whoever holds it, one way: it stays deleted.
	dropped: bool,
}

impl Link {
	fn id( &self , side: Side ) -> &str {
		if side == Side::A { &self.a } else { &self.b }
	}

	fn hash( &self , side: Side ) -> &str {
		if side == Side::A { &self.a_hash } else { &self.b_hash }
	}

	fn set( &mut self , side: Side , hash: String , name: String ) {
		if side == Side::A {
			self.a_hash = hash;
			self.a_name = name;
		} else {
			self.b_hash = hash;
			self.b_name = name;
		}
	}

	fn name( &self , side: Side ) -> &str {
		if side == Side::A { &self.a_name } else { &self.b_name }
	}
}

fn link_prefix( mirror_id: u64 ) -> String {
	format!( "{mirror_id:020}|" )
}

fn link_key( mirror_id: u64 , part: &str , original_id: &str ) -> String {
	format!( "{mirror_id:020}|{part}|{original_id}" )
}

fn no_such_mirror() -> crate::errors::Refusal {
	not_found( "mirror not found" )
}

fn load( tx: &Tx , id: u64 ) -> Result<Stored> {
	tx.get::<Stored>( MIRRORS , id )?.ok_or_else( || no_such_mirror().into() )
}

/// Every mirror, or those the account is on (AUTH-69).
pub fn list( tx: &Tx , user_id: Option<u64> ) -> Result<Vec<Mirror>> {
	Ok( tx
		.list::<Stored>( MIRRORS )?
		.iter()
		.filter( |row| user_id.is_none_or( |id| row.from_user_id == id || row.to_user_id == id ) )
		.map( Stored::view )
		.collect() )
}

pub fn get( tx: &Tx , id: u64 ) -> Result<Mirror> {
	Ok( load( tx , id )?.view() )
}

// ---------------------------------------------------------------------------
// Create, delete

/// Makes a mirror and runs its first sync at once (AUTH-70). Answers the
/// mirror as the sync left it.
pub fn create(
	store: &Store,
	places: &Places,
	by: &By,
	from_user_id: u64,
	to_user_id: u64,
	two_way: bool,
	on_name_clash: OnNameClash,
) -> Result<Mirror> {
	if from_user_id == to_user_id {
		return Err( invalid( "from_user_id must be another account" ).field( "from_user_id" ).into() );
	}
	let made = store.write( |tx| {
		user_data::ensure_movable( tx , by , from_user_id )?;
		user_data::ensure_movable( tx , by , to_user_id )?;
		let existing = tx.list::<Stored>( MIRRORS )?.into_iter().any( |row| {
			( row.from_user_id , row.to_user_id ) == ( from_user_id , to_user_id )
				|| ( row.from_user_id , row.to_user_id ) == ( to_user_id , from_user_id )
		} );
		if existing {
			return Err( conflict( "these two accounts already have a mirror" ).into() );
		}
		let row = Stored {
			id: tx.next_id( MIRRORS )?,
			from_user_id,
			to_user_id,
			two_way,
			on_name_clash: on_name_clash.as_str().to_string(),
			created_by: by.id(),
			created_at: Some( Time::now() ),
			not_mirrored: not_mirrored(),
			..Stored::default()
		};
		tx.put( MIRRORS , row.id , &row )?;
		webhooks::emit(
			tx,
			by,
			webhooks::event::MIRROR_CREATED,
			json!( { "mirror_id": row.id , "from_user_id": from_user_id , "to_user_id": to_user_id , "two_way": two_way } ),
		);
		Ok( row )
	} )?;
	sync( store , places , made.id )
}

fn not_mirrored() -> Vec<StoredNotMirrored> {
	user_data::parts()
		.iter()
		.filter_map( |part| match part.mirroring() {
			Mirroring::No( reason ) => {
				Some( StoredNotMirrored { name: part.name.to_string() , reason: reason.to_string() } )
			}
			Mirroring::Mirrored( _ ) => None,
		} )
		.collect()
}

/// Ends a mirror. Its copies stay as ordinary records, unless `remove_copies`,
/// which deletes every copy it made on either side. Answers how many (AUTH-76).
pub fn delete(
	tx: &Tx,
	places: &Places,
	by: &By,
	mirror_id: u64,
	remove_copies: bool,
) -> Result<u64> {
	let mirror = load( tx , mirror_id )?;
	let mut removed = 0;
	let links = tx.entries_from::<Link>( MIRROR_LINKS , link_prefix( mirror_id ).as_bytes() )?;
	if remove_copies {
		let staging = files::Staging::new( &places.files );
		let env = MirrorEnv {
			places,
			staging: &staging,
		};
		for ( _ , link ) in &links {
			let Some( part ) = mirrored_part( &link.part ) else { continue };
			let copy = link.id( link.origin.other() );
			if !copy.is_empty() && part.get( tx , copy )?.is_some() {
				part.delete( tx , &env , copy )?;
				removed += 1;
			}
		}
	}
	for ( key , _ ) in links {
		tx.delete( MIRROR_LINKS , key )?;
	}
	tx.delete( MIRRORS , mirror_id )?;
	webhooks::emit(
		tx,
		by,
		webhooks::event::MIRROR_DELETED,
		json!( { "mirror_id": mirror_id , "from_user_id": mirror.from_user_id , "to_user_id": mirror.to_user_id , "removed": removed } ),
	);
	Ok( removed )
}

fn mirrored_part( name: &str ) -> Option<MirrorPart> {
	user_data::parts().iter().find( |part| part.name == name ).and_then( |part| {
		match part.mirroring() {
			Mirroring::Mirrored( found ) => Some( found ),
			Mirroring::No( _ ) => None,
		}
	} )
}

// ---------------------------------------------------------------------------
// Sync

/// Runs every part of one mirror in one transaction (AUTH-72). A failed sync
/// changes nothing, keeps its error in `last_error` and is tried again.
pub fn sync( store: &Store , places: &Places , mirror_id: u64 ) -> Result<Mirror> {
	let staging = files::Staging::new( &places.files );
	let run = store.write( |tx| {
		let env = MirrorEnv {
			places,
			staging: &staging,
		};
		sync_in( tx , &env , mirror_id )
	} );
	match run {
		Ok( row ) => {
			staging.commit()?;
			Ok( row.view() )
		}
		Err( err ) => {
			if crate::errors::as_refusal( &err )
				.is_some_and( |refusal| refusal.message == "mirror not found" )
			{
				return Err( err );
			}
			let message = format!( "{err:#}" );
			let kept = store.write( |tx| {
				Ok( tx
					.update::<Stored>( MIRRORS , mirror_id , |row| {
						row.last_error = message.clone();
						Ok( () )
					} )?
					.map( |row| row.view() ) )
			} )?;
			kept.ok_or_else( || no_such_mirror().into() )
		}
	}
}

/// The job: syncs every mirror, each in its own transaction. The note says how
/// many went through.
pub fn sync_all( store: &Store , places: &Places ) -> Result<String> {
	let ids: Vec<u64> =
		store.read( |tx| Ok( tx.list::<Stored>( MIRRORS )?.into_iter().map( |row| row.id ).collect() ) )?;
	let ( mut synced , mut failed ) = ( 0 , 0 );
	for id in ids {
		match sync( store , places , id ) {
			Ok( mirror ) if mirror.last_error.is_empty() => synced += 1,
			Ok( _ ) => failed += 1,
			Err( err ) if crate::errors::as_refusal( &err ).is_some() => {}
			Err( err ) => return Err( err ),
		}
	}
	Ok( if failed == 0 {
		format!( "synced {synced} mirrors" )
	} else {
		format!( "synced {synced} mirrors, {failed} failed" )
	} )
}

/// One sync inside a transaction: the records of both accounts compared with
/// the links the last sync left.
fn sync_in( tx: &Tx , env: &MirrorEnv , mirror_id: u64 ) -> Result<Stored> {
	let mut row = load( tx , mirror_id )?;
	let a_user = tx
		.get::<User>( crate::db::USERS , row.from_user_id )?
		.ok_or_else( || not_found( "no such user" ) )?;
	let b_user = tx
		.get::<User>( crate::db::USERS , row.to_user_id )?
		.ok_or_else( || not_found( "no such user" ) )?;
	let on_clash = OnNameClash::parse( &row.on_name_clash ).unwrap_or_default();
	let arrived = arrived_through_mirrors( tx )?;
	let mut report = Vec::new();
	for part in user_data::parts() {
		let Mirroring::Mirrored( mirrored ) = part.mirroring() else { continue };
		let mut counts = StoredReport { name: part.name.to_string() , ..StoredReport::default() };
		let mut sync = PartSync {
			tx,
			env,
			part: &mirrored,
			mirror: &row,
			users: ( &a_user , &b_user ),
			on_clash,
			arrived: &arrived,
			counts: &mut counts,
		};
		sync.run()?;
		report.push( counts );
	}
	row.last_report = report;
	row.not_mirrored = not_mirrored();
	row.last_sync_at = Some( Time::now() );
	row.last_error.clear();
	tx.put( MIRRORS , row.id , &row )?;
	Ok( row )
}

/// `(part, id)` of every record that is a copy made by any mirror: those are
/// never mirrored onward (AUTH-74).
fn arrived_through_mirrors( tx: &Tx ) -> Result<HashSet<( String , String )>> {
	Ok( tx
		.list::<Link>( MIRROR_LINKS )?
		.into_iter()
		.map( |link| {
			let copy = link.id( link.origin.other() ).to_string();
			( link.part , copy )
		} )
		.collect() )
}

struct PartSync<'a , 'tx> {
	tx: &'a Tx<'tx>,
	env: &'a MirrorEnv<'a>,
	part: &'a MirrorPart,
	mirror: &'a Stored,
	users: ( &'a User , &'a User ),
	on_clash: OnNameClash,
	arrived: &'a HashSet<( String , String )>,
	counts: &'a mut StoredReport,
}

impl PartSync<'_ , '_> {
	fn user( &self , side: Side ) -> &User {
		if side == Side::A { self.users.0 } else { self.users.1 }
	}

	fn run( &mut self ) -> Result<()> {
		let a_records = self.part.list( self.tx , self.user( Side::A ).id )?;
		let b_records = self.part.list( self.tx , self.user( Side::B ).id )?;
		let by_id = |records: &[ Value ]| -> HashMap<String , Value> {
			records.iter().map( |record| ( id_of( record ) , record.clone() ) ).collect()
		};
		let ( a_by_id , b_by_id ) = ( by_id( &a_records ) , by_id( &b_records ) );
		let prefix = format!( "{}{}|" , link_prefix( self.mirror.id ) , self.part.name );
		let links = self.tx.entries_from::<Link>( MIRROR_LINKS , prefix.as_bytes() )?;
		let mut linked: HashSet<String> = HashSet::new();
		for ( key , mut link ) in links {
			linked.insert( link.a.clone() );
			linked.insert( link.b.clone() );
			let ( a_now , b_now ) = ( a_by_id.get( &link.a ) , b_by_id.get( &link.b ) );
			let kept = self.pair( &mut link , a_now , b_now )?;
			if kept {
				self.tx.put( MIRROR_LINKS , key , &link )?;
			} else {
				self.tx.delete( MIRROR_LINKS , key )?;
			}
		}
		self.copy_new( Side::A , &a_records , &b_records , &linked )?;
		if self.mirror.two_way {
			self.copy_new( Side::B , &b_records , &a_records , &linked )?;
		}
		Ok( () )
	}

	/// Settles one link. Answers whether it stays.
	fn pair( &mut self , link: &mut Link , a: Option<&Value> , b: Option<&Value> ) -> Result<bool> {
		let ( original , copy ) = ( link.origin , link.origin.other() );
		let ( orig_rec , copy_rec ) = if original == Side::A { ( a , b ) } else { ( b , a ) };
		let Some( orig_rec ) = orig_rec else {
			// The original is gone: its copy goes too.
			if copy_rec.is_some() {
				self.part.delete( self.tx , self.env , link.id( copy ) )?;
				self.counts.deleted += 1;
			}
			return Ok( false );
		};
		let Some( copy_rec ) = copy_rec else {
			// The copy is gone.
			if self.mirror.two_way {
				self.part.delete( self.tx , self.env , link.id( original ) )?;
				self.counts.deleted += 1;
				return Ok( false );
			}
			link.dropped = true;
			return Ok( true );
		};
		if link.dropped {
			return Ok( true );
		}
		// A rename counts as a change although the hash leaves the name out.
		let orig_changed = hash_of( self.part , orig_rec ) != link.hash( original )
			|| name_of( orig_rec ) != link.name( original );
		let copy_changed =
			hash_of( self.part , copy_rec ) != link.hash( copy ) || name_of( copy_rec ) != link.name( copy );
		let direction = match ( orig_changed , copy_changed && self.mirror.two_way ) {
			( false , false ) => return Ok( true ),
			( true , false ) => ( original , copy ),
			( false , true ) => ( copy , original ),
			( true , true ) => {
				self.counts.conflicts += 1;
				let ( o , c ) = ( updated_at( orig_rec ) , updated_at( copy_rec ) );
				if c.is_some() && o.is_some() && c > o {
					( copy , original )
				} else {
					( original , copy )
				}
			}
		};
		let ( from , to ) = direction;
		let ( from_rec , to_id ) = if from == Side::A {
			( a , link.id( Side::B ).to_string() )
		} else {
			( b , link.id( Side::A ).to_string() )
		};
		let Some( from_rec ) = from_rec else { return Ok( true ) };
		let renamed = ( name_of( from_rec ) != link.name( from ) ).then( || name_of( from_rec ).to_string() );
		self.part.update( self.tx , self.env , &to_id , from_rec , renamed.as_deref() )?;
		let now_from = hash_of( self.part , from_rec );
		let to_rec = self.part.get( self.tx , &to_id )?;
		let to_hash = to_rec.as_ref().map( |record| hash_of( self.part , record ) ).unwrap_or_default();
		let to_name = to_rec.as_ref().map( |record| name_of( record ).to_string() ).unwrap_or_default();
		link.set( from , now_from , name_of( from_rec ).to_string() );
		link.set( to , to_hash , to_name );
		self.counts.updated += 1;
		Ok( true )
	}

	/// Copies the records `from` made that nothing links yet.
	fn copy_new(
		&mut self,
		from: Side,
		mine: &[ Value ],
		theirs: &[ Value ],
		linked: &HashSet<String>,
	) -> Result<()> {
		let to = from.other();
		let to_user = self.user( to ).clone();
		let who = self.user( from ).display_name.clone();
		let ( limit , in_bytes , before_extension ) = self.part.limits();
		let mut taken: HashSet<String> =
			theirs.iter().map( |record| same_name( name_of( record ) ) ).collect();
		for record in mine {
			let id = id_of( record );
			let arrived = self.arrived.contains( &( self.part.name.to_string() , id.clone() ) );
			let deleted = record.get( "deleted_at" ).is_some_and( |at| !at.is_null() );
			if linked.contains( &id ) || arrived || deleted {
				continue;
			}
			let mut name = name_of( record ).trim().to_string();
			if taken.contains( &same_name( &name ) ) {
				if self.on_clash == OnNameClash::Skip {
					self.counts.skipped += 1;
					continue;
				}
				// `merge` is `suffix` here (AUTH-72).
				name = suffixed( &name , &who , &taken , limit , in_bytes , before_extension );
			}
			let Some( copy_id ) = self.part.create( self.tx , self.env , &to_user , record , &name )?
			else {
				self.counts.skipped += 1;
				continue;
			};
			taken.insert( same_name( &name ) );
			let copy_rec = self.part.get( self.tx , &copy_id )?;
			let copy_hash =
				copy_rec.as_ref().map( |found| hash_of( self.part , found ) ).unwrap_or_default();
			let mut link = Link {
				mirror_id: self.mirror.id,
				part: self.part.name.to_string(),
				origin: from,
				..Link::default()
			};
			link.set( from , hash_of( self.part , record ) , name_of( record ).to_string() );
			link.set( to , copy_hash , name );
			if from == Side::A {
				link.a = id.clone();
				link.b = copy_id;
			} else {
				link.b = id.clone();
				link.a = copy_id;
			}
			self.tx.put( MIRROR_LINKS , link_key( self.mirror.id , self.part.name , &id ) , &link )?;
			self.counts.copied += 1;
		}
		Ok( () )
	}
}
