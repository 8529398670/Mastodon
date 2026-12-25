//! Profiles. Someone here has one beside their user record, under a name they
//! choose once. Someone on another server has one because a post or a follow
//! brought them here.

use serde::{ Deserialize , Serialize };

use super::{ Cx , new_id , no_record , unprocessable };
use crate::db::{ SOCIAL_ACCOUNTS , SOCIAL_NAMES , SOCIAL_URIS , SOCIAL_USERS , Tx };
use crate::errors::{ Result , conflict , invalid };
use crate::federation::outbox;
use crate::models::{ User , users };
use crate::time::Time;
use crate::tint;

pub const MAX_NAME: usize = 30;
pub const MAX_DISPLAY_NAME: usize = 30;
pub const MAX_NOTE: usize = 500;
pub const MAX_FIELDS: usize = 4;
const MAX_FIELD: usize = 255;

/// Names that would be mistaken for the server itself.
const RESERVED: &[ &str ] =
	&[ "actor" , "admin" , "administrator" , "instance" , "moderator" , "root" , "server" , "support" , "system" ];

#[derive( Debug , Clone , Default , PartialEq , Serialize , Deserialize )]
#[serde( default )]
pub struct Field {
	pub name: String,
	pub value: String,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Account {
	pub id: u64,
	/// The user it belongs to. 0 for someone on another server.
	pub user_id: u64,
	pub username: String,
	/// The other server. Empty for someone here.
	pub domain: String,
	pub display_name: String,
	/// Plain text from someone here, cleaned HTML from anyone else.
	pub note: String,
	pub fields: Vec<Field>,
	/// Media ids. 0 for none.
	pub avatar: u64,
	pub header: u64,
	/// Follows have to be accepted.
	pub locked: bool,
	pub bot: bool,
	pub discoverable: bool,
	/// Others do not find their posts by searching. Kept this way round so an
	/// account from before it was asked can be found.
	pub hidden_from_search: bool,
	pub created_at: Option<Time>,
	pub last_status_at: Option<Time>,
	pub followers: u64,
	pub following: u64,
	pub statuses: u64,
	/// Statuses shown first on the profile.
	pub pins: Vec<u64>,
	pub default_visibility: super::Visibility,
	pub default_sensitive: bool,
	pub default_language: String,
	/// They asked for the B91 icon on the new post form.
	pub b91_button: bool,
	/// Behind the banner and picture of someone who uploaded none, `#rrggbb`.
	/// Empty for the default gray.
	pub color: String,

	// Someone on another server.
	pub uri: String,
	pub url: String,
	pub inbox: String,
	pub shared_inbox: String,
	pub followers_uri: String,
	pub key_id: String,
	pub public_key: String,
	pub fetched_at: Option<Time>,

	/// Hidden from everyone by an admin.
	pub suspended_at: Option<Time>,
	/// The owner blocked their server.
	pub server_blocked: bool,
	/// Left out of the public timelines by an admin.
	pub silenced_at: Option<Time>,
	/// The user, or the account on the other server, was deleted.
	pub gone: bool,
}

impl Account {
	pub fn is_local( &self ) -> bool {
		self.domain.is_empty()
	}

	pub fn is_shown( &self ) -> bool {
		!self.gone && !self.server_blocked && self.suspended_at.is_none()
	}

	/// Another server speaking for itself, and nobody on it.
	pub fn is_server( &self ) -> bool {
		!self.is_local() && self.username.eq_ignore_ascii_case( self.domain.split( ':' ).next().unwrap_or_default() )
	}

	/// `ann`, or `ann@other.example`.
	pub fn acct( &self ) -> String {
		if self.is_local() {
			self.username.clone()
		} else {
			format!( "{}@{}" , self.username , self.domain )
		}
	}

	pub fn shown_name( &self ) -> &str {
		if self.display_name.is_empty() { &self.username } else { &self.display_name }
	}
}

fn name_key( username: &str , domain: &str ) -> String {
	let username = username.to_lowercase();
	if domain.is_empty() { username } else { format!( "{username}@{}" , domain.to_lowercase() ) }
}

pub fn get( tx: &Tx , id: u64 ) -> Result<Option<Account>> {
	tx.get( SOCIAL_ACCOUNTS , id )
}

pub fn require( tx: &Tx , id: u64 ) -> Result<Account> {
	get( tx , id )?.ok_or_else( || no_record().into() )
}

/// One that may be shown.
pub fn shown( tx: &Tx , id: u64 ) -> Result<Account> {
	get( tx , id )?.filter( Account::is_shown ).ok_or_else( || no_record().into() )
}

pub fn of_user( tx: &Tx , user_id: u64 ) -> Result<Option<Account>> {
	match tx.get::<u64>( SOCIAL_USERS , user_id )? {
		Some( id ) => get( tx , id ),
		None => Ok( None ),
	}
}

pub fn by_name( tx: &Tx , username: &str , domain: &str ) -> Result<Option<Account>> {
	match tx.get::<u64>( SOCIAL_NAMES , name_key( username , domain ) )? {
		Some( id ) => get( tx , id ),
		None => Ok( None ),
	}
}

/// Looks an address up as people write it: `ann`, `@ann`, `ann@here`.
pub fn by_acct( cx: &Cx , acct: &str ) -> Result<Option<Account>> {
	let acct = acct.trim().trim_start_matches( '@' );
	let ( username , domain ) = acct.split_once( '@' ).unwrap_or( ( acct , "" ) );
	let is_here = domain.eq_ignore_ascii_case( &cx.env.domain );
	by_name( cx.tx , username , if is_here { "" } else { domain } )
}

pub fn by_uri( tx: &Tx , uri: &str ) -> Result<Option<Account>> {
	match tx.get::<u64>( SOCIAL_URIS , uri )? {
		Some( id ) => get( tx , id ),
		None => Ok( None ),
	}
}

/// Every profile. Only for jobs and searches.
pub fn list( tx: &Tx ) -> Result<Vec<Account>> {
	tx.list( SOCIAL_ACCOUNTS )
}

pub fn count_local( tx: &Tx ) -> Result<usize> {
	Ok( tx.keys_from( SOCIAL_USERS , b"" )?.len() )
}

pub fn put( tx: &Tx , account: &Account ) -> Result<()> {
	tx.put( SOCIAL_ACCOUNTS , account.id , account )
}

/// Saves one that is new, with the ways to find it.
pub fn put_new( tx: &Tx , account: &Account ) -> Result<()> {
	put( tx , account )?;
	tx.put( SOCIAL_NAMES , name_key( &account.username , &account.domain ) , &account.id )?;
	if account.user_id != 0 {
		tx.put( SOCIAL_USERS , account.user_id , &account.id )?;
	}
	if !account.uri.is_empty() {
		tx.put( SOCIAL_URIS , &account.uri , &account.id )?;
	}
	Ok( () )
}

pub fn update(
	tx: &Tx,
	id: u64,
	change: impl FnOnce( &mut Account ) -> Result<()>,
) -> Result<Account> {
	tx.update::<Account>( SOCIAL_ACCOUNTS , id , change )?.ok_or_else( || no_record().into() )
}

/// A name from what someone is called, for the form to start with.
pub fn suggest( tx: &Tx , display_name: &str ) -> Result<String> {
	let mut name = String::new();
	for c in display_name.trim().to_lowercase().chars() {
		if c.is_ascii_alphanumeric() {
			name.push( c );
		} else if !name.is_empty() && !name.ends_with( '_' ) {
			name.push( '_' );
		}
	}
	name.truncate( MAX_NAME - 4 );
	let name = name.trim_end_matches( '_' );
	let name = if name.is_empty() { "someone" } else { name };
	for number in 1_u32.. {
		let tried = if number == 1 { name.to_string() } else { format!( "{name}{number}" ) };
		if !RESERVED.contains( &tried.as_str() ) && !tx.has( SOCIAL_NAMES , &tried )? {
			return Ok( tried );
		}
	}
	Ok( name.to_string() )
}

/// Gives a user their profile, under a name that is theirs from then on: other
/// people's posts and other servers refer to it, so it never changes hands.
pub fn claim( cx: &Cx , user: &User , name: &str ) -> Result<Account> {
	let name = name.trim().trim_start_matches( '@' ).to_lowercase();
	let fits = !name.is_empty()
		&& name.len() <= MAX_NAME
		&& name.bytes().all( |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' );
	if !fits {
		return Err( invalid( "a name is 1 to 30 letters, digits and underscores" )
			.field( "username" )
			.into() );
	}
	if of_user( cx.tx , user.id )?.is_some() {
		return Err( conflict( "you have a name already, and it cannot be changed" ).into() );
	}
	if RESERVED.contains( &name.as_str() ) || cx.tx.has( SOCIAL_NAMES , &name )? {
		return Err( conflict( "that name is taken" ).field( "username" ).into() );
	}
	let account = Account {
		id: new_id(),
		user_id: user.id,
		username: name,
		display_name: user.display_name.chars().take( MAX_DISPLAY_NAME ).collect(),
		discoverable: true,
		created_at: Some( Time::now() ),
		..Account::default()
	};
	put_new( cx.tx , &account )?;
	Ok( account )
}

/// What someone changes on their own profile. `None` leaves a part as it is.
#[derive( Debug , Default )]
pub struct Changes {
	pub display_name: Option<String>,
	pub note: Option<String>,
	pub fields: Option<Vec<Field>>,
	pub avatar: Option<u64>,
	pub header: Option<u64>,
	pub locked: Option<bool>,
	pub bot: Option<bool>,
	pub discoverable: Option<bool>,
	/// Whether others may find their public posts by searching.
	pub indexable: Option<bool>,
	pub default_visibility: Option<super::Visibility>,
	pub default_sensitive: Option<bool>,
	pub default_language: Option<String>,
	pub b91_button: Option<bool>,
	/// Empty for the default.
	pub color: Option<String>,
}

pub fn change( cx: &Cx , id: u64 , changes: Changes ) -> Result<Account> {
	let too_long =
		|what: &str , most: usize| unprocessable( format!( "Validation failed: {what} is longer than {most} characters" ) );
	let over = |text: &Option<String> , most: usize| {
		text.as_ref().is_some_and( |text| text.trim().chars().count() > most )
	};
	if over( &changes.display_name , MAX_DISPLAY_NAME ) {
		return Err( too_long( "Display name" , MAX_DISPLAY_NAME ).into() );
	}
	if over( &changes.note , MAX_NOTE ) {
		return Err( too_long( "Note" , MAX_NOTE ).into() );
	}
	let color = match changes.color.as_deref().map( str::trim ) {
		None => None,
		Some( "" | tint::DEFAULT_COLOR ) => Some( String::new() ),
		Some( text ) => Some(
			tint::parse( text )
				.ok_or_else( || unprocessable( "Validation failed: a color is written like #3a6ea5" ) )?,
		),
	};
	let fields = match changes.fields {
		Some( fields ) => {
			let fields: Vec<Field> = fields
				.into_iter()
				.map( |field| Field {
					name: field.name.trim().to_string(),
					value: field.value.trim().to_string(),
				} )
				.filter( |field| !field.name.is_empty() || !field.value.is_empty() )
				.collect();
			let long = |text: &str| text.chars().count() > MAX_FIELD;
			if fields.len() > MAX_FIELDS
				|| fields.iter().any( |field| long( &field.name ) || long( &field.value ) )
			{
				return Err( too_long( "A field" , MAX_FIELD ).into() );
			}
			Some( fields )
		}
		None => None,
	};
	let mut dropped = Vec::new();
	let account = update( cx.tx , id , |account| {
		let set = |own: &mut String , new: Option<String>| {
			if let Some( new ) = new {
				*own = new.trim().to_string();
			}
		};
		set( &mut account.display_name , changes.display_name );
		set( &mut account.note , changes.note );
		set( &mut account.default_language , changes.default_language );
		if let Some( fields ) = fields {
			account.fields = fields;
		}
		for ( own , new ) in
			[ ( &mut account.avatar , changes.avatar ) , ( &mut account.header , changes.header ) ]
		{
			if let Some( new ) = new {
				dropped.push( std::mem::replace( own , new ) );
			}
		}
		account.locked = changes.locked.unwrap_or( account.locked );
		account.bot = changes.bot.unwrap_or( account.bot );
		account.discoverable = changes.discoverable.unwrap_or( account.discoverable );
		account.hidden_from_search = changes.indexable.map_or( account.hidden_from_search , |on| !on );
		account.default_visibility = changes.default_visibility.unwrap_or( account.default_visibility );
		account.default_sensitive = changes.default_sensitive.unwrap_or( account.default_sensitive );
		account.b91_button = changes.b91_button.unwrap_or( account.b91_button );
		if let Some( color ) = color {
			account.color = color;
		}
		Ok( () )
	} )?;
	for media in dropped {
		super::media::detach( cx.tx , media )?;
	}
	outbox::profile_changed( cx , &account )?;
	Ok( account )
}

/// The user is being deleted: nobody sees them from here on. The `social` job
/// takes their posts away after.
pub fn user_deleted( tx: &Tx , user_id: u64 ) -> Result<()> {
	if let Some( account ) = of_user( tx , user_id )? {
		update( tx , account.id , |account| {
			account.gone = true;
			Ok( () )
		} )?;
	}
	Ok( () )
}

/// Profiles whose user is gone, here or on their own server.
pub fn orphans( tx: &Tx ) -> Result<Vec<Account>> {
	let mut found = Vec::new();
	for account in list( tx )? {
		let is_gone = if account.is_local() {
			account.user_id != 0 && users::get( tx , account.user_id )?.is_none()
		} else {
			account.gone && !account.uri.is_empty()
		};
		if is_gone {
			found.push( account );
		}
	}
	Ok( found )
}

/// The last of a deleted account: its pictures go, and it is nobody's. The
/// name stays taken, since other servers may remember who had it.
pub fn bury( tx: &Tx , id: u64 ) -> Result<()> {
	let mut account = require( tx , id )?;
	for picture in [ account.avatar , account.header ] {
		if picture != 0 {
			super::media::detach( tx , picture )?;
		}
	}
	if account.is_local() {
		tx.delete( SOCIAL_USERS , account.user_id )?;
		super::import::forget( tx , account.id )?;
	} else {
		tx.delete( SOCIAL_URIS , &account.uri )?;
		tx.delete( SOCIAL_URIS , &account.key_id )?;
		account.uri.clear();
	}
	account.user_id = 0;
	account.gone = true;
	( account.avatar , account.header ) = ( 0 , 0 );
	account.display_name.clear();
	account.note.clear();
	account.fields.clear();
	put( tx , &account )
}

#[cfg( test )]
mod tests {
	use super::super::entities::Render;
	use super::super::test_support::Town;
	use super::super::visibility::Viewer;
	use super::*;
	use crate::models::Role;
	use crate::models::credentials::test_support::account;

	#[test]
	fn a_name_is_claimed_once_and_for_good() {
		let town = Town::new();
		let ann = account( &town.store , "Ann" , Role::User );
		let bob = account( &town.store , "Bob" , Role::User );
		let claim = |user: &User , name: &str| town.write( |cx| claim( cx , user , name ) );
		for bad in [ "" , "a b" , "é" , "a@b" , "admin" , "a.b" , &"a".repeat( 31 ) ] {
			assert!( claim( &ann , bad ).is_err() , "{bad}" );
		}
		assert_eq!( claim( &ann , "@Ann_1" ).unwrap().username , "ann_1" );
		assert!( claim( &ann , "other" ).is_err() );
		assert!( claim( &bob , "ANN_1" ).is_err() );
		let found = town.read( |cx| {
			Ok( [ by_acct( cx , "@ann_1@here.example" )? , by_acct( cx , "ANN_1" )? , by_acct( cx , "ann_1@x.example" )? ]
				.map( |found| found.is_some() ) )
		} );
		assert_eq!( found , [ true , true , false ] );
	}

	#[test]
	fn a_color_is_checked_and_shown_until_there_is_a_picture() {
		let town = Town::new();
		let ann = town.person( "ann" );
		let set = |color: &str| {
			let changes = Changes { color: Some( color.into() ) , ..Changes::default() };
			town.write( |cx| change( cx , ann.id , changes ) )
		};
		let shown = |account: &Account| {
			town.read( |cx| Render::new( cx , Viewer::Account( ann.id ) )?.account( account ) )
		};
		let blue = set( "#3A6EA5" ).unwrap();
		let json = shown( &blue );
		assert!( json[ "header" ].as_str().unwrap().ends_with( "/img/header-3a6ea5.png" ) );
		assert!( json[ "avatar" ].as_str().unwrap().ends_with( "/img/avatar-3a6ea5.png" ) );
		assert!( set( "blue" ).is_err() );
		for plain in [ tint::DEFAULT_COLOR , "" ] {
			let gray = set( plain ).unwrap();
			assert_eq!( gray.color , "" );
			assert!( shown( &gray )[ "header" ].as_str().unwrap().contains( "/img/header.png" ) );
		}
	}

	#[test]
	fn a_suggested_name_can_be_claimed() {
		let town = Town::new();
		for name in [ "Zoë  O'Neil" , "日本" , "admin" , "x" ] {
			let user = account( &town.store , name , Role::User );
			let again = account( &town.store , &format!( "{name} " ) , Role::User );
			for user in [ user , again ] {
				let name = town.read( |cx| suggest( cx.tx , &user.display_name ) );
				town.write( |cx| claim( cx , &user , &name ) ).unwrap();
			}
		}
	}
}
