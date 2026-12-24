//! Lists of followed accounts, each with a timeline of its own.

use serde::{ Deserialize , Serialize };

use super::{ Cx , new_id , no_record , timelines , unprocessable };
use crate::db::{ ACCOUNT_LISTS , LIST_ACCOUNTS , LIST_STATUSES , LISTS , Tx , pair };
use crate::errors::Result;

/// Which replies a list shows.
#[derive( Debug , Clone , Copy , PartialEq , Eq , Default , Serialize , Deserialize )]
#[serde( rename_all = "snake_case" )]
pub enum Replies {
	/// To anyone they follow.
	Followed,
	/// To someone on the list.
	#[default]
	List,
	None,
}

impl Replies {
	pub fn parse( text: &str ) -> Option<Replies> {
		match text {
			"followed" => Some( Replies::Followed ),
			"list" => Some( Replies::List ),
			"none" => Some( Replies::None ),
			_ => None,
		}
	}
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct List {
	pub id: u64,
	pub account_id: u64,
	pub title: String,
	pub replies_policy: Replies,
	/// Its posts are left out of the home timeline.
	pub exclusive: bool,
}

const MOST: usize = 100;

pub fn get( tx: &Tx , owner: u64 , id: u64 ) -> Result<List> {
	tx.get( LISTS , pair( owner , id ) )?.ok_or_else( || no_record().into() )
}

pub fn of( tx: &Tx , owner: u64 ) -> Result<Vec<List>> {
	Ok( tx.entries_from::<List>( LISTS , &owner.to_be_bytes() )?.into_iter().map( |( _ , list )| list ).collect() )
}

/// The lists, of anyone, that an account is on.
pub fn holding( tx: &Tx , account: u64 ) -> Result<Vec<List>> {
	let mut found = Vec::new();
	for ( key , owner ) in tx.entries_from::<u64>( ACCOUNT_LISTS , &account.to_be_bytes() )? {
		found.extend( tx.get::<List>( LISTS , pair( owner , super::graph::second( &key ) ) )? );
	}
	Ok( found )
}

fn clean_title( title: &str ) -> Result<String> {
	let title = title.trim();
	if title.is_empty() || title.chars().count() > 100 {
		return Err( unprocessable( "Validation failed: Title can't be blank or over 100 characters" ).into() );
	}
	Ok( title.to_string() )
}

pub fn save( tx: &Tx , list: &mut List ) -> Result<()> {
	list.title = clean_title( &list.title )?;
	if list.id == 0 {
		if of( tx , list.account_id )?.len() >= MOST {
			return Err( unprocessable( "Validation failed: there are too many lists" ).into() );
		}
		list.id = new_id();
	}
	tx.put( LISTS , pair( list.account_id , list.id ) , list )
}

pub fn delete( tx: &Tx , owner: u64 , id: u64 ) -> Result<()> {
	get( tx , owner , id )?;
	for member in members( tx , id )? {
		tx.delete( ACCOUNT_LISTS , pair( member , id ) )?;
	}
	for bucket in [ LIST_ACCOUNTS , LIST_STATUSES ] {
		for key in tx.keys_from( bucket , &id.to_be_bytes() )? {
			tx.delete( bucket , key )?;
		}
	}
	tx.delete( LISTS , pair( owner , id ) )?;
	Ok( () )
}

pub fn members( tx: &Tx , id: u64 ) -> Result<Vec<u64>> {
	Ok( tx
		.keys_from( LIST_ACCOUNTS , &id.to_be_bytes() )?
		.iter()
		.map( |key| super::graph::second( key ) )
		.collect() )
}

pub fn has_member( tx: &Tx , id: u64 , account: u64 ) -> Result<bool> {
	tx.has( LIST_ACCOUNTS , pair( id , account ) )
}

pub fn add( cx: &Cx , owner: u64 , id: u64 , accounts: &[ u64 ] ) -> Result<()> {
	get( cx.tx , owner , id )?;
	for account in accounts {
		if *account != owner && !super::graph::follows( cx.tx , owner , *account )? {
			return Err( super::no_record().into() );
		}
		if has_member( cx.tx , id , *account )? {
			return Err( unprocessable( "Validation failed: Account has already been taken" ).into() );
		}
		cx.tx.put( LIST_ACCOUNTS , pair( id , *account ) , &0_u64 )?;
		cx.tx.put( ACCOUNT_LISTS , pair( *account , id ) , &owner )?;
		timelines::merge_into_list( cx , id , *account )?;
	}
	Ok( () )
}

pub fn remove( tx: &Tx , owner: u64 , id: u64 , accounts: &[ u64 ] ) -> Result<()> {
	get( tx , owner , id )?;
	for account in accounts {
		tx.delete( LIST_ACCOUNTS , pair( id , *account ) )?;
		tx.delete( ACCOUNT_LISTS , pair( *account , id ) )?;
		timelines::clear_from_list( tx , id , *account )?;
	}
	Ok( () )
}

/// Takes someone off all of one person's lists: they no longer follow them.
pub fn forget_account( tx: &Tx , owner: u64 , account: u64 ) -> Result<()> {
	for list in holding( tx , account )? {
		if list.account_id == owner {
			remove( tx , owner , list.id , &[ account ] )?;
		}
	}
	Ok( () )
}
