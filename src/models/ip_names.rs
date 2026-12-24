//! What the owner calls an address or a range (LOG-19). The names are kept in
//! the database and added as the log is read, so renaming an address renames
//! its past.

use serde::{ Deserialize , Serialize };

use crate::db::{ IP_NAMES , Tx };
use crate::errors::{ Result , invalid_field };
use crate::logs::{ IpNames , clean_name , normalize_target };
use crate::time::Time;

/// One name, keyed by its target in canonical form.
#[derive( Debug , Clone , Default , PartialEq , Serialize , Deserialize )]
#[serde( default )]
pub struct IpName {
	pub target: String,
	pub name: String,
	#[serde( deserialize_with = "crate::time::never" )]
	pub created_at: Option<Time>,
}

fn bad_target() -> crate::errors::Refusal {
	invalid_field( "target" , "bad_ip_target" )
}

/// Names an address or a range, or renames it. Answers the row as stored: the
/// target may not be spelled the way it was typed.
pub fn set( tx: &Tx , target: &str , name: &str ) -> Result<IpName> {
	let target = normalize_target( target ).map_err( |_| bad_target() )?;
	let name = clean_name( name ).map_err( |_| invalid_field( "name" , "bad_ip_name" ) )?;
	let created_at = match tx.get::<IpName>( IP_NAMES , target.as_str() )? {
		Some( before ) => before.created_at,
		None => Some( Time::now() ),
	};
	let row = IpName { target , name , created_at };
	tx.put( IP_NAMES , row.target.as_str() , &row )?;
	Ok( row )
}

/// Takes a name away. Answers the target as stored.
pub fn remove( tx: &Tx , target: &str ) -> Result<String> {
	let target = normalize_target( target ).map_err( |_| bad_target() )?;
	tx.delete( IP_NAMES , target.as_str() )?;
	Ok( target )
}

/// Every name, by what it is called.
pub fn list( tx: &Tx ) -> Result<Vec<IpName>> {
	let mut rows = tx.list::<IpName>( IP_NAMES )?;
	rows.sort_by_cached_key( |row| ( row.name.to_lowercase() , row.target.clone() ) );
	Ok( rows )
}

/// The names ready to look addresses up while a log is read.
pub fn names( tx: &Tx ) -> Result<IpNames> {
	let rows: Vec<( String , String )> =
		tx.list::<IpName>( IP_NAMES )?.into_iter().map( |row| ( row.target , row.name ) ).collect();
	Ok( IpNames::new( &rows ) )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::credentials::test_support::store;

	#[test]
	fn a_target_is_stored_in_canonical_form() {
		let ( _dir , store ) = store();
		let row = store.write( |tx| set( tx , "::ffff:10.0.0.5" , "Desk" ) ).unwrap();
		assert_eq!( row.target , "10.0.0.5" );
		let range = store.write( |tx| set( tx , "10.1.2.3/24" , "Floor" ) ).unwrap();
		assert_eq!( range.target , "10.1.2.0/24" );
	}

	#[test]
	fn naming_again_renames_and_keeps_the_first_time() {
		let ( _dir , store ) = store();
		let first = store.write( |tx| set( tx , "10.0.0.5" , "Desk" ) ).unwrap();
		let again = store.write( |tx| set( tx , "10.0.0.5" , " Office " ) ).unwrap();
		assert_eq!( again.name , "Office" );
		assert_eq!( again.created_at , first.created_at );
		assert_eq!( store.read( list ).unwrap().len() , 1 );
	}

	#[test]
	fn bad_input_is_refused_with_the_words_the_page_knows() {
		let ( _dir , store ) = store();
		let refused = |target: &str , name: &str| {
			let err = store.write( |tx| set( tx , target , name ) ).unwrap_err();
			crate::errors::as_refusal( &err ).map( |refusal| refusal.message.clone() )
		};
		assert_eq!( refused( "banana" , "x" ).as_deref() , Some( "bad_ip_target" ) );
		assert_eq!( refused( "10.0.0.5" , "   " ).as_deref() , Some( "bad_ip_name" ) );
		assert_eq!( refused( "10.0.0.5" , &"x".repeat( 81 ) ).as_deref() , Some( "bad_ip_name" ) );
	}

	#[test]
	fn the_list_is_by_name_without_regard_to_case() {
		let ( _dir , store ) = store();
		store.write( |tx| set( tx , "10.0.0.1" , "b office" ) ).unwrap();
		store.write( |tx| set( tx , "10.0.0.2" , "A desk" ) ).unwrap();
		let names: Vec<String> =
			store.read( list ).unwrap().into_iter().map( |row| row.name ).collect();
		assert_eq!( names , [ "A desk" , "b office" ] );
	}

	#[test]
	fn removing_takes_the_name_off_the_lookup() {
		let ( _dir , store ) = store();
		store.write( |tx| set( tx , "10.0.0.0/24" , "Office" ) ).unwrap();
		let lookup = store.read( names ).unwrap();
		assert_eq!( lookup.name_of( "10.0.0.9" ) , Some( "Office" ) );
		assert_eq!( store.write( |tx| remove( tx , "10.0.0.77/24" ) ).unwrap() , "10.0.0.0/24" );
		assert_eq!( store.read( names ).unwrap().name_of( "10.0.0.9" ) , None );
	}
}
