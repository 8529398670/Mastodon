//! Keyboard shortcuts kept per account (UI-41). Only the ones the person
//! changed are stored; an empty binding switches the action's key off.
//!
//! The server does not know the actions: it checks the shape of what it is
//! given, so an app that adds a shortcut needs no change here.

use std::collections::BTreeMap;

use super::User;
use crate::db::{ Tx , USERS };
use crate::errors::{ Result , invalid , not_found };

/// The most shortcuts one account may change.
pub const MAX_SHORTCUTS: usize = 40;

const MODIFIERS: [ &str; 4 ] = [ "Mod" , "Ctrl" , "Alt" , "Shift" ];

fn valid_action( name: &str ) -> bool {
	let mut chars = name.chars();
	chars.next().is_some_and( |c| c.is_ascii_lowercase() )
		&& name.len() <= 32
		&& chars.all( |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' )
}

/// A named key as `KeyboardEvent.key` spells it: `Enter`, `Escape`, `ArrowUp`, `F5`.
fn valid_named_key( name: &str ) -> bool {
	let mut chars = name.chars();
	( 2..=16 ).contains( &name.len() )
		&& chars.next().is_some_and( |c| c.is_ascii_uppercase() )
		&& chars.all( |c| c.is_ascii_alphanumeric() )
}

/// Modifiers, each at most once and in the order `Mod`, `Ctrl`, `Alt`, `Shift`,
/// then one key: a single character or a named key. The frontend writes
/// bindings in exactly this form, so two spellings of the same keys can never
/// both be stored. The empty binding is valid (the key is off).
pub fn valid_binding( binding: &str ) -> bool {
	if binding.is_empty() {
		return true;
	}
	let mut rest = binding;
	let mut next = 0;
	'modifiers: loop {
		for ( index , modifier ) in MODIFIERS.iter().enumerate().skip( next ) {
			// "Shift++" is Shift and the + key: a prefix counts only when
			// something follows it.
			if let Some( after ) = rest.strip_prefix( modifier ).and_then( |r| r.strip_prefix( '+' ) )
				&& !after.is_empty()
			{
				rest = after;
				next = index + 1;
				continue 'modifiers;
			}
		}
		break;
	}
	let mut chars = rest.chars();
	match ( chars.next() , chars.next() ) {
		( Some( only ) , None ) => only > ' ' && only != '\u{7f}',
		_ => valid_named_key( rest ),
	}
}

/// Checks a whole set before it replaces the stored one.
pub fn validate( shortcuts: &BTreeMap<String , String> ) -> Result<()> {
	if shortcuts.len() > MAX_SHORTCUTS {
		return Err( invalid( format!( "at most {MAX_SHORTCUTS} shortcuts" ) ).into() );
	}
	// Two actions may share keys when they never apply together: clashes are
	// the frontend's to catch, it knows where each action applies.
	for ( action , binding ) in shortcuts {
		if !valid_action( action ) {
			return Err( invalid( format!( "unknown shortcut name {action:?}" ) ).into() );
		}
		if !valid_binding( binding ) {
			return Err( invalid( format!( "{action}: not a key the app can use" ) ).into() );
		}
	}
	Ok( () )
}

/// Replaces the account's changed shortcuts. An empty set puts every one back
/// to its default.
pub fn set( tx: &Tx , user_id: u64 , shortcuts: BTreeMap<String , String> ) -> Result<User> {
	validate( &shortcuts )?;
	let user = tx.update::<User>( USERS , user_id , |user| {
		user.shortcuts = shortcuts;
		Ok( () )
	} )?;
	user.ok_or_else( || not_found( "no such user" ).into() )
}

/// Whether the account has changed any (the copy parts, AUTH-58, copy only to
/// an account that has none).
#[cfg( test )]
pub fn has_any( user: &User ) -> bool {
	!user.shortcuts.is_empty()
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::Role;
	use crate::models::credentials::test_support::{ account , store };

	fn map( pairs: &[ ( &str , &str ) ] ) -> BTreeMap<String , String> {
		pairs.iter().map( |( k , v )| ( k.to_string() , v.to_string() ) ).collect()
	}

	#[test]
	fn bindings_are_written_one_way() {
		for good in [
			"",
			"/",
			"?",
			"Enter",
			"Mod+Z",
			"Mod+Shift+Z",
			"Ctrl+Alt+Shift+F5",
			"Shift++",
			"Mod+ArrowUp",
		] {
			assert!( valid_binding( good ) , "{good:?}" );
		}
		for bad in [
			"Shift+Mod+Z",
			"Mod+Mod+Z",
			"Mod+",
			"enter",
			"Ab c",
			" ",
			"Mod+Z+Y",
			"X".repeat( 17 ).as_str(),
		] {
			assert!( !valid_binding( bad ) , "{bad:?}" );
		}
	}

	#[test]
	fn action_names_are_checked() {
		assert!( validate( &map( &[ ( "edit_save" , "Enter" ) , ( "undo" , "" ) ] ) ).is_ok() );
		for bad in [ "Undo" , "1x" , "" , "has space" , &"a".repeat( 33 ) ] {
			assert!( validate( &map( &[ ( bad , "Enter" ) ] ) ).is_err() , "{bad:?}" );
		}
		assert!( validate( &map( &[ ( "a" , "Bad Key" ) ] ) ).is_err() );
	}

	#[test]
	fn at_most_forty_are_kept() {
		let many: BTreeMap<String , String> =
			( 0..41 ).map( |i| ( format!( "a{i}" ) , "x".into() ) ).collect();
		assert!( validate( &many ).is_err() );
		assert!( validate( &many.into_iter().take( 40 ).collect() ).is_ok() );
	}

	#[test]
	fn an_empty_set_goes_back_to_the_defaults() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let user = store.write( |tx| set( tx , ann.id , map( &[ ( "search" , "Mod+K" ) ] ) ) ).unwrap();
		assert!( has_any( &user ) );
		let user = store.write( |tx| set( tx , ann.id , BTreeMap::new() ) ).unwrap();
		assert!( !has_any( &user ) );
		assert!( store.write( |tx| set( tx , 999 , BTreeMap::new() ) ).is_err() );
	}
}
