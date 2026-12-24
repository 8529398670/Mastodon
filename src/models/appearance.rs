//! Themes: the app's defaults an admin edits, and each person's own list
//! (UI-36 to UI-40, PORTAL-11).
//!
//! The server checks the shape only. It does not know the built-in themes and
//! does not judge contrast: an unreadable color is the person's own choice and
//! the screen warns them.

use std::collections::BTreeMap;

use macros::schema;
use serde_json::Value;

use super::owner::{ self , Act };
use super::{ By , User };
use crate::db::{ META , Tx , USERS };
use crate::errors::{ Result , invalid , not_found };

/// The most themes in one list.
pub const MAX_THEMES: usize = 40;
const MAX_NAME_CHARS: usize = 60;
/// Far above any real count of built-in themes.
pub const MAX_BUILTINS: i32 = 1000;
/// The `builtins` of a list that has seen none yet, so the browser adds every
/// built-in theme to it. Only [`set_user_theme_as`] saves it; a caller cannot
/// send it (PORTAL-11).
pub const BUILTINS_NONE: i32 = -1;

const DEFAULTS_KEY: &str = "theme_defaults";
const DEFAULTS_BUILTINS_KEY: &str = "theme_defaults_builtins";

/// The worked-out colors an override may replace, by name (`Theme.colors()` in
/// `theme.js`), and for each button variant its fill, label and outline.
const OVERRIDE_FIELDS: &[ &str ] = &[
	"text",
	"accent",
	"accentFg",
	"accentText",
	"second",
	"secondFg",
	"secondText",
	"link",
	"navLink",
	"background",
	"surface",
	"nested",
	"chrome",
	"bar",
	"barText",
	"info",
	"infoBorder",
	"border",
	"rowOdd",
	"rowEven",
];
const BUTTON_VARIANTS: &[ &str ] =
	&[ "Secondary" , "Success" , "Danger" , "Warning" , "Info" , "Light" , "Dark" ];

/// How a theme's buttons look; a choice left out is the default.
#[schema( name = "ThemeButton" )]
pub struct ThemeButton {
	#[field( omit , one_of = [ "square" , "soft" , "rounded" , "pill" ] )]
	pub shape: Option<String>,
	#[field( omit , one_of = [ "normal" , "medium" , "bold" ] )]
	pub weight: Option<String>,
	#[field( omit , one_of = [ "flat" , "raised" , "glossy" ] )]
	pub depth: Option<String>,
	#[field( omit , one_of = [ "normal" , "upper" ] )]
	pub case: Option<String>,
}

/// One mode's colors, kept on a theme while the other mode is in use.
#[schema( name = "ThemeColors" )]
pub struct ThemeColors {
	/// The main color: what you can press.
	pub accent: String,
	/// Says where you are: active nav item, headings, info.
	pub second: String,
	/// The page. Left out: the mode's own.
	#[field( omit )]
	pub background: Option<String>,
	/// Cards. Left out: the mode's own.
	#[field( omit )]
	pub surface: Option<String>,
	/// Worked-out colors replaced by name. Leaving one out puts the readable
	/// color back.
	#[field( omit )]
	pub overrides: BTreeMap<String , String>,
}

/// A color scheme on the Appearance screen. Colors are #rrggbb. Anything not
/// given is worked out by static/js/theme.js at readable contrast.
#[schema( name = "Theme" )]
pub struct Theme {
	/// Lower-case letters, digits, - and _, up to 32.
	pub id: String,
	/// 1 to 60 characters.
	pub name: String,
	#[field( one_of = [ "light" , "dark" ] )]
	pub mode: String,
	/// The main color: what you can press.
	pub accent: String,
	/// Says where you are: active nav item, headings, info.
	pub second: String,
	/// The page. Left out: the mode's own.
	#[field( omit )]
	pub background: Option<String>,
	/// Cards. Left out: the mode's own.
	#[field( omit )]
	pub surface: Option<String>,
	/// Worked-out colors replaced by name. Leaving one out puts the readable
	/// color back.
	#[field( omit )]
	pub overrides: BTreeMap<String , String>,
	/// How the theme's buttons look.
	#[field( omit )]
	pub button: Option<ThemeButton>,
	/// A dark theme's colors for light mode, kept while it is dark.
	#[field( omit )]
	pub light: Option<ThemeColors>,
	/// A light theme's colors for dark mode, kept while it is light.
	#[field( omit )]
	pub dark: Option<ThemeColors>,
}

fn valid_id( id: &str ) -> bool {
	( 1..=32 ).contains( &id.len() )
		&& id
			.bytes()
			.all( |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' )
}

fn is_color( text: &str ) -> bool {
	text.len() == 7
		&& text.starts_with( '#' )
		&& text[ 1.. ].bytes().all( |b| b.is_ascii_digit() || ( b'a'..=b'f' ).contains( &b ) )
}

fn override_name_ok( name: &str ) -> bool {
	OVERRIDE_FIELDS.contains( &name )
		|| BUTTON_VARIANTS.iter().any( |variant| {
			name == format!( "btn{variant}" )
				|| name == format!( "btn{variant}Fg" )
				|| name == format!( "btn{variant}Text" )
		} )
}

fn clean_colors(
	where_: &str,
	accent: &mut String,
	second: &mut String,
	background: &mut Option<String>,
	surface: &mut Option<String>,
	overrides: &mut BTreeMap<String , String>,
) -> Result<()> {
	for ( name , color ) in [ ( "accent" , &mut *accent ) , ( "second" , &mut *second ) ] {
		*color = color.to_lowercase();
		if !is_color( color ) {
			return Err( invalid( format!( "{where_}: {name} is not a #rrggbb color" ) ).into() );
		}
	}
	for ( name , color ) in [ ( "background" , background ) , ( "surface" , surface ) ] {
		if let Some( text ) = color {
			*text = text.to_lowercase();
			if text.is_empty() {
				*color = None;
			} else if !is_color( text ) {
				return Err( invalid( format!( "{where_}: {name} is not a #rrggbb color" ) ).into() );
			}
		}
	}
	let mut cleaned = BTreeMap::new();
	for ( field , color ) in overrides.iter() {
		let color = color.to_lowercase();
		if !override_name_ok( field ) {
			return Err( invalid( format!( "{where_}: no color called {field:?}" ) ).into() );
		}
		if !is_color( &color ) {
			return Err( invalid( format!( "{where_}: {field} is not a #rrggbb color" ) ).into() );
		}
		cleaned.insert( field.clone() , color );
	}
	*overrides = cleaned;
	Ok( () )
}

fn clean_button( id: &str , button: Option<ThemeButton> ) -> Result<Option<ThemeButton>> {
	let Some( mut button ) = button else { return Ok( None ) };
	let choices: [ ( &str , &mut Option<String> , &[ &str ] ); 4 ] = [
		( "shape" , &mut button.shape , &[ "square" , "soft" , "rounded" , "pill" ] ),
		( "weight" , &mut button.weight , &[ "normal" , "medium" , "bold" ] ),
		( "depth" , &mut button.depth , &[ "flat" , "raised" , "glossy" ] ),
		( "case" , &mut button.case , &[ "normal" , "upper" ] ),
	];
	for ( name , value , allowed ) in choices {
		if let Some( text ) = value {
			*text = text.trim().to_lowercase();
			if text.is_empty() {
				*value = None;
			} else if !allowed.contains( &text.as_str() ) {
				return Err( invalid( format!(
					"theme {id}: button {name} {text:?} is not one of the choices"
				) )
				.into() );
			}
		}
	}
	let empty = button.shape.is_none()
		&& button.weight.is_none()
		&& button.depth.is_none()
		&& button.case.is_none();
	Ok( ( !empty ).then_some( button ) )
}

/// Checks a whole list before it replaces a stored one, and answers it tidied:
/// names trimmed, colors in lower case.
pub fn clean_themes( themes: Vec<Theme> ) -> Result<Vec<Theme>> {
	if themes.is_empty() {
		return Err( invalid( "at least one theme" ).into() );
	}
	if themes.len() > MAX_THEMES {
		return Err( invalid( format!( "at most {MAX_THEMES} themes" ) ).into() );
	}
	let mut seen = Vec::new();
	let mut cleaned = Vec::with_capacity( themes.len() );
	for mut theme in themes {
		if !valid_id( &theme.id ) {
			return Err( invalid( format!(
				"theme id {:?}: letters, digits, - and _, up to 32",
				theme.id
			) )
			.into() );
		}
		if seen.contains( &theme.id ) {
			return Err( invalid( format!( "theme id {:?} used twice" , theme.id ) ).into() );
		}
		seen.push( theme.id.clone() );
		theme.name = theme.name.trim().to_string();
		if theme.name.is_empty() || theme.name.chars().count() > MAX_NAME_CHARS {
			return Err( invalid( format!(
				"theme {}: a name of 1 to {MAX_NAME_CHARS} characters",
				theme.id
			) )
			.into() );
		}
		if theme.mode != "light" && theme.mode != "dark" {
			return Err( invalid( format!( "theme {}: mode is light or dark" , theme.id ) ).into() );
		}
		let place = format!( "theme {}" , theme.id );
		clean_colors(
			&place,
			&mut theme.accent,
			&mut theme.second,
			&mut theme.background,
			&mut theme.surface,
			&mut theme.overrides,
		)?;
		// Only the mode not in use is kept; one for the mode in use means nothing.
		if theme.mode == "light" {
			theme.light = None;
		} else {
			theme.dark = None;
		}
		for ( mode , kept ) in [ ( "light" , &mut theme.light ) , ( "dark" , &mut theme.dark ) ] {
			if let Some( colors ) = kept {
				clean_colors(
					&format!( "{place} {mode}" ),
					&mut colors.accent,
					&mut colors.second,
					&mut colors.background,
					&mut colors.surface,
					&mut colors.overrides,
				)?;
			}
		}
		theme.button = clean_button( &theme.id , theme.button.take() )?;
		cleaned.push( theme );
	}
	Ok( cleaned )
}

fn check_builtins( builtins: i32 ) -> Result<()> {
	if !( 0..=MAX_BUILTINS ).contains( &builtins ) {
		return Err( invalid( format!( "builtins is 0 to {MAX_BUILTINS}" ) ).into() );
	}
	Ok( () )
}

fn to_values( themes: &[ Theme ] ) -> Result<Vec<Value>> {
	themes.iter().map( |theme| Ok( serde_json::to_value( theme )? ) ).collect()
}

fn from_values( values: &[ Value ] ) -> Result<Vec<Theme>> {
	values.iter().map( |value| Ok( serde_json::from_value( value.clone() )? ) ).collect()
}

/// The admin's list and which built-in themes it has seen; `None` when none was
/// saved and the built-in themes apply.
pub fn defaults( tx: &Tx ) -> Result<( Option<Vec<Theme>> , i32 )> {
	let themes = tx.get::<Vec<Theme>>( META , DEFAULTS_KEY )?;
	let builtins = tx.get::<i32>( META , DEFAULTS_BUILTINS_KEY )?.unwrap_or( 0 );
	Ok( ( themes , builtins ) )
}

/// Replaces the admin's list; `None` goes back to the built-in themes.
pub fn set_defaults( tx: &Tx , themes: Option<Vec<Theme>> , builtins: i32 ) -> Result<()> {
	let Some( themes ) = themes else {
		tx.delete( META , DEFAULTS_KEY )?;
		tx.delete( META , DEFAULTS_BUILTINS_KEY )?;
		return Ok( () );
	};
	let themes = clean_themes( themes )?;
	check_builtins( builtins )?;
	tx.put( META , DEFAULTS_KEY , &themes )?;
	tx.put( META , DEFAULTS_BUILTINS_KEY , &builtins )?;
	Ok( () )
}

/// Whether the account has a list of its own rather than following the
/// defaults.
pub fn has_own_list( user: &User ) -> bool {
	!user.themes.is_empty()
}

/// Replaces someone's own list, which built-in themes it has seen, and their
/// pick. `None` goes back to following the defaults.
pub fn set_user_themes(
	tx: &Tx,
	user_id: u64,
	themes: Option<Vec<Theme>>,
	builtins: i32,
	theme_id: &str,
) -> Result<User> {
	if !theme_id.is_empty() && !valid_id( theme_id ) {
		return Err( invalid( "not a theme id" ).into() );
	}
	let ( values , builtins ) = match themes {
		Some( themes ) => {
			check_builtins( builtins )?;
			( to_values( &clean_themes( themes )? )? , builtins )
		}
		None => ( Vec::new() , 0 ),
	};
	let user = tx.update::<User>( USERS , user_id , |user| {
		user.themes = values;
		user.themes_builtins = builtins;
		user.theme_id = theme_id.to_string();
		Ok( () )
	} )?;
	user.ok_or_else( || not_found( "no such user" ).into() )
}

/// Changes only which theme someone uses. The id is not checked against their
/// list: a list that follows the defaults can change under it, and the browser
/// falls back to the first theme for an id it cannot find.
pub fn set_user_theme_id( tx: &Tx , user_id: u64 , theme_id: &str ) -> Result<User> {
	if !theme_id.is_empty() && !valid_id( theme_id ) {
		return Err( invalid( "not a theme id" ).into() );
	}
	let user = tx.update::<User>( USERS , user_id , |user| {
		user.theme_id = theme_id.to_string();
		Ok( () )
	} )?;
	user.ok_or_else( || not_found( "no such user" ).into() )
}

/// An admin putting one theme on someone's account and making it their pick
/// (PORTAL-11). It starts from the list they see today (their own, else the
/// defaults, else none), replaces the theme with the same id or adds it at the
/// end, and saves that as their own list. The built-ins are not known here, so
/// for an account that followed them the saved list is the one theme with
/// `builtins` -1 and the browser adds every built-in. Answers the theme id.
pub fn set_user_theme_as( tx: &Tx , by: &By , user_id: u64 , theme: Theme ) -> Result<String> {
	let theme = clean_themes( vec![ theme ] )?.remove( 0 );
	let user = owner::guard_id( tx , by , user_id , Act::Other )?;
	let ( mut list , mut builtins ) = if has_own_list( &user ) {
		( from_values( &user.themes )? , user.themes_builtins )
	} else {
		let ( themes , builtins ) = defaults( tx )?;
		( themes.unwrap_or_default() , builtins )
	};
	if list.is_empty() {
		builtins = BUILTINS_NONE;
	}
	match list.iter_mut().find( |each| each.id == theme.id ) {
		Some( existing ) => *existing = theme_copy( &theme )?,
		None => {
			if list.len() >= MAX_THEMES {
				return Err( invalid( format!(
					"the account already has {MAX_THEMES} themes, the most it can have"
				) )
				.into() );
			}
			list.push( theme_copy( &theme )? );
		}
	}
	let values = to_values( &list )?;
	tx.update::<User>( USERS , user_id , |user| {
		user.themes = values;
		user.themes_builtins = builtins;
		user.theme_id = theme.id.clone();
		Ok( () )
	} )?;
	Ok( theme.id )
}

fn theme_copy( theme: &Theme ) -> Result<Theme> {
	Ok( serde_json::from_value( serde_json::to_value( theme )? )? )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::models::Role;
	use crate::models::credentials::test_support::{ account , by , store };

	fn theme( id: &str ) -> Theme {
		Theme {
			id: id.into(),
			name: format!( " {id} " ),
			mode: "light".into(),
			accent: "#1F5FD6".into(),
			second: "#0b7a75".into(),
			background: None,
			surface: Some( "".into() ),
			overrides: BTreeMap::new(),
			button: None,
			light: None,
			dark: None,
		}
	}

	fn message( err: crate::errors::Error ) -> String {
		crate::errors::as_refusal( &err ).unwrap().message.clone()
	}

	#[test]
	fn a_list_is_tidied() {
		let mut dark = theme( "a" );
		dark.mode = "dark".into();
		dark.dark = Some( ThemeColors {
			accent: "#000000".into(),
			second: "#000000".into(),
			background: None,
			surface: None,
			overrides: BTreeMap::new(),
		} );
		dark.overrides.insert( "text".into() , "#ABCDEF".into() );
		dark.overrides.insert( "btnDangerFg".into() , "#112233".into() );
		dark.button = Some( ThemeButton {
			shape: Some( " Pill ".into() ),
			weight: Some( "".into() ),
			depth: None,
			case: None,
		} );
		let cleaned = clean_themes( vec![ dark ] ).unwrap().remove( 0 );
		assert_eq!( cleaned.name , "a" );
		assert_eq!( cleaned.accent , "#1f5fd6" );
		assert_eq!( cleaned.surface , None );
		assert!( cleaned.dark.is_none() , "the colors of the mode in use mean nothing" );
		assert_eq!( cleaned.overrides[ "text" ] , "#abcdef" );
		let button = cleaned.button.unwrap();
		assert_eq!( ( button.shape.as_deref() , button.weight ) , ( Some( "pill" ) , None ) );
	}

	#[test]
	fn a_bad_list_is_refused_with_the_reason() {
		assert_eq!( message( clean_themes( vec![] ).unwrap_err() ) , "at least one theme" );
		let too_many: Vec<Theme> = ( 0..41 ).map( |i| theme( &format!( "t{i}" ) ) ).collect();
		assert_eq!( message( clean_themes( too_many ).unwrap_err() ) , "at most 40 themes" );
		assert!( message( clean_themes( vec![ theme( "A" ) ] ).unwrap_err() ).contains( "letters, digits" ) );
		assert!(
			message( clean_themes( vec![ theme( "a" ) , theme( "a" ) ] ).unwrap_err() ).contains( "used twice" )
		);
		let mut bad = theme( "a" );
		bad.mode = "dim".into();
		assert!( message( clean_themes( vec![ bad ] ).unwrap_err() ).contains( "light or dark" ) );
		let mut bad = theme( "a" );
		bad.accent = "blue".into();
		assert!( message( clean_themes( vec![ bad ] ).unwrap_err() ).contains( "not a #rrggbb color" ) );
		let mut bad = theme( "a" );
		bad.overrides.insert( "sparkle".into() , "#000000".into() );
		assert!( message( clean_themes( vec![ bad ] ).unwrap_err() ).contains( "no color called" ) );
		let mut bad = theme( "a" );
		bad.name = "x".repeat( 61 );
		assert!( clean_themes( vec![ bad ] ).is_err() );
	}

	#[test]
	fn defaults_are_kept_and_can_be_cleared() {
		let ( _folder , store ) = store();
		assert_eq!( store.read( defaults ).unwrap().0.map( |t| t.len() ) , None );
		store.write( |tx| set_defaults( tx , Some( vec![ theme( "a" ) ] ) , 4 ) ).unwrap();
		let ( themes , builtins ) = store.read( defaults ).unwrap();
		assert_eq!( ( themes.unwrap().len() , builtins ) , ( 1 , 4 ) );
		assert!( store.write( |tx| set_defaults( tx , Some( vec![ theme( "a" ) ] ) , 1001 ) ).is_err() );
		store.write( |tx| set_defaults( tx , None , 0 ) ).unwrap();
		assert!( store.read( defaults ).unwrap().0.is_none() );
	}

	#[test]
	fn a_person_with_no_list_follows_the_defaults_until_they_save_one() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		assert!( !has_own_list( &ann ) );
		let saved = store
			.write( |tx| set_user_themes( tx , ann.id , Some( vec![ theme( "mine" ) ] ) , 3 , "mine" ) )
			.unwrap();
		assert!( has_own_list( &saved ) );
		assert_eq!( ( saved.themes_builtins , saved.theme_id.as_str() ) , ( 3 , "mine" ) );
		let back = store.write( |tx| set_user_themes( tx , ann.id , None , 9 , "" ) ).unwrap();
		assert!( !has_own_list( &back ) );
		assert_eq!( back.themes_builtins , 0 );
		assert!( store.write( |tx| set_user_theme_id( tx , ann.id , "Bad Id" ) ).is_err() );
	}

	#[test]
	fn a_callers_builtins_cannot_be_the_sentinel() {
		let ( _folder , store ) = store();
		let ann = account( &store , "Ann" , Role::User );
		let err = store
			.write( |tx| set_user_themes( tx , ann.id , Some( vec![ theme( "a" ) ] ) , BUILTINS_NONE , "" ) )
			.unwrap_err();
		assert_eq!( message( err ) , "builtins is 0 to 1000" );
	}

	#[test]
	fn an_admin_puts_a_theme_on_an_account_that_followed_the_built_ins() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let ann = account( &store , "Ann" , Role::User );
		let id =
			store.write( |tx| set_user_theme_as( tx , &by( &admin ) , ann.id , theme( "shared" ) ) ).unwrap();
		assert_eq!( id , "shared" );
		let stored = store.read( |tx| crate::models::users::require( tx , ann.id ) ).unwrap();
		assert_eq!( ( stored.themes.len() , stored.themes_builtins ) , ( 1 , BUILTINS_NONE ) );
		assert_eq!( stored.theme_id , "shared" );
	}

	#[test]
	fn the_theme_replaces_one_with_the_same_id_or_is_added_at_the_end() {
		let ( _folder , store ) = store();
		let admin = account( &store , "Adam" , Role::Admin );
		let ann = account( &store , "Ann" , Role::User );
		store.write( |tx| set_defaults( tx , Some( vec![ theme( "a" ) , theme( "b" ) ] ) , 5 ) ).unwrap();
		let mut changed = theme( "a" );
		changed.name = "Renamed".into();
		store.write( |tx| set_user_theme_as( tx , &by( &admin ) , ann.id , changed ) ).unwrap();
		store.write( |tx| set_user_theme_as( tx , &by( &admin ) , ann.id , theme( "c" ) ) ).unwrap();
		let stored = store.read( |tx| crate::models::users::require( tx , ann.id ) ).unwrap();
		let ids: Vec<&str> = stored.themes.iter().map( |t| t[ "id" ].as_str().unwrap() ).collect();
		assert_eq!( ids , vec![ "a" , "b" , "c" ] );
		assert_eq!( stored.themes[ 0 ][ "name" ] , "Renamed" );
		assert_eq!( stored.themes_builtins , 5 );
	}

	#[test]
	fn a_full_list_takes_no_more_and_the_ladder_holds() {
		let ( _folder , store ) = store();
		let owner = account( &store , "Olive" , Role::Admin );
		crate::models::credentials::test_support::make_owner( &store , &owner );
		let admin = account( &store , "Adam" , Role::Admin );
		let ann = account( &store , "Ann" , Role::User );
		let full: Vec<Theme> = ( 0..40 ).map( |i| theme( &format!( "t{i}" ) ) ).collect();
		store.write( |tx| set_user_themes( tx , ann.id , Some( full ) , 1 , "" ) ).unwrap();
		let err = store
			.write( |tx| set_user_theme_as( tx , &by( &admin ) , ann.id , theme( "extra" ) ) )
			.unwrap_err();
		assert!( message( err ).contains( "the most it can have" ) );
		let err =
			store.write( |tx| set_user_theme_as( tx , &by( &admin ) , owner.id , theme( "x" ) ) ).unwrap_err();
		assert_eq!(
			crate::errors::as_refusal( &err ).and_then( |r| r.sent_code() ),
			Some( "owner_protected" )
		);
	}
}
