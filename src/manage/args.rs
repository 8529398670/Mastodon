//! Reading the flags of a `manage` command, once for every command (CLI-6).
//! A flag is `--name value`, `--name=value`, or either with one dash; a switch
//! takes no value, or `=true`/`=false`. A flag a command does not know is
//! refused, and so is a word that is not a flag.

use std::collections::HashMap;

use anyhow::{ Result , bail };

use super::backend::LinkAsk;

/// Whether a flag takes a value.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Kind {
	Value,
	Switch,
}

#[derive( Debug , Clone , Copy )]
pub struct Flag {
	pub name: &'static str,
	pub kind: Kind,
}

/// A flag that takes a value.
pub const fn value( name: &'static str ) -> Flag {
	Flag { name , kind: Kind::Value }
}

/// A flag that is on when it is there.
pub const fn switch( name: &'static str ) -> Flag {
	Flag { name , kind: Kind::Switch }
}

/// What a command line said.
#[derive( Debug , Default )]
pub struct Flags {
	values: HashMap<&'static str , String>,
	switches: HashMap<&'static str , bool>,
}

/// Reads `args` against the flags `command` knows.
pub fn parse( command: &str , args: &[ String ] , known: &[ Flag ] ) -> Result<Flags> {
	let mut flags = Flags::default();
	let mut index = 0;
	while index < args.len() {
		let arg = &args[ index ];
		index += 1;
		let Some( spelled ) = flag_name( arg ) else {
			bail!( "{command} takes no argument `{arg}`: flags look like --name value" );
		};
		let ( name , inline ) = match spelled.split_once( '=' ) {
			Some( ( name , value ) ) => ( name , Some( value ) ),
			None => ( spelled , None ),
		};
		let Some( flag ) = known.iter().find( |flag| flag.name == name ) else {
			bail!( "unknown option `{arg}` for {command}{}" , list( known ) );
		};
		match flag.kind {
			Kind::Value => {
				let value = match inline {
					Some( value ) => value.to_string(),
					None => {
						let Some( next ) = args.get( index ) else {
							bail!( "option `{arg}` needs a value" );
						};
						index += 1;
						next.clone()
					}
				};
				flags.values.insert( flag.name , value );
			}
			Kind::Switch => {
				let on = match inline {
					None => true,
					Some( word ) => parse_bool( word ).ok_or_else( || {
						anyhow::anyhow!( "option `{arg}` must be true or false, not `{word}`" )
					} )?,
				};
				flags.switches.insert( flag.name , on );
			}
		}
	}
	Ok( flags )
}

/// `--name` or `-name` without its dashes. A bare `-`, `--` or a word with no
/// dash is not a flag.
fn flag_name( arg: &str ) -> Option<&str> {
	let name = arg.strip_prefix( "--" ).or_else( || arg.strip_prefix( '-' ) )?;
	( !name.is_empty() && !name.starts_with( '-' ) && !name.starts_with( '=' ) ).then_some( name )
}

fn list( known: &[ Flag ] ) -> String {
	if known.is_empty() {
		return " (it takes no options)".into();
	}
	let names: Vec<String> = known.iter().map( |flag| format!( "--{}" , flag.name ) ).collect();
	format!( " (options: {})" , names.join( ", " ) )
}

/// The words Go's flag package takes for a boolean.
fn parse_bool( word: &str ) -> Option<bool> {
	match word {
		"1" | "t" | "T" | "TRUE" | "true" | "True" => Some( true ),
		"0" | "f" | "F" | "FALSE" | "false" | "False" => Some( false ),
		_ => None,
	}
}

impl Flags {
	pub fn text( &self , name: &str ) -> Option<&str> {
		self.values.get( name ).map( String::as_str )
	}

	/// The value, or the refusal that names the flag.
	pub fn required( &self , name: &str ) -> Result<&str> {
		match self.text( name ) {
			Some( value ) if !value.trim().is_empty() => Ok( value ),
			_ => bail!( "--{name} is required" ),
		}
	}

	pub fn is_on( &self , name: &str ) -> bool {
		self.switches.get( name ).copied().unwrap_or( false )
	}

	/// A whole number, when the flag is there.
	pub fn number( &self , name: &str ) -> Result<Option<i64>> {
		let Some( text ) = self.text( name ) else { return Ok( None ) };
		match text.trim().parse::<i64>() {
			Ok( number ) => Ok( Some( number ) ),
			Err( _ ) => bail!( "--{name} must be a whole number, not `{text}`" ),
		}
	}

	/// An account id: a positive whole number.
	pub fn user_id( &self ) -> Result<u64> {
		let Some( text ) = self.text( "user-id" ) else {
			bail!( "--user-id is required (see: {} list-users)" , self.prefix() );
		};
		match text.trim().parse::<u64>() {
			Ok( id ) if id > 0 => Ok( id ),
			_ => bail!( "--user-id must be a positive whole number, not `{text}`" ),
		}
	}

	/// How a command is named in a hint.
	fn prefix( &self ) -> String {
		format!( "{} manage" , crate::config::slug() )
	}
}

/// `--uses` and `--expires` as typed, for the commands that make a login link
/// (AUTH-15): `5` or `unlimited`; `30m`, `12h`, `7d` or `never`.
pub fn link( flags: &Flags ) -> Result<LinkAsk> {
	let max_uses = flags.text( "uses" ).map( uses ).transpose()?;
	let expires_in_minutes = flags.text( "expires" ).map( expires ).transpose()?;
	Ok( LinkAsk { max_uses , expires_in_minutes } )
}

const MAX_USES: i64 = 1000;
const MAX_MINUTES: i64 = 365 * 24 * 60;

fn uses( text: &str ) -> Result<i64> {
	let word = text.trim().to_lowercase();
	if word == "unlimited" {
		return Ok( 0 );
	}
	match word.parse::<i64>() {
		Ok( count ) if ( 1..=MAX_USES ).contains( &count ) => Ok( count ),
		_ => bail!( "--uses must be a number from 1 to {MAX_USES}, or unlimited, not `{text}`" ),
	}
}

fn expires( text: &str ) -> Result<i64> {
	let word = text.trim().to_lowercase();
	if word == "never" {
		return Ok( 0 );
	}
	let bad = || {
		anyhow::anyhow!(
			"--expires must be a length like 30m, 12h or 7d (at most 365d), or never, not `{text}`"
		)
	};
	let split = word.len().saturating_sub( 1 );
	let ( digits , unit ) = word.split_at_checked( split ).ok_or_else( bad )?;
	let count: i64 = digits.parse().map_err( |_| bad() )?;
	let minutes = match unit {
		"m" => count,
		"h" => count.saturating_mul( 60 ),
		"d" => count.saturating_mul( 24 * 60 ),
		_ => return Err( bad() ),
	};
	if ( 1..=MAX_MINUTES ).contains( &minutes ) { Ok( minutes ) } else { Err( bad() ) }
}

#[cfg( test )]
mod tests {
	use super::*;

	fn words( text: &str ) -> Vec<String> {
		text.split_whitespace().map( str::to_string ).collect()
	}

	const KNOWN: [ Flag; 3 ] = [ value( "user-id" ) , value( "name" ) , switch( "yes" ) ];

	#[test]
	fn a_flag_is_spelled_with_one_dash_or_two_and_a_space_or_an_equals_sign() {
		for line in [ "--name=Ann" , "-name=Ann" , "--name Ann" , "-name Ann" ] {
			let flags = parse( "x" , &words( line ) , &KNOWN ).unwrap();
			assert_eq!( flags.text( "name" ) , Some( "Ann" ) , "{line}" );
		}
	}

	#[test]
	fn a_value_may_start_with_a_dash() {
		let flags = parse( "x" , &words( "--name -1" ) , &KNOWN ).unwrap();
		assert_eq!( flags.text( "name" ) , Some( "-1" ) );
	}

	#[test]
	fn a_switch_takes_no_value_or_an_equals_sign() {
		assert!( parse( "x" , &words( "--yes" ) , &KNOWN ).unwrap().is_on( "yes" ) );
		assert!( parse( "x" , &words( "-yes=true" ) , &KNOWN ).unwrap().is_on( "yes" ) );
		assert!( !parse( "x" , &words( "--yes=false" ) , &KNOWN ).unwrap().is_on( "yes" ) );
		assert!( !parse( "x" , &words( "--name a" ) , &KNOWN ).unwrap().is_on( "yes" ) );
		assert!( parse( "x" , &words( "--yes=maybe" ) , &KNOWN ).is_err() );
	}

	#[test]
	fn a_switch_does_not_swallow_the_next_word() {
		let flags = parse( "x" , &words( "--yes --name a" ) , &KNOWN ).unwrap();
		assert!( flags.is_on( "yes" ) );
		assert_eq!( flags.text( "name" ) , Some( "a" ) );
	}

	#[test]
	fn an_unknown_flag_is_refused_and_the_known_ones_named() {
		let err = parse( "delete-user" , &words( "--bogus 1" ) , &KNOWN ).unwrap_err().to_string();
		assert!( err.contains( "unknown option `--bogus` for delete-user" ) , "{err}" );
		assert!( err.contains( "--user-id, --name, --yes" ) , "{err}" );
		assert!( parse( "x" , &words( "-bogus=1" ) , &KNOWN ).is_err() );
	}

	#[test]
	fn a_word_that_is_not_a_flag_is_refused() {
		assert!( parse( "x" , &words( "stray" ) , &KNOWN ).is_err() );
		assert!( parse( "x" , &words( "--name a stray" ) , &KNOWN ).is_err() );
		assert!( parse( "x" , &words( "-" ) , &KNOWN ).is_err() );
		assert!( parse( "x" , &words( "--" ) , &KNOWN ).is_err() );
	}

	#[test]
	fn a_flag_without_its_value_is_refused() {
		let err = parse( "x" , &words( "--name" ) , &KNOWN ).unwrap_err().to_string();
		assert!( err.contains( "needs a value" ) , "{err}" );
	}

	#[test]
	fn the_last_spelling_wins() {
		let flags = parse( "x" , &words( "--name a --name b" ) , &KNOWN ).unwrap();
		assert_eq!( flags.text( "name" ) , Some( "b" ) );
	}

	#[test]
	fn an_account_id_is_a_positive_number() {
		let id = |line: &str| parse( "x" , &words( line ) , &KNOWN ).unwrap().user_id();
		assert_eq!( id( "--user-id 7" ).unwrap() , 7 );
		assert!( id( "--user-id 0" ).is_err() );
		assert!( id( "--user-id -3" ).is_err() );
		assert!( id( "--user-id abc" ).is_err() );
		assert!( id( "--name a" ).unwrap_err().to_string().contains( "--user-id is required" ) );
	}

	#[test]
	fn required_refuses_a_blank_value() {
		let flags = parse( "x" , &words( "--name" ) , &[ switch( "name" ) ] ).unwrap();
		assert!( flags.required( "name" ).is_err() );
		let flags = parse( "x" , &[ "--name".into() , "  ".into() ] , &KNOWN ).unwrap();
		assert!( flags.required( "name" ).is_err() );
	}

	#[test]
	fn uses_is_a_count_or_unlimited() {
		assert_eq!( uses( "5" ).unwrap() , 5 );
		assert_eq!( uses( "1000" ).unwrap() , 1000 );
		assert_eq!( uses( "Unlimited" ).unwrap() , 0 );
		for bad in [ "0" , "1001" , "-1" , "many" , "" ] {
			assert!( uses( bad ).is_err() , "{bad}" );
		}
	}

	#[test]
	fn expires_is_a_length_or_never() {
		assert_eq!( expires( "30m" ).unwrap() , 30 );
		assert_eq!( expires( "12h" ).unwrap() , 720 );
		assert_eq!( expires( "7d" ).unwrap() , 7 * 1440 );
		assert_eq!( expires( "365d" ).unwrap() , MAX_MINUTES );
		assert_eq!( expires( "never" ).unwrap() , 0 );
		for bad in [ "366d" , "0m" , "30" , "m" , "" , "-5m" , "1.5h" , "5x" , "8760h1" ] {
			assert!( expires( bad ).is_err() , "{bad}" );
		}
	}

	#[test]
	fn the_link_flags_are_optional() {
		let known = [ value( "uses" ) , value( "expires" ) ];
		let none = link( &parse( "x" , &[] , &known ).unwrap() ).unwrap();
		assert_eq!( none , LinkAsk::default() );
		let both = link( &parse( "x" , &words( "--uses unlimited --expires 7d" ) , &known ).unwrap() );
		assert_eq!( both.unwrap() , LinkAsk { max_uses: Some( 0 ) , expires_in_minutes: Some( 10080 ) } );
	}
}
