//! What the project is called, and which build this is. The scaffolder fills in
//! the placeholders; no other Rust file names the project.

use std::sync::LazyLock;

/// The name people see.
pub const NAME: &str = "Mastodon";

/// The name machines see: the app directory, the binary, the image.
pub const SLUG: &str = "mastodon";

/// Which build is running (OPS-11).
#[derive( Debug , Clone , PartialEq , Eq )]
pub struct Build {
	/// When it was built, as `2026.10.23-1412`, or `dev`.
	pub version: String,
	pub commit: String,
	pub date: String,
	/// The skill this app was made with, and the skill's commit. Empty if
	/// unknown.
	pub skill: String,
	pub skill_commit: String,
}

/// A portable binary has these compiled in. The image and a checkout keep them
/// in a file named `build-info` beside the binary, so that a new build time
/// alone never means compiling again. Neither is read from the environment.
pub fn build() -> &'static Build {
	static BUILD: LazyLock<Build> = LazyLock::new( || match option_env!( "BUILD_VERSION" ) {
		Some( version ) if !version.is_empty() => Build::from( &|name| match name {
			"version" => Some( version ),
			"commit" => option_env!( "BUILD_COMMIT" ),
			"date" => option_env!( "BUILD_DATE" ),
			"skill" => option_env!( "BUILD_SKILL" ),
			"skill_commit" => option_env!( "BUILD_SKILL_COMMIT" ),
			_ => None,
		} ),
		_ => {
			let file = std::env::current_exe().map( |exe| exe.with_file_name( "build-info" ) );
			let text = file.and_then( std::fs::read_to_string ).unwrap_or_default();
			Build::parse( &text )
		}
	} );
	&BUILD
}

impl Build {
	/// `name=value` lines.
	fn parse( text: &str ) -> Build {
		Build::from( &|name| {
			text.lines()
				.filter_map( |line| line.split_once( '=' ) )
				.find( |( key , _ )| *key == name )
				.map( |( _ , value )| value )
		} )
	}

	/// A value goes into a header and a log line, so one with anything but
	/// letters, digits and `.-_:` in it counts as missing.
	fn from<'a>( stamped: &dyn Fn( &str ) -> Option<&'a str> ) -> Build {
		let value = |name: &str , otherwise: &str| {
			let plain = |c: char| c.is_ascii_alphanumeric() || ".-_:".contains( c );
			let text = stamped( name ).map( str::trim ).unwrap_or_default();
			let usable = !text.is_empty() && text.chars().all( plain );
			if usable { text } else { otherwise }.to_string()
		};
		Build {
			version: value( "version" , "dev" ),
			commit: value( "commit" , "unknown" ),
			date: value( "date" , "unknown" ),
			skill: value( "skill" , "" ),
			skill_commit: value( "skill_commit" , "" ),
		}
	}
}

/// What `server version` prints (CLI-3).
pub fn version_line() -> String {
	let Build { version , commit , date , .. } = build();
	let ( name , system ) = ( crate::config::name() , std::env::consts::OS );
	let machine = std::env::consts::ARCH;
	format!( "{name} {version} (commit {commit}, built {date}, {system}/{machine}, Rust)" )
}

#[cfg( test )]
mod tests {
	use super::Build;

	#[test]
	fn a_build_is_read_from_its_lines() {
		let build = Build::parse( "version=2026.10.23-1412\ncommit=abc1234\nskill=\r\ndate=a b\n" );
		assert_eq!( build.version , "2026.10.23-1412" );
		assert_eq!( build.commit , "abc1234" );
		assert_eq!( ( build.skill.as_str() , build.skill_commit.as_str() ) , ( "" , "" ) );
		assert_eq!( build.date , "unknown" , "a value that is not plain counts as missing" );
		assert_eq!( Build::parse( "" ).version , "dev" );
	}
}
