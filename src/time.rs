//! Stored and sent times: RFC 3339 text in UTC (DATA-9).

use std::fmt;

use jiff::Timestamp;
use serde::{ Deserialize , Deserializer , Serialize , Serializer };

/// A moment. The zero time of the data model ("never", DATA-10) reads as
/// [`Time::ZERO`]; a field where that can appear uses [`never`].
#[derive( Clone , Copy , PartialEq , Eq , PartialOrd , Ord , Hash )]
pub struct Time( Timestamp );

impl Time {
	/// `0001-01-01T00:00:00Z`.
	pub const ZERO: Time = Time( Timestamp::constant( -62_135_596_800 , 0 ) );

	pub fn now() -> Time {
		Time( Timestamp::now() )
	}

	#[cfg( test )]
	pub fn from_unix( seconds: i64 ) -> Time {
		Time( Timestamp::from_second( seconds ).unwrap_or( Timestamp::UNIX_EPOCH ) )
	}

	pub fn unix( self ) -> i64 {
		self.0.as_second()
	}

	pub fn unix_millis( self ) -> i64 {
		self.0.as_millisecond()
	}

	pub fn parse( text: &str ) -> Option<Time> {
		text.parse().ok().map( Time )
	}

	/// This moment moved by `seconds`, held inside the range a time can have.
	pub fn plus_seconds( self , seconds: i64 ) -> Time {
		let moved = self.0.as_second().saturating_add( seconds );
		let held = moved.clamp( Time::ZERO.unix() , 253_402_207_200 );
		Time( Timestamp::new( held , self.0.subsec_nanosecond().max( 0 ) ).unwrap_or( self.0 ) )
	}

	pub fn plus_minutes( self , minutes: i64 ) -> Time {
		self.plus_seconds( minutes.saturating_mul( 60 ) )
	}

	pub fn plus_days( self , days: i64 ) -> Time {
		self.plus_seconds( days.saturating_mul( 86_400 ) )
	}

	/// Seconds from `earlier` to this moment.
	pub fn seconds_since( self , earlier: Time ) -> i64 {
		self.unix() - earlier.unix()
	}

	pub fn is_past( self ) -> bool {
		self < Time::now()
	}

	/// The UTC day, `2026-01-31`.
	pub fn date( self ) -> String {
		self.0.strftime( "%Y-%m-%d" ).to_string()
	}

	/// The UTC stamp file names carry, `20260131-235959`.
	pub fn stamp( self ) -> String {
		self.0.strftime( "%Y%m%d-%H%M%S" ).to_string()
	}

	pub fn timestamp( self ) -> Timestamp {
		self.0
	}
}

impl From<Timestamp> for Time {
	fn from( at: Timestamp ) -> Time {
		Time( at )
	}
}

impl fmt::Display for Time {
	fn fmt( &self , f: &mut fmt::Formatter<'_> ) -> fmt::Result {
		self.0.fmt( f )
	}
}

impl fmt::Debug for Time {
	fn fmt( &self , f: &mut fmt::Formatter<'_> ) -> fmt::Result {
		self.0.fmt( f )
	}
}

impl Serialize for Time {
	fn serialize<S: Serializer>( &self , serializer: S ) -> Result<S::Ok , S::Error> {
		serializer.collect_str( &self.0 )
	}
}

impl<'de> Deserialize<'de> for Time {
	fn deserialize<D: Deserializer<'de>>( deserializer: D ) -> Result<Time , D::Error> {
		let text = String::deserialize( deserializer )?;
		Time::parse( &text ).ok_or_else( || serde::de::Error::custom( "not an RFC 3339 time" ) )
	}
}

/// Reads "no time" from absent, `null` or the zero time (DATA-10):
/// `#[serde(default, deserialize_with = "crate::time::never")]`.
pub fn never<'de , D: Deserializer<'de>>( deserializer: D ) -> Result<Option<Time> , D::Error> {
	Ok( Option::<Time>::deserialize( deserializer )?.filter( |at| *at > Time::ZERO ) )
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn reads_both_spellings_of_utc() {
		let z = Time::parse( "2026-01-31T23:59:59.123456789Z" ).unwrap();
		let offset = Time::parse( "2026-01-31T23:59:59.123456789+00:00" ).unwrap();
		assert_eq!( z , offset );
		assert_eq!( z.date() , "2026-01-31" );
		assert_eq!( z.stamp() , "20260131-235959" );
		assert_eq!( serde_json::to_string( &z ).unwrap() , "\"2026-01-31T23:59:59.123456789Z\"" );
	}

	#[test]
	fn zero_time_is_never() {
		#[derive( Deserialize )]
		struct Row {
			#[serde( default , deserialize_with = "never" )]
			at: Option<Time>,
		}
		for raw in [ "{}" , r#"{"at":null}"# , r#"{"at":"0001-01-01T00:00:00Z"}"# ] {
			assert_eq!( serde_json::from_str::<Row>( raw ).unwrap().at , None );
		}
		assert_eq!( Time::ZERO.to_string() , "0001-01-01T00:00:00Z" );
	}

	#[test]
	fn adding_never_overflows() {
		let far = Time::now().plus_days( i64::MAX );
		assert!( far > Time::now() );
		assert_eq!( Time::from_unix( 100 ).plus_minutes( 2 ).unix() , 220 );
	}
}
