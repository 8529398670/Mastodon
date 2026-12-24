//! The limiter for guesses: PINs, password names and addresses, two-factor
//! codes (AUTH-54). In memory, per process.
//!
//! An attempt is reserved before the guess is checked and settled after, so
//! guesses made in parallel cannot slip past the limit together.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{ Duration , Instant };

use crate::errors::{ Refusal , code , refuse };

/// Keys remembered at most (AUTH-54).
const MAX_KEYS: usize = 10_000;

/// How an attempt ended.
#[derive( Debug , Clone , Copy , PartialEq , Eq )]
pub enum Outcome {
	/// A wrong guess: counts against the key.
	Failed,
	/// A right guess: forgives earlier misses.
	Passed,
	/// Not a guess after all (the request was refused before it was checked).
	Void,
}

#[derive( Debug )]
struct Entry {
	misses: usize,
	in_flight: usize,
	/// When the misses are forgotten: the lock's end once the limit is reached.
	until: Instant,
}

/// Refuses a key once its misses plus attempts in flight reach `limit`, for
/// `lock` after the last miss.
#[derive( Debug )]
pub struct AttemptGuard {
	limit: usize,
	lock: Duration,
	entries: Mutex<HashMap<String , Entry>>,
}

/// An attempt that has been let in. Settle it; dropped unsettled it is void.
#[derive( Debug )]
pub struct Attempt<'guard> {
	guard: &'guard AttemptGuard,
	key: String,
	settled: bool,
}

impl AttemptGuard {
	pub fn new( limit: usize , lock: Duration ) -> AttemptGuard {
		AttemptGuard { limit , lock , entries: Mutex::default() }
	}

	/// The guard for guessed secrets: 5 misses, 15 minutes.
	pub fn for_guesses() -> AttemptGuard {
		AttemptGuard::new( 5 , Duration::from_secs( 15 * 60 ) )
	}

	/// The same, for addresses: 30 misses, 15 minutes (AUTH-44).
	pub fn for_addresses() -> AttemptGuard {
		AttemptGuard::new( 30 , Duration::from_secs( 15 * 60 ) )
	}

	/// Lets one attempt in, or answers how long to wait.
	pub fn reserve( &self , key: &str ) -> Result<Attempt<'_> , Duration> {
		self.reserve_at( key , Instant::now() )
	}

	fn reserve_at( &self , key: &str , now: Instant ) -> Result<Attempt<'_> , Duration> {
		let mut entries = self.entries.lock().unwrap_or_else( |p| p.into_inner() );
		if entries.len() >= MAX_KEYS && !entries.contains_key( key ) {
			entries.retain( |_ , entry| entry.in_flight > 0 || entry.until > now );
			if entries.len() >= MAX_KEYS {
				// Still full: forget the entry that lets go soonest.
				let oldest = entries
					.iter()
					.filter( |( _ , entry )| entry.in_flight == 0 )
					.min_by_key( |( _ , entry )| entry.until )
					.map( |( key , _ )| key.clone() );
				if let Some( oldest ) = oldest {
					entries.remove( &oldest );
				}
			}
		}
		let entry =
			entries.entry( key.to_string() ).or_insert( Entry { misses: 0 , in_flight: 0 , until: now } );
		if entry.until <= now {
			entry.misses = 0;
		}
		if entry.misses + entry.in_flight >= self.limit {
			let wait = entry.until.saturating_duration_since( now ).max( Duration::from_secs( 1 ) );
			return Err( wait );
		}
		entry.in_flight += 1;
		Ok( Attempt { guard: self , key: key.to_string() , settled: false } )
	}

	fn settle( &self , key: &str , outcome: Outcome , now: Instant ) {
		let mut entries = self.entries.lock().unwrap_or_else( |p| p.into_inner() );
		let Some( entry ) = entries.get_mut( key ) else { return };
		entry.in_flight = entry.in_flight.saturating_sub( 1 );
		match outcome {
			Outcome::Failed => {
				if entry.until <= now {
					entry.misses = 0;
				}
				entry.misses += 1;
				entry.until = now + self.lock;
			}
			Outcome::Passed => {
				entry.misses = 0;
				entry.until = now;
			}
			Outcome::Void => {}
		}
		if entry.misses == 0 && entry.in_flight == 0 {
			entries.remove( key );
		}
	}
}

impl Attempt<'_> {
	pub fn settle( mut self , outcome: Outcome ) {
		self.settled = true;
		self.guard.settle( &self.key , outcome , Instant::now() );
	}
}

impl Drop for Attempt<'_> {
	fn drop( &mut self ) {
		if !self.settled {
			self.guard.settle( &self.key , Outcome::Void , Instant::now() );
		}
	}
}

/// The 429 a locked key answers with `message` (`pin_locked`, `two_factor_locked`).
pub fn locked( message: &str , wait: Duration ) -> Refusal {
	refuse( 429 , message ).code( code::RATE_LIMITED ).retry_after( wait.as_secs().max( 1 ) )
}

#[cfg( test )]
mod tests {
	use super::*;

	fn guard() -> AttemptGuard {
		AttemptGuard::new( 3 , Duration::from_secs( 60 ) )
	}

	#[test]
	fn a_key_is_refused_after_its_misses_reach_the_limit() {
		let guard = guard();
		for _ in 0..3 {
			guard.reserve( "a" ).unwrap().settle( Outcome::Failed );
		}
		assert!( guard.reserve( "a" ).is_err() );
		assert!( guard.reserve( "b" ).is_ok() );
	}

	#[test]
	fn attempts_in_flight_count_so_parallel_guesses_cannot_slip_past() {
		let guard = guard();
		let held: Vec<_> = ( 0..3 ).map( |_| guard.reserve( "a" ).unwrap() ).collect();
		assert!( guard.reserve( "a" ).is_err() );
		drop( held );
		assert!( guard.reserve( "a" ).is_ok() );
	}

	#[test]
	fn a_pass_forgives_earlier_misses() {
		let guard = guard();
		guard.reserve( "a" ).unwrap().settle( Outcome::Failed );
		guard.reserve( "a" ).unwrap().settle( Outcome::Failed );
		guard.reserve( "a" ).unwrap().settle( Outcome::Passed );
		for _ in 0..2 {
			guard.reserve( "a" ).unwrap().settle( Outcome::Failed );
		}
		assert!( guard.reserve( "a" ).is_ok() );
	}

	#[test]
	fn a_void_attempt_costs_nothing() {
		let guard = guard();
		for _ in 0..10 {
			guard.reserve( "a" ).unwrap().settle( Outcome::Void );
		}
		assert!( guard.reserve( "a" ).is_ok() );
	}

	#[test]
	fn the_lock_ends_after_its_time() {
		let guard = guard();
		for _ in 0..3 {
			guard.reserve( "a" ).unwrap().settle( Outcome::Failed );
		}
		let later = Instant::now() + Duration::from_secs( 61 );
		assert!( guard.reserve_at( "a" , later ).is_ok() );
	}

	#[test]
	fn the_wait_is_reported() {
		let guard = guard();
		for _ in 0..3 {
			guard.reserve( "a" ).unwrap().settle( Outcome::Failed );
		}
		let wait = guard.reserve( "a" ).unwrap_err();
		assert!( wait > Duration::from_secs( 50 ) && wait <= Duration::from_secs( 60 ) );
	}
}
