//! Counters and a histogram kept in memory, and their text form (MON-3,
//! MON-4). They restart from zero with the process. Nothing is labelled by
//! path: a path has as many values as anyone cares to request, and a scraper
//! keeps a series for each forever.

use std::fmt::Write;
use std::sync::atomic::{ AtomicI64 , AtomicU64 , Ordering };
use std::time::Instant;

use crate::time::Time;

/// `Content-Type` of the answer.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// The methods with a label of their own; any other is `OTHER`.
const METHODS: [ &str; 7 ] = [ "GET" , "HEAD" , "POST" , "PUT" , "PATCH" , "DELETE" , "OPTIONS" ];
const CLASSES: [ &str; 5 ] = [ "1xx" , "2xx" , "3xx" , "4xx" , "5xx" ];
const BUCKETS: [ ( f64 , &str ); 11 ] = [
	( 0.005 , "0.005" ),
	( 0.01 , "0.01" ),
	( 0.025 , "0.025" ),
	( 0.05 , "0.05" ),
	( 0.1 , "0.1" ),
	( 0.25 , "0.25" ),
	( 0.5 , "0.5" ),
	( 1.0 , "1" ),
	( 2.5 , "2.5" ),
	( 5.0 , "5" ),
	( 10.0 , "10" ),
];

/// When a job last succeeded or failed, for the two job gauges.
pub struct JobTimes<'a> {
	pub name: &'a str,
	pub last_success: Option<Time>,
	pub last_failure: Option<Time>,
}

pub struct Metrics {
	started: Instant,
	/// `[method][status class]`, the last method being `OTHER`.
	requests: [ [ AtomicU64; 5 ]; METHODS.len() + 1 ],
	/// Observations per bucket (not cumulative), then the overflow.
	buckets: [ AtomicU64; BUCKETS.len() + 1 ],
	sum_nanos: AtomicU64,
	in_flight: AtomicI64,
}

impl Default for Metrics {
	fn default() -> Metrics {
		Metrics::new()
	}
}

/// A request in progress. The gauge goes down when this is dropped, or at
/// once through [`InFlight::leave`] for an event stream, which stays open
/// for as long as someone watches.
pub struct InFlight<'a> {
	metrics: &'a Metrics,
	counted: bool,
}

impl InFlight<'_> {
	pub fn leave( &mut self ) {
		if std::mem::take( &mut self.counted ) {
			self.metrics.in_flight.fetch_sub( 1 , Ordering::Relaxed );
		}
	}
}

impl Drop for InFlight<'_> {
	fn drop( &mut self ) {
		self.leave();
	}
}

impl Metrics {
	pub fn new() -> Metrics {
		Metrics {
			started: Instant::now(),
			requests: Default::default(),
			buckets: Default::default(),
			sum_nanos: AtomicU64::new( 0 ),
			in_flight: AtomicI64::new( 0 ),
		}
	}

	/// A request has arrived.
	pub fn begin( &self ) -> InFlight<'_> {
		self.in_flight.fetch_add( 1 , Ordering::Relaxed );
		InFlight { metrics: self , counted: true }
	}

	/// A request has been answered. `seconds` is `None` for an event stream,
	/// which is counted but left out of the duration histogram.
	pub fn finish( &self , method: &str , status: u16 , seconds: Option<f64> ) {
		let row = METHODS.iter().position( |known| *known == method ).unwrap_or( METHODS.len() );
		let class = ( usize::from( status ) / 100 ).clamp( 1 , 5 ) - 1;
		self.requests[ row ][ class ].fetch_add( 1 , Ordering::Relaxed );
		let Some( seconds ) = seconds else { return };
		let seconds = seconds.max( 0.0 );
		let bucket =
			BUCKETS.iter().position( |( upper , _ )| seconds <= *upper ).unwrap_or( BUCKETS.len() );
		self.buckets[ bucket ].fetch_add( 1 , Ordering::Relaxed );
		self.sum_nanos.fetch_add( ( seconds * 1e9 ) as u64 , Ordering::Relaxed );
	}

	/// The text of `GET /metrics`. `logs_dropped` is the log's count of
	/// entries lost; `jobs` has one row per job.
	pub fn render( &self , logs_dropped: u64 , jobs: &[ JobTimes ] ) -> String {
		let mut out = String::new();

		family( &mut out , "app_http_requests_total" , "counter" , "HTTP requests answered." );
		for ( row , counts ) in self.requests.iter().enumerate() {
			let method = METHODS.get( row ).copied().unwrap_or( "OTHER" );
			for ( class , count ) in counts.iter().enumerate() {
				let count = count.load( Ordering::Relaxed );
				if count > 0 {
					let _ = writeln!(
						out,
						"app_http_requests_total{{method=\"{method}\",status_class=\"{}\"}} {count}",
						CLASSES[ class ]
					);
				}
			}
		}

		family(
			&mut out,
			"app_http_request_duration_seconds",
			"histogram",
			"Time to answer a request, event streams left out.",
		);
		let mut cumulative = 0;
		for ( index , ( _ , label ) ) in BUCKETS.iter().enumerate() {
			cumulative += self.buckets[ index ].load( Ordering::Relaxed );
			let _ = writeln!(
				out,
				"app_http_request_duration_seconds_bucket{{le=\"{label}\"}} {cumulative}"
			);
		}
		cumulative += self.buckets[ BUCKETS.len() ].load( Ordering::Relaxed );
		let _ =
			writeln!( out , "app_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {cumulative}" );
		let sum = self.sum_nanos.load( Ordering::Relaxed ) as f64 / 1e9;
		let _ = writeln!( out , "app_http_request_duration_seconds_sum {sum}" );
		let _ = writeln!( out , "app_http_request_duration_seconds_count {cumulative}" );

		family( &mut out , "app_http_requests_in_flight" , "gauge" , "Requests being answered now." );
		let _ = writeln!(
			out,
			"app_http_requests_in_flight {}",
			self.in_flight.load( Ordering::Relaxed ).max( 0 )
		);

		family( &mut out , "app_uptime_seconds" , "gauge" , "Seconds since the process started." );
		let _ = writeln!( out , "app_uptime_seconds {}" , self.started.elapsed().as_secs() );

		family(
			&mut out,
			"app_logs_dropped_total",
			"counter",
			"Activity log entries dropped because the writer fell behind.",
		);
		let _ = writeln!( out , "app_logs_dropped_total {logs_dropped}" );

		family(
			&mut out,
			"app_job_last_success_timestamp_seconds",
			"gauge",
			"When a job last succeeded, in Unix seconds.",
		);
		for job in jobs {
			if let Some( at ) = job.last_success {
				let _ = writeln!(
					out,
					"app_job_last_success_timestamp_seconds{{job=\"{}\"}} {}",
					escape( job.name ),
					at.unix()
				);
			}
		}
		family(
			&mut out,
			"app_job_last_failure_timestamp_seconds",
			"gauge",
			"When a job last failed, in Unix seconds.",
		);
		for job in jobs {
			if let Some( at ) = job.last_failure {
				let _ = writeln!(
					out,
					"app_job_last_failure_timestamp_seconds{{job=\"{}\"}} {}",
					escape( job.name ),
					at.unix()
				);
			}
		}
		out
	}
}

fn family( out: &mut String , name: &str , kind: &str , help: &str ) {
	let _ = writeln!( out , "# HELP {name} {help}\n# TYPE {name} {kind}" );
}

/// A label value: backslash, quote and newline escaped.
fn escape( value: &str ) -> String {
	value.replace( '\\' , "\\\\" ).replace( '"' , "\\\"" ).replace( '\n' , "\\n" )
}

#[cfg( test )]
mod tests {
	use super::*;

	fn line<'a>( text: &'a str , start: &str ) -> Option<&'a str> {
		text.lines().find( |line| line.starts_with( start ) )
	}

	#[test]
	fn every_family_has_help_and_type_lines() {
		let text = Metrics::new().render( 0 , &[] );
		for name in [
			"app_http_requests_total",
			"app_http_request_duration_seconds",
			"app_http_requests_in_flight",
			"app_uptime_seconds",
			"app_logs_dropped_total",
			"app_job_last_success_timestamp_seconds",
			"app_job_last_failure_timestamp_seconds",
		] {
			assert!( text.contains( &format!( "# HELP {name} " ) ) , "{name}" );
			assert!( text.contains( &format!( "# TYPE {name} " ) ) , "{name}" );
		}
	}

	#[test]
	fn requests_are_counted_by_method_and_status_class() {
		let metrics = Metrics::new();
		metrics.finish( "GET" , 200 , Some( 0.01 ) );
		metrics.finish( "GET" , 204 , Some( 0.01 ) );
		metrics.finish( "POST" , 503 , Some( 0.01 ) );
		metrics.finish( "BREW" , 404 , Some( 0.01 ) );
		let text = metrics.render( 0 , &[] );
		assert!( text.contains( "app_http_requests_total{method=\"GET\",status_class=\"2xx\"} 2\n" ) );
		assert!( text.contains( "app_http_requests_total{method=\"POST\",status_class=\"5xx\"} 1\n" ) );
		assert!(
			text.contains( "app_http_requests_total{method=\"OTHER\",status_class=\"4xx\"} 1\n" )
		);
	}

	#[test]
	fn the_histogram_is_cumulative_with_the_spec_buckets() {
		let metrics = Metrics::new();
		metrics.finish( "GET" , 200 , Some( 0.004 ) );
		metrics.finish( "GET" , 200 , Some( 0.3 ) );
		metrics.finish( "GET" , 200 , Some( 20.0 ) );
		let text = metrics.render( 0 , &[] );
		let bucket = |le: &str| {
			line( &text , &format!( "app_http_request_duration_seconds_bucket{{le=\"{le}\"}}" ) )
				.and_then( |line| line.rsplit( ' ' ).next() )
				.unwrap()
				.to_string()
		};
		assert_eq!( bucket( "0.005" ) , "1" );
		assert_eq!( bucket( "0.25" ) , "1" );
		assert_eq!( bucket( "0.5" ) , "2" );
		assert_eq!( bucket( "10" ) , "2" );
		assert_eq!( bucket( "+Inf" ) , "3" );
		assert!( text.contains( "app_http_request_duration_seconds_count 3\n" ) );
		let sum: f64 = line( &text , "app_http_request_duration_seconds_sum" )
			.and_then( |line| line.rsplit( ' ' ).next() )
			.unwrap()
			.parse()
			.unwrap();
		assert!( ( sum - 20.304 ).abs() < 1e-6 );
	}

	#[test]
	fn a_stream_is_counted_but_left_out_of_the_histogram() {
		let metrics = Metrics::new();
		metrics.finish( "GET" , 200 , None );
		let text = metrics.render( 0 , &[] );
		assert!( text.contains( "status_class=\"2xx\"} 1\n" ) );
		assert!( text.contains( "app_http_request_duration_seconds_count 0\n" ) );
	}

	#[test]
	fn in_flight_goes_down_when_a_request_ends_or_turns_out_to_be_a_stream() {
		let metrics = Metrics::new();
		let first = metrics.begin();
		let mut stream = metrics.begin();
		assert!( metrics.render( 0 , &[] ).contains( "app_http_requests_in_flight 2\n" ) );
		stream.leave();
		stream.leave();
		assert!( metrics.render( 0 , &[] ).contains( "app_http_requests_in_flight 1\n" ) );
		drop( first );
		drop( stream );
		assert!( metrics.render( 0 , &[] ).contains( "app_http_requests_in_flight 0\n" ) );
	}

	#[test]
	fn a_job_gauge_is_written_only_for_a_job_that_has_the_time() {
		let at = Time::from_unix( 1_700_000_000 );
		let jobs = [
			JobTimes { name: "prune-logs" , last_success: Some( at ) , last_failure: None },
			JobTimes { name: "webhooks" , last_success: None , last_failure: Some( at ) },
		];
		let text = Metrics::new().render( 5 , &jobs );
		assert!(
			text.contains(
				"app_job_last_success_timestamp_seconds{job=\"prune-logs\"} 1700000000\n"
			)
		);
		assert!( !text.contains( "app_job_last_success_timestamp_seconds{job=\"webhooks\"}" ) );
		assert!(
			text.contains( "app_job_last_failure_timestamp_seconds{job=\"webhooks\"} 1700000000\n" )
		);
		assert!( text.contains( "app_logs_dropped_total 5\n" ) );
	}

	#[test]
	fn no_label_holds_a_path() {
		let metrics = Metrics::new();
		metrics.finish( "GET" , 200 , Some( 0.1 ) );
		assert!( !metrics.render( 0 , &[] ).contains( "path" ) );
	}
}
