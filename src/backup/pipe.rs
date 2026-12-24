//! A writer whose output another thread reads: a stream made as it is sent,
//! never held whole in memory or on disk.

use std::io::{ self , Read , Write };
use std::sync::mpsc::{ Receiver , SyncSender , sync_channel };

/// How much is sent at a time.
const PIECE: usize = 64 * 1024;
/// How many pieces may wait for the reader.
const AHEAD: usize = 4;

type Piece = io::Result<Vec<u8>>;

/// The writing end. Dropped before [`Sink::finish`], it tells the reader the
/// stream was cut, so a failed export never looks complete.
pub struct Sink {
	sender: SyncSender<Piece>,
	pending: Vec<u8>,
	finished: bool,
}

/// The reading end.
pub struct Source {
	receiver: Receiver<Piece>,
	piece: Vec<u8>,
	at: usize,
}

pub fn pipe() -> ( Sink , Source ) {
	let ( sender , receiver ) = sync_channel( AHEAD );
	(
		Sink { sender , pending: Vec::new() , finished: false },
		Source { receiver , piece: Vec::new() , at: 0 },
	)
}

impl Sink {
	fn send_pending( &mut self ) -> io::Result<()> {
		if self.pending.is_empty() {
			return Ok( () );
		}
		let piece = std::mem::take( &mut self.pending );
		self.sender
			.send( Ok( piece ) )
			.map_err( |_| io::Error::new( io::ErrorKind::BrokenPipe , "the reader stopped" ) )
	}

	/// Sends what is left and ends the stream.
	pub fn finish( mut self ) -> io::Result<()> {
		self.send_pending()?;
		self.finished = true;
		Ok( () )
	}

	/// Ends the stream with the reason it could not be completed.
	pub fn fail( mut self , reason: String ) {
		self.finished = true;
		let _ = self.sender.send( Err( io::Error::other( reason ) ) );
	}
}

impl Write for Sink {
	fn write( &mut self , bytes: &[ u8 ] ) -> io::Result<usize> {
		self.pending.extend_from_slice( bytes );
		if self.pending.len() >= PIECE {
			self.send_pending()?;
		}
		Ok( bytes.len() )
	}

	fn flush( &mut self ) -> io::Result<()> {
		self.send_pending()
	}
}

impl Drop for Sink {
	fn drop( &mut self ) {
		if !self.finished {
			let cut = io::Error::new( io::ErrorKind::UnexpectedEof , "the stream was cut short" );
			let _ = self.sender.send( Err( cut ) );
		}
	}
}

impl Read for Source {
	fn read( &mut self , into: &mut [ u8 ] ) -> io::Result<usize> {
		while self.at >= self.piece.len() {
			match self.receiver.recv() {
				Ok( Ok( piece ) ) => {
					self.piece = piece;
					self.at = 0;
				}
				Ok( Err( err ) ) => return Err( err ),
				Err( _ ) => return Ok( 0 ),
			}
		}
		let count = into.len().min( self.piece.len() - self.at );
		into[ ..count ].copy_from_slice( &self.piece[ self.at..self.at + count ] );
		self.at += count;
		Ok( count )
	}
}

/// Runs `work` on a thread of its own, writing into the stream the returned
/// reader gives out. A failure ends the stream with an error.
pub fn produce(
	work: impl FnOnce( &mut Sink ) -> crate::errors::Result<()> + Send + 'static,
) -> Source {
	let ( mut sink , source ) = pipe();
	std::thread::spawn( move || match work( &mut sink ) {
		Ok( () ) => {
			let _ = sink.finish();
		}
		Err( err ) => {
			eprintln!( "[backup] a stream failed: {err:#}" );
			sink.fail( format!( "{err:#}" ) );
		}
	} );
	source
}

#[cfg( test )]
mod tests {
	use super::*;

	#[test]
	fn what_is_written_is_read_in_order() {
		let ( mut sink , mut source ) = pipe();
		let writer = std::thread::spawn( move || {
			for number in 0..2000u32 {
				sink.write_all( &number.to_be_bytes() ).unwrap();
			}
			sink.finish().unwrap();
		} );
		let mut all = Vec::new();
		source.read_to_end( &mut all ).unwrap();
		writer.join().unwrap();
		assert_eq!( all.len() , 8000 );
		assert_eq!( &all[ 7996.. ] , &1999u32.to_be_bytes() );
	}

	#[test]
	fn a_writer_that_stops_early_leaves_an_error_not_an_end() {
		let ( mut sink , mut source ) = pipe();
		sink.write_all( b"abc" ).unwrap();
		drop( sink );
		let mut all = Vec::new();
		assert!( source.read_to_end( &mut all ).is_err() );
	}

	#[test]
	fn a_failed_job_fails_the_reader() {
		let mut source = produce( |sink| {
			sink.write_all( b"partial" )?;
			anyhow::bail!( "disk full" )
		} );
		let mut all = Vec::new();
		let err = source.read_to_end( &mut all ).unwrap_err();
		assert!( err.to_string().contains( "disk full" ) );
	}

	#[test]
	fn a_reader_that_leaves_stops_the_writer() {
		let ( mut sink , source ) = pipe();
		drop( source );
		let big = vec![ 0u8; PIECE ];
		assert!( sink.write_all( &big ).is_err() );
	}
}
