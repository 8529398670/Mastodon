//! `server health`: whether the server on this machine answers (CLI-5). Plain
//! sockets, so it starts at once and no proxy setting gets in its way.

use std::io::{ Read , Write };
use std::net::{ Ipv4Addr , SocketAddr , TcpStream };
use std::time::Duration;

use anyhow::{ Context , bail };

use crate::config;
use crate::errors::Result;

const PATIENCE: Duration = Duration::from_secs( 2 );

pub fn run() -> Result<()> {
	let location = config::layout::locate();
	let port = match std::fs::read_to_string( &location.config_file ) {
		Ok( text ) => match config::decode( &text ) {
			Ok( decoded ) => decoded.config.server.port,
			Err( problems ) => bail!( "{}" , problems.join( "; " ) ),
		},
		Err( _ ) => config::Config::defaults().server.port,
	};
	let port = u16::try_from( port ).context( "server.port" )?;
	ask( SocketAddr::from( ( Ipv4Addr::LOCALHOST , port ) ) )
}

fn ask( address: SocketAddr ) -> Result<()> {
	let mut stream = TcpStream::connect_timeout( &address , PATIENCE )?;
	stream.set_read_timeout( Some( PATIENCE ) )?;
	stream.set_write_timeout( Some( PATIENCE ) )?;
	write!( stream , "GET /api/health HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n" )?;
	let mut answer = [ 0; 12 ];
	stream.read_exact( &mut answer )?;
	if &answer[ 9.. ] != b"200" {
		bail!( "/api/health answered {}" , String::from_utf8_lossy( &answer[ 9.. ] ) );
	}
	Ok( () )
}
