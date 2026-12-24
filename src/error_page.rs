//! The server's own error pages (UI-33, HTTP-19): what a browser sees when a
//! page load fails. Scripts and the app's own calls never get one; they keep
//! the JSON or plain answers they already have.
//!
//! The server draws them from `language.yaml` rather than the browser app,
//! for two reasons. The app needs `/api/language` before it can show a word,
//! and that call is rate limited, so it cannot be relied on while answering a
//! 429. And a page with nothing to bootstrap still shows when the app is
//! broken. The CSP allows no inline script or style, so the page links only
//! files the app already serves, which the rate limiter exempts.

use bytes::Bytes;

use crate::assets::Reply;
use crate::language::{ Language , fill };

const TEMPLATE: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light" />
  <title>%TAB%</title>
  <link rel="icon" href="/icon.svg" type="image/svg+xml" />
  <link rel="icon" href="/favicon.ico" sizes="48x48" />
  <link rel="apple-touch-icon" href="/apple-touch-icon.png" />
  <link rel="manifest" href="/site.webmanifest" />
  <script src="/js/brand.js"></script>
  <script src="/js/theme.js"></script>
  <link rel="stylesheet" href="/vendor/bootstrap.min.css" />
  <link rel="stylesheet" href="/css/style.css" />
</head>
<body>
  <main class="container py-5 text-center">
    <img class="app-brand-mark app-brand-mark-lg mb-4" src="/icon.svg" alt="" width="64" height="64" />
    <h1 class="h3">%TITLE%</h1>
    <p class="text-body-secondary">%MESSAGE%</p>%REFERENCE%
    <a class="btn btn-primary" href="/">%HOME%</a>
  </main>
</body>
</html>
"#;

/// The `error_page` group a status uses.
pub fn section( status: u16 ) -> &'static str {
	match status {
		404 => "not_found",
		405 => "method_not_allowed",
		429 => "rate_limited",
		503 => "maintenance",
		500.. => "server_error",
		_ => "other",
	}
}

/// The page for a status. `reference` is the request id, shown on a 5xx so a
/// person has something to quote; `None` leaves the line out.
pub fn render( language: &Language , status: u16 , reference: Option<&str> ) -> String {
	let name = section( status );
	let title = language.get( &format!( "error_page.{name}_title" ) );
	let reference_line = match reference.filter( |reference| !reference.is_empty() && status >= 500 )
	{
		Some( reference ) => {
			let text = fill( language.get( "error_page.reference" ) , &[ ( "reference" , reference ) ] );
			format!( "\n    <p class=\"small text-body-secondary\">{}</p>" , escape( &text ) )
		}
		None => String::new(),
	};
	// One pass, so text that holds a marker is not replaced again.
	let values = [
		( "%TAB%" , escape( &tab( language , title ) ) ),
		( "%TITLE%" , escape( title ) ),
		( "%MESSAGE%" , escape( language.get( &format!( "error_page.{name}_message" ) ) ) ),
		( "%REFERENCE%" , reference_line ),
		( "%HOME%" , escape( language.get( "error_page.home" ) ) ),
	];
	let mut out = String::with_capacity( TEMPLATE.len() + 256 );
	let mut rest = TEMPLATE;
	'next: while let Some( at ) = rest.find( '%' ) {
		out.push_str( &rest[ ..at ] );
		rest = &rest[ at.. ];
		for ( marker , value ) in &values {
			if let Some( after ) = rest.strip_prefix( marker ) {
				out.push_str( value );
				rest = after;
				continue 'next;
			}
		}
		out.push( '%' );
		rest = &rest[ 1.. ];
	}
	out.push_str( rest );
	out
}

/// The browser tab's text: the page and the app, as every screen names itself
/// (`nav.page_title`).
fn tab( language: &Language , title: &str ) -> String {
	let format = language.get( "nav.page_title" );
	if !format.contains( "{screen}" ) {
		return title.to_string();
	}
	fill( format , &[ ( "screen" , title ) , ( "app" , language.get( "app.title" ) ) ] )
}

/// The answer: never cached, since the same address may work next time.
pub fn reply( language: &Language , status: u16 , reference: Option<&str> ) -> Reply {
	Reply {
		status,
		headers: vec![
			( "Content-Type" , "text/html; charset=utf-8".to_string() ),
			( "Cache-Control" , "no-store".to_string() ),
		],
		body: Bytes::from( render( language , status , reference ) ),
	}
}

fn escape( text: &str ) -> String {
	text.replace( '&' , "&amp;" )
		.replace( '<' , "&lt;" )
		.replace( '>' , "&gt;" )
		.replace( '"' , "&quot;" )
		.replace( '\'' , "&#39;" )
}

#[cfg( test )]
mod tests {
	use super::*;
	use crate::language::Source;

	fn language() -> Language {
		Language::parse(
			r#"
app:
  title: "My <App>"
nav:
  page_title: "{screen} - {app}"
error_page:
  home: "Back to the app"
  not_found_title: "Page not found"
  not_found_message: "This page does not exist."
  method_not_allowed_title: "Not possible"
  method_not_allowed_message: "Not that way."
  rate_limited_title: "Too many"
  rate_limited_message: "Wait a minute."
  server_error_title: "Went wrong"
  server_error_message: "Our fault."
  maintenance_title: "Down"
  maintenance_message: "Back soon."
  other_title: "That did not work"
  other_message: "No answer."
  reference: "Reference: {reference}"
"#,
			Source::Embedded,
		)
		.unwrap()
	}

	#[test]
	fn each_status_has_its_own_words() {
		for ( status , title ) in [
			( 404 , "Page not found" ),
			( 405 , "Not possible" ),
			( 429 , "Too many" ),
			( 500 , "Went wrong" ),
			( 502 , "Went wrong" ),
			( 418 , "That did not work" ),
			( 400 , "That did not work" ),
		] {
			let page = render( &language() , status , None );
			assert!( page.contains( &format!( "<h1 class=\"h3\">{title}</h1>" ) ) , "{status}" );
		}
	}

	#[test]
	fn a_503_is_the_maintenance_page() {
		assert!( render( &language() , 503 , None ).contains( "Back soon." ) );
	}

	#[test]
	fn the_tab_names_the_page_and_the_app() {
		let page = render( &language() , 404 , None );
		assert!( page.contains( "<title>Page not found - My &lt;App&gt;</title>" ) );
	}

	#[test]
	fn a_5xx_shows_the_reference_and_a_4xx_does_not() {
		let page = render( &language() , 500 , Some( "0123456789abcdef" ) );
		assert!( page.contains( "Reference: 0123456789abcdef" ) );
		assert!( !render( &language() , 404 , Some( "0123456789abcdef" ) ).contains( "Reference" ) );
		assert!( !render( &language() , 500 , None ).contains( "Reference" ) );
	}

	#[test]
	fn text_is_escaped_and_never_read_as_a_marker() {
		let page = render( &language() , 500 , Some( "<b>%TITLE%</b>" ) );
		assert!( page.contains( "&lt;b&gt;%TITLE%&lt;/b&gt;" ) );
		assert!( !page.contains( "<b>" ) );
	}

	#[test]
	fn the_page_links_only_what_the_app_serves_and_no_inline_code() {
		let page = render( &language() , 404 , None );
		assert!( !page.contains( "<style" ) && !page.contains( "style=\"" ) );
		assert_eq!( page.matches( "<script" ).count() , 2 );
		for link in [
			"/js/brand.js",
			"/js/theme.js",
			"/vendor/bootstrap.min.css",
			"/css/style.css",
			"/icon.svg",
		] {
			assert!( page.contains( link ) , "{link}" );
		}
	}

	#[test]
	fn the_answer_is_never_cached() {
		let answer = reply( &language() , 404 , None );
		assert_eq!( answer.status , 404 );
		assert_eq!( answer.header( "Cache-Control" ) , Some( "no-store" ) );
		assert_eq!( answer.header( "Content-Type" ) , Some( "text/html; charset=utf-8" ) );
	}

	#[test]
	fn the_shipped_language_file_has_every_word_the_page_needs() {
		let text = include_str!( "../config/language.yaml" );
		let language = Language::parse( text , Source::Embedded ).unwrap();
		for status in [ 404 , 405 , 429 , 500 , 503 , 418 ] {
			let page = render( &language , status , Some( "abc" ) );
			assert!( !page.contains( "<h1 class=\"h3\"></h1>" ) , "{status}" );
			assert!( !page.contains( "<p class=\"text-body-secondary\"></p>" ) , "{status}" );
		}
	}
}
