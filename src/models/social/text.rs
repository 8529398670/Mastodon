//! The text of a post: finding the people, tags and links in it, and making
//! the HTML every app shows.

use std::sync::LazyLock;

use regex::Regex;

use super::Env;
use super::accounts::Account;

/// A link counts as this many characters, however long it is.
const LINK_LENGTH: usize = 23;
const LINK_SHOWN: usize = 30;

static TOKENS: LazyLock<Regex> = LazyLock::new( || {
	Regex::new( concat!(
		r#"(?i)(?P<url>https?://[^\s<>"]+)"#,
		r"|(?P<mention>@(?P<name>[a-z0-9_]+(?:[a-z0-9_.-]*[a-z0-9_]+)?)(?:@(?P<domain>[a-z0-9.-]+[a-z0-9](?::[0-9]+)?))?)",
		r"|(?P<tag>#(?P<word>[\p{L}\p{M}\p{N}_]*[\p{L}\p{M}_][\p{L}\p{M}\p{N}_]*))",
	) )
	.expect( "the pattern is a regular expression" )
} );

#[derive( Debug , Clone , PartialEq , Eq )]
pub enum Token<'t> {
	Plain( &'t str ),
	Url( &'t str ),
	Mention { whole: &'t str , name: &'t str , domain: &'t str },
	Tag { whole: &'t str , word: &'t str },
}

/// Cuts a text into what it is made of. Put together again they are the text.
pub fn tokens( text: &str ) -> Vec<Token<'_>> {
	let mut found = Vec::new();
	let mut plain_from = 0;
	let mut at = 0;
	while let Some( hit ) = TOKENS.captures_at( text , at ) {
		let whole = hit.get( 0 ).expect( "a match has a whole" );
		// Not in the middle of a word or an address: `a@b` mentions nobody.
		let before = text[ ..whole.start() ].chars().next_back();
		let is_apart = before.is_none_or( |c| !c.is_alphanumeric() && !matches!( c , '_' | '/' | '@' | '#' | '&' ) );
		if !is_apart {
			at = whole.start() + 1;
			while !text.is_char_boundary( at ) {
				at += 1;
			}
			continue;
		}
		let name = |name: &str| hit.name( name ).map_or( "" , |found| found.as_str() );
		let ( token , end ) = if hit.name( "url" ).is_some() {
			let url = trim_url( whole.as_str() );
			( Token::Url( url ) , whole.start() + url.len() )
		} else if hit.name( "mention" ).is_some() {
			(
				Token::Mention { whole: whole.as_str() , name: name( "name" ) , domain: name( "domain" ) },
				whole.end(),
			)
		} else {
			( Token::Tag { whole: whole.as_str() , word: name( "word" ) } , whole.end() )
		};
		if plain_from < whole.start() {
			found.push( Token::Plain( &text[ plain_from..whole.start() ] ) );
		}
		found.push( token );
		plain_from = end;
		at = end;
	}
	if plain_from < text.len() {
		found.push( Token::Plain( &text[ plain_from.. ] ) );
	}
	found
}

/// What ends a sentence is not part of the link before it. A closing bracket
/// is, when the link opened one.
fn trim_url( url: &str ) -> &str {
	let mut url = url;
	loop {
		let Some( last ) = url.chars().next_back() else { return url };
		let is_stray = match last {
			'.' | ',' | ':' | ';' | '!' | '?' | '\'' | '*' | '…' => true,
			')' => url.matches( '(' ).count() < url.matches( ')' ).count(),
			']' => url.matches( '[' ).count() < url.matches( ']' ).count(),
			_ => false,
		};
		if !is_stray {
			return url;
		}
		url = &url[ ..url.len() - last.len_utf8() ];
	}
}

/// How long a post is, as its author is told: a link is 23, and of a mention
/// only the name counts.
pub fn length( text: &str ) -> usize {
	tokens( text )
		.iter()
		.map( |token| match token {
			Token::Plain( text ) => text.chars().count(),
			Token::Url( _ ) => LINK_LENGTH,
			Token::Mention { name , .. } => name.len() + 1,
			Token::Tag { whole , .. } => whole.chars().count(),
		} )
		.sum()
}

pub fn escape( text: &str ) -> String {
	let mut out = String::with_capacity( text.len() );
	for c in text.chars() {
		match c {
			'&' => out.push_str( "&amp;" ),
			'<' => out.push_str( "&lt;" ),
			'>' => out.push_str( "&gt;" ),
			'"' => out.push_str( "&quot;" ),
			'\'' => out.push_str( "&#39;" ),
			_ => out.push( c ),
		}
	}
	out
}

pub fn profile_url( env: &Env , account: &Account ) -> String {
	if account.is_local() {
		format!( "{}/@{}" , env.origin , account.username )
	} else if account.url.is_empty() {
		account.uri.clone()
	} else {
		account.url.clone()
	}
}

pub fn tag_url( env: &Env , tag: &str ) -> String {
	let tag = percent_encoding::utf8_percent_encode( tag , percent_encoding::NON_ALPHANUMERIC );
	format!( "{}/tags/{tag}" , env.origin )
}

fn link( url: &str ) -> String {
	let shown = url.split_once( "://" ).map_or( url , |( _ , rest )| rest );
	let shown = shown.strip_prefix( "www." ).unwrap_or( shown );
	let hidden_before = &url[ ..url.len() - shown.len() ];
	let cut: String = shown.chars().take( LINK_SHOWN ).collect();
	let rest = &shown[ cut.len().. ];
	let is_cut = !rest.is_empty();
	format!(
		"<a href=\"{}\" target=\"_blank\" rel=\"nofollow noopener noreferrer\"><span class=\"invisible\">{}</span><span class=\"{}\">{}</span><span class=\"invisible\">{}</span></a>",
		escape( url ),
		escape( hidden_before ),
		if is_cut { "ellipsis" } else { "" },
		escape( &cut ),
		escape( rest ),
	)
}

/// The HTML of a text written here. `mentioned` are the people it named that
/// were found; anyone else stays plain text.
pub fn to_html( env: &Env , text: &str , mentioned: &[ Account ] ) -> String {
	let mut body = String::new();
	for token in tokens( text.trim() ) {
		match token {
			Token::Plain( text ) => body.push_str( &escape( text ) ),
			Token::Url( url ) => body.push_str( &link( url ) ),
			Token::Mention { whole , name , domain } => {
				match mentioned.iter().find( |account| is_named( env , account , name , domain ) ) {
					Some( account ) => body.push_str( &format!(
						"<span class=\"h-card\"><a href=\"{}\" class=\"u-url mention\">@<span>{}</span></a></span>",
						escape( &profile_url( env , account ) ),
						escape( &account.username ),
					) ),
					None => body.push_str( &escape( whole ) ),
				}
			}
			Token::Tag { word , .. } => body.push_str( &format!(
				"<a href=\"{}\" class=\"mention hashtag\" rel=\"tag\">#<span>{}</span></a>",
				escape( &tag_url( env , &word.to_lowercase() ) ),
				escape( word ),
			) ),
		}
	}
	if body.is_empty() {
		return body;
	}
	let body = body.replace( "\r\n" , "\n" );
	let paragraphs: Vec<String> = body
		.split( "\n\n" )
		.map( |paragraph| paragraph.trim_matches( '\n' ).replace( '\n' , "<br />" ) )
		.filter( |paragraph| !paragraph.is_empty() )
		.collect();
	format!( "<p>{}</p>" , paragraphs.join( "</p><p>" ) )
}

/// Whether `@name@domain` names this account.
pub fn is_named( env: &Env , account: &Account , name: &str , domain: &str ) -> bool {
	let is_here = domain.is_empty() || domain.eq_ignore_ascii_case( &env.domain );
	account.username.eq_ignore_ascii_case( name )
		&& if is_here { account.is_local() } else { account.domain.eq_ignore_ascii_case( domain ) }
}

/// What came from another server, with nothing in it that could run, load or
/// disguise itself. Links open elsewhere and say nothing about where from.
pub fn clean_html( html: &str ) -> String {
	static CLEANER: LazyLock<ammonia::Builder<'static>> = LazyLock::new( || {
		let mut cleaner = ammonia::Builder::empty();
		cleaner
			.tags(
				[
					"p" , "br" , "span" , "a" , "del" , "s" , "pre" , "blockquote" , "code" , "b" , "strong",
					"u" , "i" , "em" , "ul" , "ol" , "li" , "ruby" , "rt" , "rp",
				]
				.into(),
			)
			.clean_content_tags( [ "script" , "style" , "template" , "svg" , "math" , "iframe" ].into() )
			.tag_attributes(
				[ ( "a" , [ "href" ].into() ) , ( "ol" , [ "start" , "reversed" ].into() ) , ( "li" , [ "value" ].into() ) ]
					.into(),
			)
			.allowed_classes(
				[
					( "a" , [ "mention" , "hashtag" , "u-url" ].into() ),
					( "span" , [ "h-card" , "invisible" , "ellipsis" , "mention" , "hashtag" ].into() ),
				]
				.into(),
			)
			.url_schemes( [ "http" , "https" ].into() )
			.url_relative( ammonia::UrlRelative::Deny )
			.link_rel( Some( "nofollow noopener noreferrer" ) )
			.set_tag_attribute_value( "a" , "target" , "_blank" );
		cleaner
	} );
	CLEANER.clean( html ).to_string()
}

/// The words of a piece of HTML, for searching and for plain notices.
pub fn plain( html: &str ) -> String {
	let spaced = html.replace( "<br />" , "\n" ).replace( "<br>" , "\n" ).replace( "</p><p>" , "\n\n" );
	let bare = ammonia::Builder::empty().clean( &spaced ).to_string();
	bare.replace( "&lt;" , "<" )
		.replace( "&gt;" , ">" )
		.replace( "&quot;" , "\"" )
		.replace( "&#39;" , "'" )
		.replace( "&nbsp;" , "\u{a0}" )
		.replace( "&amp;" , "&" )
}

#[cfg( test )]
mod tests {
	use super::*;

	fn env() -> Env {
		Env {
			origin: "https://here.example".into(),
			base: "https://here.example".into(),
			domain: "here.example".into(),
			..Env::default()
		}
	}

	#[test]
	fn a_text_is_cut_into_what_it_is_made_of() {
		let text = "Hi @ann, @bob@x.example! #Rust_2 #12 mail a@b.example see https://a.example/x_(y). ok";
		let cut = tokens( text );
		let kinds: Vec<String> = cut
			.iter()
			.filter_map( |token| match token {
				Token::Plain( _ ) => None,
				Token::Url( url ) => Some( url.to_string() ),
				Token::Mention { name , domain , .. } => Some( format!( "{name}|{domain}" ) ),
				Token::Tag { word , .. } => Some( format!( "#{word}" ) ),
			} )
			.collect();
		assert_eq!( kinds , [ "ann|" , "bob|x.example" , "#Rust_2" , "https://a.example/x_(y)" ] );
		let again: String = cut
			.iter()
			.map( |token| match token {
				Token::Plain( text ) | Token::Url( text ) => *text,
				Token::Mention { whole , .. } | Token::Tag { whole , .. } => whole,
			} )
			.collect();
		assert_eq!( again , text );
	}

	#[test]
	fn a_link_counts_the_same_however_long() {
		assert_eq!( length( "https://a.example" ) , 23 );
		assert_eq!( length( &format!( "https://a.example/{}" , "x".repeat( 300 ) ) ) , 23 );
		assert_eq!( length( "@bob@x.example" ) , 4 );
		assert_eq!( length( "añ🦋" ) , 3 );
	}

	#[test]
	fn text_from_here_cannot_carry_html() {
		let ann = Account { username: "ann".into() , ..Account::default() };
		let html = to_html(
			&env(),
			"<script>x</script> @ann @nobody\nhttps://a.example/\"onclick=x&b\n\n#Tag",
			&[ ann ],
		);
		assert!( !html.contains( "<script" ) , "{html}" );
		assert!( !html.contains( "\"onclick" ) , "{html}" );
		assert!( html.contains( "<a href=\"https://here.example/@ann\" class=\"u-url mention\">" ) );
		assert!( html.contains( "@nobody<br />" ) , "{html}" );
		assert!( html.ends_with( "#<span>Tag</span></a></p>" ) , "{html}" );
		assert_eq!( clean_html( &html ).matches( "<a " ).count() , html.matches( "<a " ).count() );
	}

	#[test]
	fn html_from_elsewhere_is_made_harmless() {
		let dirty = "<p onclick=x>a<script>alert(1)</script><img src=x onerror=y><a href=\"javascript:x\">b</a>\
			<a href=\"/local\">c</a><a href=\"https://ok.example\" style=\"position:fixed\" class=\"mention evil\">d</a>\
			<style>p{}</style><iframe src=x></iframe><form action=x><input></form></p>";
		let clean = clean_html( dirty );
		for bad in [ "onclick" , "script" , "img" , "javascript" , "/local" , "style" , "iframe" , "form" , "input" , "evil" ] {
			assert!( !clean.contains( bad ) , "{bad}: {clean}" );
		}
		assert!( clean.contains( "href=\"https://ok.example\"" ) , "{clean}" );
		assert!( clean.contains( "noreferrer" ) , "{clean}" );
		assert!( clean.contains( "class=\"mention\"" ) , "{clean}" );
		assert_eq!( plain( "<p>a &amp; b<br />c</p><p>&lt;d&gt;</p>" ) , "a & b\nc\n\n<d>" );
	}
}
