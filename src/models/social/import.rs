//! Bringing in posts someone made on another Mastodon server, from an archive
//! of that account. They become ordinary posts of theirs here, dated as they
//! were. Nobody is told of them and nothing goes to other servers.
//!
//! What was brought in is remembered by its id over there, so sending an
//! archive again adds only what is new. A post deleted here stays deleted.

use serde::{ Deserialize , Serialize };

use super::media::{ self , Prepared };
use super::statuses::{ self , Status , Visibility };
use super::text::{ self , Token };
use super::{ Account , Cx , Effects , Env , accounts , id_at , timelines };
use crate::db::{ IMPORTED , STATUSES , Store , Tx };
use crate::encryption::{ from_base64 , sha256_hex };
use crate::errors::{ Result , as_refusal , conflict };
use crate::models::files::Dirs;
use crate::time::Time;

/// An id is trusted to say when its post was made if it is this close.
const ID_IS_OFF_BY: u64 = 24 * 3600 * 1000;

/// A post as Mastodon's API gives it. What is not listed here is not kept.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Post {
	pub id: String,
	pub created_at: String,
	pub edited_at: Option<String>,
	pub content: String,
	pub spoiler_text: String,
	pub sensitive: bool,
	pub visibility: String,
	pub language: Option<String>,
	pub in_reply_to_id: Option<String>,
	pub application: Option<Application>,
	pub media_attachments: Vec<Attachment>,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Application {
	pub name: Option<String>,
	pub website: Option<String>,
}

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Attachment {
	pub description: Option<String>,
	/// The file, in base64. This is the one part Mastodon does not have.
	pub data: String,
	/// Or the id of one that was uploaded before, and that no post shows.
	pub media_id: Option<String>,
}

/// What became of one post.
#[derive( Debug , Clone , PartialEq , Eq , Serialize , Deserialize )]
pub struct Outcome {
	/// Its id on the server it came from.
	pub id: String,
	pub result: Done,
	/// Why it was left out.
	pub reason: String,
}

#[derive( Debug , Clone , Copy , PartialEq , Eq , Serialize , Deserialize )]
#[serde( rename_all = "snake_case" )]
pub enum Done {
	Added,
	Changed,
	Unchanged,
	Skipped,
}

/// What is remembered of a post that was brought in.
#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
struct Known {
	status: u64,
	digest: String,
}

/// The most a picture, a video and all of someone's files may take.
#[derive( Debug , Clone , Copy )]
pub struct Limits {
	pub image: u64,
	pub video: u64,
	pub quota: u64,
}

/// A post that was read and may be kept.
struct Ready<'a> {
	post: &'a Post,
	created_at: Time,
	visibility: Visibility,
	text: String,
	digest: String,
}

fn key( account: u64 , id: &str ) -> Vec<u8> {
	[ &account.to_be_bytes()[ .. ] , id.as_bytes() ].concat()
}

fn known( tx: &Tx , account: u64 , id: &str ) -> Result<Option<Known>> {
	tx.get( IMPORTED , key( account , id ) )
}

/// One's own post by the id it has here, which is how an archive made here
/// names it.
fn own_post( tx: &Tx , account: u64 , id: &str ) -> Result<Option<Status>> {
	let Ok( id ) = id.parse() else { return Ok( None ) };
	Ok( statuses::get( tx , id )?.filter( |status| status.account_id == account ) )
}

/// The ids of these that are not here and were never brought in.
pub fn missing( tx: &Tx , account: u64 , ids: Vec<String> ) -> Result<Vec<String>> {
	let mut missing = Vec::new();
	for id in ids {
		if known( tx , account , &id )?.is_none() && own_post( tx , account , &id )?.is_none() {
			missing.push( id );
		}
	}
	Ok( missing )
}

/// Forgets what an account brought in, when the account goes.
pub fn forget( tx: &Tx , account: u64 ) -> Result<()> {
	for key in tx.keys_from( IMPORTED , &account.to_be_bytes() )? {
		tx.delete( IMPORTED , key )?;
	}
	Ok( () )
}

fn read( post: &Post ) -> std::result::Result<Ready<'_> , &'static str> {
	if post.id.is_empty() || post.id.len() > 64 {
		return Err( "it has no id" );
	}
	let created_at = Time::parse( &post.created_at )
		.filter( |at| at.is_past() )
		.ok_or( "it does not say when it was made" )?;
	let visibility = Visibility::parse( &post.visibility ).ok_or( "it does not say who may see it" )?;
	let text = text::plain( &post.content.replace( "<br/>" , "<br />" ) ).trim().to_string();
	if text.is_empty() && post.media_attachments.is_empty() {
		return Err( "there is nothing in it" );
	}
	if post.media_attachments.iter().any( |file| file.data.is_empty() && file.media_id.is_none() ) {
		return Err( "one of its files is missing" );
	}
	let digest = sha256_hex(
		format!( "{}\0{}\0{}" , text , post.spoiler_text.trim() , post.sensitive ).as_bytes(),
	);
	Ok( Ready { post , created_at , visibility , text , digest } )
}

fn tags_in( text: &str ) -> Vec<String> {
	let mut tags: Vec<String> = Vec::new();
	for token in text::tokens( text ) {
		if let Token::Tag { word , .. } = token
			&& tags.iter().all( |tag| tag.to_lowercase() != word.to_lowercase() )
		{
			tags.push( word.to_string() );
		}
	}
	tags
}

/// The id a post has here. Mastodon's ids are made as ours are, so its own is
/// kept when it is free and agrees with the date.
fn id_for( tx: &Tx , post: &Post , created_at: Time ) -> Result<u64> {
	let millis = created_at.unix_millis().max( 0 ) as u64;
	let mut id = post
		.id
		.parse::<u64>()
		.ok()
		.filter( |id| ( id >> 16 ).abs_diff( millis ) < ID_IS_OFF_BY )
		.filter( |id| ( id >> 16 ) as i64 <= Time::now().unix_millis() )
		.unwrap_or_else( || id_at( created_at ) );
	while tx.has( STATUSES , id )? {
		id = id_at( created_at );
	}
	Ok( id )
}

/// Decodes and keeps the files of a post, shown by nothing yet. One left over
/// because the rest failed goes by itself a day later.
fn keep_files( store: &Store , dirs: &Dirs , owner: u64 , post: &Post , limits: Limits ) -> Result<Vec<u64>> {
	let uploaded: Vec<u64> = post
		.media_attachments
		.iter()
		.filter_map( |file| file.media_id.as_deref() )
		.map( |id| id.parse().unwrap_or( 0 ) )
		.collect();
	if !uploaded.is_empty() {
		if uploaded.len() < post.media_attachments.len() {
			return Err( conflict( "its files are sent in two ways" ).into() );
		}
		return Ok( uploaded );
	}
	let mut prepared: Vec<( Prepared , String )> = Vec::new();
	for file in &post.media_attachments {
		let bytes = from_base64( &file.data ).ok_or_else( || conflict( "one of its files is not base64" ) )?;
		let about = file.description.as_deref().unwrap_or_default().trim();
		let about = about.chars().take( media::MAX_DESCRIPTION ).collect();
		prepared.push( ( media::prepare( &bytes , limits.image , limits.video )? , about ) );
	}
	let mut ids = Vec::new();
	for ( file , about ) in prepared {
		let kept = media::keep( store , dirs , file , Some( limits.quota ) , |_ , media| {
			media.account_id = owner;
			media.description = about;
			Ok( () )
		} )?;
		ids.push( kept.id );
	}
	Ok( ids )
}

/// Brings in posts for the account `user_id` has here. Send older ones first:
/// an answer finds the post it answers only once that one is here.
pub fn run( store: &Store , dirs: &Dirs , limits: Limits , user_id: u64 , posts: &[ Post ] ) -> Result<Vec<Outcome>> {
	let owner = store.read( |tx| author( tx , user_id ) )?.id;
	let mut outcomes: Vec<Outcome> = Vec::new();
	let mut ready: Vec<( usize , Ready , Vec<u64> )> = Vec::new();
	for post in posts {
		let mut say = |result: Done , reason: String| {
			outcomes.push( Outcome { id: post.id.clone() , result , reason } );
			outcomes.len() - 1
		};
		let read = match read( post ) {
			Ok( read ) => read,
			Err( reason ) => {
				say( Done::Skipped , reason.into() );
				continue;
			}
		};
		// Decoding is slow, so it is done only for what is new, and before the
		// change begins.
		let is_new = store.read( |tx| {
			Ok( known( tx , owner , &post.id )?.is_none() && own_post( tx , owner , &post.id )?.is_none() )
		} )?;
		let files = if is_new { keep_files( store , dirs , owner , post , limits ) } else { Ok( Vec::new() ) };
		match files {
			Ok( files ) => {
				let at = say( Done::Unchanged , String::new() );
				ready.push( ( at , read , files ) );
			}
			Err( err ) => {
				let Some( refusal ) = as_refusal( &err ) else { return Err( err ) };
				let reason = refusal.message.clone();
				say( Done::Skipped , reason );
			}
		}
	}
	// Told to nobody: these are not news.
	let ( env , fx ) = ( Env::default() , Effects::default() );
	store.write( |tx| {
		let cx = Cx { tx , env: &env , fx: &fx };
		for ( at , read , files ) in &ready {
			// Checked here, so two posts sent together cannot share a file.
			if let Err( err ) = media::check_attachable( tx , owner , files , None ) {
				let Some( refusal ) = as_refusal( &err ) else { return Err( err ) };
				outcomes[ *at ].result = Done::Skipped;
				outcomes[ *at ].reason.clone_from( &refusal.message );
				continue;
			}
			outcomes[ *at ].result = keep( &cx , user_id , read , files )?;
		}
		Ok( () )
	} )?;
	Ok( outcomes )
}

/// Makes the followers-only posts an account brought in public, and answers how
/// many there are. Direct ones, and posts made here, stay as they are. With
/// `is_trial` they are only counted. Nobody is told.
pub fn open_up( store: &Store , user_id: u64 , is_trial: bool ) -> Result<usize> {
	let ( env , fx ) = ( Env::default() , Effects::default() );
	let work = |tx: &Tx| {
		let cx = Cx { tx , env: &env , fx: &fx };
		let author = author( tx , user_id )?;
		let mut count = 0;
		for ( _ , row ) in tx.entries_from::<Known>( IMPORTED , &author.id.to_be_bytes() )? {
			let Some( mut status ) = statuses::get( tx , row.status )? else { continue };
			if status.account_id != author.id || status.visibility != Visibility::Private {
				continue;
			}
			count += 1;
			if is_trial {
				continue;
			}
			status.visibility = Visibility::Public;
			let before = status.clone();
			statuses::replace( &cx , &author , &before , &status )?;
			timelines::spread( &cx , &author , &status , false )?;
		}
		Ok( count )
	};
	if is_trial { store.read( work ) } else { store.write( work ) }
}

fn author( tx: &Tx , user_id: u64 ) -> Result<Account> {
	accounts::of_user( tx , user_id )?.filter( Account::is_shown ).ok_or_else( || {
		conflict( "this account has no name on the social server yet: sign in as it and choose one first" ).into()
	} )
}

fn keep( cx: &Cx , user_id: u64 , read: &Ready , files: &[ u64 ] ) -> Result<Done> {
	let author = author( cx.tx , user_id )?;
	let post = read.post;
	let edited_at = post.edited_at.as_deref().and_then( Time::parse );
	let spoiler = post.spoiler_text.trim().to_string();
	let sensitive = post.sensitive || !spoiler.is_empty();
	let row = |status: u64| Known { status , digest: read.digest.clone() };
	if let Some( earlier ) = known( cx.tx , author.id , &post.id )? {
		if earlier.digest == read.digest {
			return Ok( Done::Unchanged );
		}
		cx.tx.put( IMPORTED , key( author.id , &post.id ) , &row( earlier.status ) )?;
		let Some( before ) = statuses::get( cx.tx , earlier.status )? else { return Ok( Done::Unchanged ) };
		let mut after = before.clone();
		statuses::remember_version( &mut after );
		after.tags = tags_in( &read.text );
		after.text.clone_from( &read.text );
		( after.spoiler , after.sensitive ) = ( spoiler , sensitive );
		after.edited_at = edited_at.or_else( || Some( Time::now() ) );
		statuses::replace( cx , &author , &before , &after )?;
		return Ok( Done::Changed );
	}
	if own_post( cx.tx , author.id , &post.id )?.is_some() {
		return Ok( Done::Unchanged );
	}
	let parent = match post.in_reply_to_id.as_deref() {
		Some( id ) => match known( cx.tx , author.id , id )? {
			Some( parent ) => statuses::get( cx.tx , parent.status )?,
			None => own_post( cx.tx , author.id , id )?,
		},
		None => None,
	};
	let app = post.application.clone().unwrap_or_default();
	let status = Status {
		id: id_for( cx.tx , post , read.created_at )?,
		account_id: author.id,
		created_at: Some( read.created_at ),
		edited_at,
		text: read.text.clone(),
		spoiler,
		sensitive,
		visibility: read.visibility,
		language: post.language.as_deref().unwrap_or_default().chars().take( 12 ).collect(),
		in_reply_to: parent.as_ref().map( |parent| parent.id ),
		in_reply_to_account: parent.as_ref().map( |parent| parent.account_id ),
		media: files.to_vec(),
		tags: tags_in( &read.text ),
		app_name: app.name.unwrap_or_default(),
		app_website: app.website.unwrap_or_default(),
		..Status::default()
	};
	media::attach( cx.tx , author.id , files , status.id )?;
	statuses::publish_old( cx , &author , &status )?;
	cx.tx.put( IMPORTED , key( author.id , &post.id ) , &row( status.id ) )?;
	Ok( Done::Added )
}

#[cfg( test )]
mod tests {
	use super::super::test_support::Town;
	use super::super::timelines::Wanted;
	use super::super::visibility::Viewer;
	use super::super::{ graph , notifications };
	use super::*;
	use crate::db::Page;

	const LIMITS: Limits = Limits { image: 1 << 20 , video: 1 << 20 , quota: 1 << 30 };

	fn post( id: &str , at: &str , content: &str ) -> Post {
		Post {
			id: id.into(),
			created_at: at.into(),
			content: content.into(),
			visibility: "public".into(),
			..Post::default()
		}
	}

	fn bring( town: &Town , who: &Account , posts: &[ Post ] ) -> Vec<Outcome> {
		let folder = tempfile::tempdir().unwrap();
		run( &town.store , &Dirs::social( folder.path() ) , LIMITS , who.user_id , posts ).unwrap()
	}

	fn results( outcomes: &[ Outcome ] ) -> Vec<Done> {
		outcomes.iter().map( |outcome| outcome.result ).collect()
	}

	fn shown( town: &Town , viewer: Viewer , who: &Account ) -> Vec<Status> {
		let page = Page { limit: 40 , ..Page::default() };
		town.read( |cx| timelines::account( cx , viewer , who.id , &Wanted::default() , &page ) )
	}

	#[test]
	fn an_archive_is_added_once_with_its_own_dates() {
		let town = Town::new();
		let ann = town.person( "Ann" );
		let now = town.post( &ann , "today" , Visibility::Public );
		let mut second = post( "100721892679993598" , "2018-09-14T03:01:54.563Z" , "<p>two</p>" );
		second.in_reply_to_id = Some( "100721892679993597".into() );
		let posts = [
			post(
				"100721892679993597",
				"2018-09-14T03:01:54.563000+00:00",
				"<p>A &amp; B #Tag<br>see <a href=\"https://www.a.example/x\"><span class=\"invisible\">https://www.</span><span>a.example/x</span></a></p>",
			),
			second,
			post( "7" , "2019-01-01T00:00:00Z" , "<p>an id of another kind</p>" ),
		];
		assert_eq!( results( &bring( &town , &ann , &posts ) ) , [ Done::Added; 3 ] );
		assert_eq!( results( &bring( &town , &ann , &posts ) ) , [ Done::Unchanged; 3 ] );
		let all = shown( &town , Viewer::Account( ann.id ) , &ann );
		assert_eq!( all.len() , 4 );
		assert_eq!( all[ 0 ].id , now.id );
		assert_eq!( all[ 1 ].text , "an id of another kind" );
		assert_eq!( all[ 2 ].in_reply_to , Some( 100721892679993597 ) );
		assert_eq!( all[ 3 ].id , 100721892679993597 );
		assert_eq!( all[ 3 ].text , "A & B #Tag\nsee https://www.a.example/x" );
		assert_eq!( all[ 3 ].tags , [ "Tag" ] );
		assert_eq!( all[ 3 ].created_at , Time::parse( "2018-09-14T03:01:54.563Z" ) );
		assert_eq!( town.read( |cx| accounts::require( cx.tx , ann.id ) ).statuses , 4 );
	}

	#[test]
	fn who_may_see_a_post_stays_as_it_was() {
		let town = Town::new();
		let ( ann , bob ) = ( town.person( "Ann" ) , town.person( "Bob" ) );
		let mut hidden = post( "1" , "2020-01-01T00:00:00Z" , "<p>for followers</p>" );
		hidden.visibility = "private".into();
		bring( &town , &ann , &[ hidden , post( "2" , "2020-01-02T00:00:00Z" , "<p>for all</p>" ) ] );
		assert_eq!( shown( &town , Viewer::Account( ann.id ) , &ann ).len() , 2 );
		let seen = shown( &town , Viewer::Account( bob.id ) , &ann );
		assert_eq!( seen.iter().map( |status| status.text.as_str() ).collect::<Vec<_>>() , [ "for all" ] );
	}

	#[test]
	fn followers_only_posts_can_be_made_public_later() {
		let town = Town::new();
		let ( ann , bob ) = ( town.person( "Ann" ) , town.person( "Bob" ) );
		let with = |id: &str , visibility: &str| Post {
			visibility: visibility.into(),
			..post( id , "2020-01-01T00:00:00Z" , &format!( "<p>{visibility} #old</p>" ) )
		};
		bring( &town , &ann , &[ with( "1" , "private" ) , with( "2" , "direct" ) , with( "3" , "public" ) ] );
		bring( &town , &bob , &[ with( "1" , "private" ) ] );
		town.post( &ann , "made here" , Visibility::Private );
		let texts = |statuses: Vec<Status>| {
			let mut texts: Vec<String> = statuses.into_iter().map( |status| status.text ).collect();
			texts.sort();
			texts
		};
		let seen = || texts( shown( &town , Viewer::Anonymous , &ann ) );
		let page = Page { limit: 40 , ..Page::default() };
		assert_eq!( open_up( &town.store , ann.user_id , true ).unwrap() , 1 );
		assert_eq!( seen() , [ "public #old" ] );
		assert_eq!( open_up( &town.store , ann.user_id , false ).unwrap() , 1 );
		assert_eq!( open_up( &town.store , ann.user_id , false ).unwrap() , 0 );
		assert_eq!( seen() , [ "private #old" , "public #old" ] );
		let public = town.read( |cx| timelines::public( cx , Viewer::Anonymous , true , false , &page ) );
		assert_eq!( texts( public ) , [ "private #old" , "public #old" ] );
		let tagged = town.read( |cx| timelines::tag( cx , Viewer::Anonymous , "old" , true , false , &page ) );
		assert_eq!( texts( tagged ) , [ "private #old" , "public #old" ] );
		assert!( shown( &town , Viewer::Anonymous , &bob ).is_empty() );
		let own = shown( &town , Viewer::Account( ann.id ) , &ann );
		assert!( own.iter().all( |status| status.edited_at.is_none() ) );
		assert_eq!( town.read( |cx| accounts::require( cx.tx , ann.id ) ).statuses , 3 );
	}

	#[test]
	fn nobody_is_told_of_old_posts() {
		let town = Town::new();
		let ( ann , bob ) = ( town.person( "Ann" ) , town.person( "Bob" ) );
		let wishes = graph::Wishes { notify: Some( true ) , ..graph::Wishes::default() };
		town.write( |cx| graph::follow( cx , &bob , &ann , wishes ) ).unwrap();
		let count = || {
			let page = Page { limit: 40 , ..Page::default() };
			town.read( |cx| Ok( cx.tx.page::<notifications::Notification>( crate::db::NOTIFICATIONS , &bob.id.to_be_bytes() , &page )?.len() ) )
		};
		let before = count();
		bring( &town , &ann , &[ post( "1" , "2020-01-01T00:00:00Z" , "<p>hello @bob</p>" ) ] );
		assert_eq!( count() , before );
		town.post( &ann , "news" , Visibility::Public );
		assert_eq!( count() , before + 1 );
	}

	#[test]
	fn a_change_is_followed_and_a_deleted_post_stays_gone() {
		let town = Town::new();
		let ann = town.person( "Ann" );
		bring( &town , &ann , &[ post( "1" , "2020-01-01T00:00:00Z" , "<p>one</p>" ) ] );
		let changed = post( "1" , "2020-01-01T00:00:00Z" , "<p>one, corrected</p>" );
		assert_eq!( results( &bring( &town , &ann , &[ changed ] ) ) , [ Done::Changed ] );
		let own = shown( &town , Viewer::Account( ann.id ) , &ann ).remove( 0 );
		assert_eq!( ( own.text.as_str() , own.versions.len() ) , ( "one, corrected" , 1 ) );
		town.write( |cx| statuses::delete( cx , &ann , own.id ) ).unwrap();
		for text in [ "<p>one, corrected</p>" , "<p>again</p>" ] {
			let sent = post( "1" , "2020-01-01T00:00:00Z" , text );
			assert_eq!( results( &bring( &town , &ann , &[ sent ] ) ) , [ Done::Unchanged ] );
		}
		assert!( shown( &town , Viewer::Account( ann.id ) , &ann ).is_empty() );
	}

	#[test]
	fn what_cannot_be_kept_is_named_and_the_rest_goes_on() {
		let town = Town::new();
		let ann = town.person( "Ann" );
		let with = |data: &str| Post {
			media_attachments: vec![ Attachment { data: data.into() , ..Attachment::default() } ],
			..post( "4" , "2020-01-01T00:00:00Z" , "<p>x</p>" )
		};
		let posts = [
			post( "1" , "never" , "<p>x</p>" ),
			post( "2" , "2020-01-01T00:00:00Z" , "<p></p>" ),
			post( "3" , "2999-01-01T00:00:00Z" , "<p>x</p>" ),
			with( "" ),
			with( "bm90IGEgcGljdHVyZQ==" ),
			post( "5" , "2020-01-01T00:00:00Z" , "<p>kept</p>" ),
		];
		let outcomes = bring( &town , &ann , &posts );
		assert_eq!( results( &outcomes )[ ..5 ] , [ Done::Skipped; 5 ] );
		assert!( outcomes[ ..5 ].iter().all( |outcome| !outcome.reason.is_empty() ) );
		assert_eq!( outcomes[ 5 ].result , Done::Added );
	}

	#[test]
	fn pictures_come_along() {
		let town = Town::new();
		let ann = town.person( "Ann" );
		let mut png = std::io::Cursor::new( Vec::new() );
		image::DynamicImage::new_rgb8( 3 , 2 ).write_to( &mut png , image::ImageFormat::Png ).unwrap();
		let sent = Post {
			media_attachments: vec![ Attachment {
				description: Some( "black".into() ),
				data: crate::encryption::base64( png.get_ref() ),
				..Attachment::default()
			} ],
			..post( "1" , "2020-01-01T00:00:00Z" , "" )
		};
		assert_eq!( results( &bring( &town , &ann , &[ sent ] ) ) , [ Done::Added ] );
		let own = shown( &town , Viewer::Account( ann.id ) , &ann ).remove( 0 );
		let picture = town.read( |cx| media::own( cx.tx , ann.id , own.media[ 0 ] ) );
		assert_eq!( ( picture.width , picture.height , picture.description.as_str() ) , ( 3 , 2 , "black" ) );
		assert_eq!( picture.shown_by , own.id );
	}

	#[test]
	fn a_post_made_here_is_not_added_again_and_answers_find_it() {
		let town = Town::new();
		let ann = town.person( "ann" );
		let own = town.post( &ann , "made here" , Visibility::Public );
		let id = own.id.to_string();
		let again = post( &id , "2020-01-01T00:00:00Z" , "<p>made here</p>" );
		let answer = Post { in_reply_to_id: Some( id.clone() ) , ..post( "77" , "2020-01-02T00:00:00Z" , "<p>so</p>" ) };
		assert_eq!( results( &bring( &town , &ann , &[ again , answer ] ) ) , [ Done::Unchanged , Done::Added ] );
		assert!( shown( &town , Viewer::Account( ann.id ) , &ann ).iter().any( |status| status.in_reply_to == Some( own.id ) ) );
		let asked = vec![ id , "77".into() , "78".into() ];
		assert_eq!( town.read( |cx| missing( cx.tx , ann.id , asked.clone() ) ) , [ "78" ] );
		// Someone else's post by that id says nothing about theirs.
		let bob = town.person( "bob" );
		assert_eq!( town.read( |cx| missing( cx.tx , bob.id , asked.clone() ) ).len() , 3 );
	}

	#[test]
	fn only_ones_own_free_upload_goes_on_a_post() {
		let folder = tempfile::tempdir().unwrap();
		let dirs = Dirs::social( folder.path() );
		let town = Town::new();
		let ( ann , bob ) = ( town.person( "ann" ) , town.person( "bob" ) );
		let upload = |owner: u64| {
			let mut picture = std::io::Cursor::new( Vec::new() );
			image::DynamicImage::new_rgb8( 9 , 9 ).write_to( &mut picture , image::ImageFormat::Png ).unwrap();
			let prepared = media::prepare( picture.get_ref() , 1 << 20 , 1 << 20 ).unwrap();
			let make = |_: &Tx , media: &mut media::Media| {
				media.account_id = owner;
				Ok( () )
			};
			media::keep( &town.store , &dirs , prepared , None , make ).unwrap().id
		};
		let with = |id: &str , file: u64| Post {
			media_attachments: vec![ Attachment { media_id: Some( file.to_string() ) , ..Attachment::default() } ],
			..post( id , "2020-01-01T00:00:00Z" , "" )
		};
		let ( hers , his ) = ( upload( ann.id ) , upload( bob.id ) );
		let posts = [ with( "1" , hers ) , with( "2" , hers ) , with( "3" , his ) ];
		assert_eq!( results( &bring( &town , &ann , &posts ) ) , [ Done::Added , Done::Skipped , Done::Skipped ] );
	}
}
