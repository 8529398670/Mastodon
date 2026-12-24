//! Taking one's posts away, and bringing in the ones from another server.
//! The page unpacks the archive itself and sends it in pieces, so an archive
//! may be larger than any one request.

use axum::http::header;
use macros::{ route , schema };
use serde_json::json;

use super::{ me , read };
use crate::backup::pipe;
use crate::errors::{ Result , code , forbidden };
use crate::http::{ Ctx , Response };
use crate::logs::Kind;
use crate::models::social::import::{ self , Attachment , Done , Limits , Post };
use crate::routes::account::own_session_only;
use crate::social;

/// Someone looking through a view link takes nothing away and adds nothing.
fn for_oneself( c: &Ctx ) -> Result<()> {
	own_session_only( c )?;
	if c.actor()?.is_viewing() {
		return Err( forbidden( code::VIEW_ONLY , "a view link cannot do this" ).into() );
	}
	Ok( () )
}

/// Everything the caller posted, private and direct posts included, with the pictures and videos,
/// in the layout of Mastodon's own archive.
#[route(
	"GET /api/social/export",
	summary = "Download your posts and pictures",
	tag = "Social",
	access = SESSION_ONLY,
	reply_type = "application/gzip",
	reply_description = "A tar.gz of actor.json, outbox.json and media_attachments/",
)]
fn export( c: &Ctx ) -> Result<Response> {
	for_oneself( c )?;
	let ( own , env ) = read( c , |cx| Ok( ( me( c , cx )? , cx.env.clone() ) ) )?;
	let scope = c.scope()?;
	let ( store , dirs ) = ( scope.store.clone() , social::dirs( &scope ) );
	c.audit( Kind::Auth , "posts exported" , json!( { "username": own.username } ) );
	let name = format!( "attachment; filename=\"{}-posts.tar.gz\"" , own.username );
	let body = pipe::produce( move |out| crate::models::social::export::write( &store , &dirs , &env , &own , out ) );
	Ok( Response::reader( "application/gzip" , body )
		.header( header::CONTENT_DISPOSITION , name )
		.header( header::CACHE_CONTROL , "private, no-store" )
		.header( header::VARY , "Cookie, Authorization" ) )
}

#[schema]
pub struct NewPostsIn {
	/// The ids posts have on the server they come from.
	#[field( max_items = 1000 )]
	pub ids: Vec<String>,
}

#[schema]
pub struct NewPosts {
	/// The ones that are not here yet and were never brought in.
	pub ids: Vec<String>,
}

#[route(
	"POST /api/social/import/new",
	summary = "Which posts of an archive are not here yet",
	tag = "Social",
	access = SESSION_ONLY,
)]
fn new_posts( c: &Ctx , input: NewPostsIn ) -> Result<NewPosts> {
	for_oneself( c )?;
	let ids = read( c , |cx| {
		let own = me( c , cx )?.id;
		import::missing( cx.tx , own , input.ids )
	} )?;
	Ok( NewPosts { ids } )
}

#[schema]
pub struct PostToImport {
	/// Its id on the server it comes from.
	pub id: String,
	pub created_at: String,
	#[field( omit , nullable )]
	pub edited_at: Option<String>,
	/// As HTML.
	pub content: String,
	/// The content warning.
	#[field( omit , nullable )]
	pub spoiler_text: Option<String>,
	pub sensitive: bool,
	/// public, unlisted, private or direct.
	pub visibility: String,
	#[field( omit , nullable )]
	pub language: Option<String>,
	#[field( omit , nullable )]
	pub in_reply_to_id: Option<String>,
	/// Files uploaded with POST /api/v2/media, in order.
	#[field( max_items = 16 )]
	pub media_ids: Vec<String>,
}

#[schema]
pub struct ImportPostsIn {
	/// Older ones first: an answer finds the post it answers only once that one is here.
	#[field( max_items = 100 )]
	pub posts: Vec<PostToImport>,
}

#[schema]
pub struct PostLeftOut {
	pub id: String,
	pub reason: String,
}

#[schema]
pub struct ImportedPosts {
	pub added: u64,
	/// Already here.
	pub unchanged: u64,
	pub left_out: Vec<PostLeftOut>,
}

/// They become the caller's own posts, with the dates they had. Nobody is told of them.
#[route(
	"POST /api/social/import",
	summary = "Bring in posts from another server",
	tag = "Social",
	access = SESSION_ONLY,
)]
fn import_posts( c: &Ctx , input: ImportPostsIn ) -> Result<ImportedPosts> {
	for_oneself( c )?;
	read( c , |cx| me( c , cx ) )?;
	let config = c.config();
	let limits = Limits {
		image: config.social.max_image_bytes.max( 0 ) as u64,
		video: config.social.max_video_bytes.max( 0 ) as u64,
		quota: config.files.quota_bytes_per_user.max( 0 ) as u64,
	};
	let posts: Vec<Post> = input
		.posts
		.into_iter()
		.map( |post| Post {
			id: post.id,
			created_at: post.created_at,
			edited_at: post.edited_at,
			content: post.content,
			spoiler_text: post.spoiler_text.unwrap_or_default(),
			sensitive: post.sensitive,
			visibility: post.visibility,
			language: post.language,
			in_reply_to_id: post.in_reply_to_id,
			application: None,
			media_attachments: post
				.media_ids
				.into_iter()
				.map( |id| Attachment { media_id: Some( id ) , ..Attachment::default() } )
				.collect(),
		} )
		.collect();
	let scope = c.scope()?;
	let outcomes = import::run( &scope.store , &social::dirs( &scope ) , limits , c.user_id()? , &posts )?;
	let count = |done: Done| outcomes.iter().filter( |outcome| outcome.result == done ).count() as u64;
	let reply = ImportedPosts {
		added: count( Done::Added ),
		unchanged: count( Done::Unchanged ) + count( Done::Changed ),
		left_out: outcomes
			.iter()
			.filter( |outcome| outcome.result == Done::Skipped )
			.map( |outcome| PostLeftOut { id: outcome.id.clone() , reason: outcome.reason.clone() } )
			.collect(),
	};
	c.audit( Kind::Auth , "posts imported" , json!( { "added": reply.added , "left_out": reply.left_out.len() } ) );
	Ok( reply )
}
