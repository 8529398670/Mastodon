use macros::route;
use serde_json::{ Value , json };

use super::{ me , page , read , send_accounts , send_statuses , viewer , write };
use crate::errors::Result;
use crate::http::Ctx;
use crate::http::wire::{ Params , Upload };
use crate::models::social::accounts::{ self , Changes , Field };
use crate::models::social::entities::Render;
use crate::models::social::graph::{ self , Mute , Wishes };
use crate::models::social::reports::{ self , Report };
use crate::models::social::statuses::{ self , Visibility };
use crate::models::social::timelines::{ self , Wanted };
use crate::models::social::visibility::{ Viewer , can_see };
use crate::models::social::{ Account , Cx , lists , media };
use crate::social;
use crate::time::Time;

fn is_moderator( c: &Ctx ) -> bool {
	c.actor.borrow().as_ref().is_some_and( |actor| actor.role.is_admin() )
}

#[route(
	"GET /api/v1/accounts/verify_credentials",
	summary = "The caller's own account",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:accounts",
)]
fn verify_credentials( c: &Ctx ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		Render::new( cx , Viewer::Account( own.id ) )?.own_account( &own , is_moderator( c ) )
	} )
}

/// A picture the form brought, by its field.
fn upload_of( c: &Ctx , name: &str ) -> Option<Upload> {
	c.uploads.borrow().iter().find( |( own , _ )| own == name ).map( |( _ , upload )| upload.clone() )
}

/// Keeps a new picture for the profile. An empty field takes the old one away.
fn picture( c: &Ctx , p: &Params , name: &str , own: u64 , width: u32 , height: u32 ) -> Result<Option<u64>> {
	let Some( upload ) = upload_of( c , name ) else {
		return Ok( ( p.text( name ).as_deref() == Some( "" ) ).then_some( 0 ) );
	};
	let config = c.config();
	let most = config.social.max_image_bytes.max( 0 ) as u64;
	let prepared = media::prepare_profile( &upload.bytes , width , height , most )?;
	let scope = c.scope()?;
	let quota = config.files.quota_bytes_per_user.max( 0 ) as u64;
	let kept = media::keep( &scope.store , &social::dirs( &scope ) , prepared , Some( quota ) , |_ , media| {
		media.account_id = own;
		media.shown_by = own;
		media.loose_since = None;
		Ok( () )
	} )?;
	Ok( Some( kept.id ) )
}

#[route(
	"PATCH /api/v1/accounts/update_credentials",
	summary = "Change the caller's profile",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:accounts",
)]
fn update_credentials( c: &Ctx , p: Params ) -> Result<Value> {
	let own = read( c , |cx| Ok( me( c , cx )?.id ) )?;
	let fields = p.has( "fields_attributes" ).then( || {
		p.items( "fields_attributes" )
			.into_iter()
			.filter_map( |item| match item {
				Value::Object( item ) => {
					let item = Params( item );
					Some( Field {
						name: item.text( "name" ).unwrap_or_default(),
						value: item.text( "value" ).unwrap_or_default(),
					} )
				}
				_ => None,
			} )
			.collect()
	} );
	let source = p.inner( "source" ).unwrap_or_default();
	let changes = Changes {
		display_name: p.text( "display_name" ),
		note: p.text( "note" ),
		fields,
		avatar: picture( c , &p , "avatar" , own , 400 , 400 )?,
		header: picture( c , &p , "header" , own , 1500 , 500 )?,
		locked: p.flag( "locked" ),
		bot: p.flag( "bot" ),
		discoverable: p.flag( "discoverable" ),
		indexable: p.flag( "indexable" ),
		default_visibility: source.filled( "privacy" ).and_then( |text| Visibility::parse( &text ) ),
		default_sensitive: source.flag( "sensitive" ),
		default_language: source.text( "language" ),
		b91_button: source.flag( "b91_button" ),
		color: source.text( "color" ),
	};
	write( c , |cx| {
		let account = accounts::change( cx , own , changes )?;
		Render::new( cx , Viewer::Account( own ) )?.own_account( &account , is_moderator( c ) )
	} )
}

fn drop_picture( c: &Ctx , changes: Changes ) -> Result<Value> {
	write( c , |cx| {
		let own = me( c , cx )?.id;
		let account = accounts::change( cx , own , changes )?;
		Render::new( cx , Viewer::Account( own ) )?.own_account( &account , is_moderator( c ) )
	} )
}

#[route(
	"DELETE /api/v1/profile/avatar",
	summary = "Remove the profile picture",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:accounts",
)]
fn drop_avatar( c: &Ctx ) -> Result<Value> {
	drop_picture( c , Changes { avatar: Some( 0 ) , ..Changes::default() } )
}

#[route(
	"DELETE /api/v1/profile/header",
	summary = "Remove the picture at the top of the profile",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:accounts",
)]
fn drop_header( c: &Ctx ) -> Result<Value> {
	drop_picture( c , Changes { header: Some( 0 ) , ..Changes::default() } )
}

#[route(
	"GET /api/v1/accounts/{id}",
	summary = "An account",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:accounts",
)]
fn one( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		Render::new( cx , viewer )?.account( &accounts::shown( cx.tx , p.id()? )? )
	} )
}

#[route(
	"GET /api/v1/accounts",
	summary = "Several accounts",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:accounts",
)]
fn several( c: &Ctx , p: Params ) -> Result<Value> {
	let mut ids = p.numbers( "id" );
	ids.truncate( 40 );
	read( c , |cx| Ok( Render::new( cx , viewer( c , cx )? )?.accounts( &ids )?.into() ) )
}

#[route(
	"GET /api/v1/accounts/lookup",
	summary = "An account by its address",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:accounts",
)]
fn lookup( c: &Ctx , p: Params ) -> Result<Value> {
	let acct = p.text( "acct" ).unwrap_or_default();
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let found = accounts::by_acct( cx , &acct )?
			.filter( Account::is_shown )
			.ok_or_else( crate::models::social::no_record )?;
		Render::new( cx , viewer )?.account( &found )
	} )
}

/// People by the start of a name, those followed first.
pub fn find( cx: &Cx , viewer: Viewer , query: &str , only_followed: bool , limit: usize ) -> Result<Vec<u64>> {
	let query = query.trim().trim_start_matches( '@' ).to_lowercase();
	if query.is_empty() {
		return Ok( Vec::new() );
	}
	let ( name , domain ) = query.split_once( '@' ).unwrap_or( ( &query , "" ) );
	let mut found = Vec::new();
	for account in accounts::list( cx.tx )? {
		if !account.is_shown() || account.is_server() || !account.domain.starts_with( domain ) {
			continue;
		}
		let shown = account.display_name.to_lowercase();
		let fits = account.username.to_lowercase().starts_with( name )
			|| ( domain.is_empty()
				&& ( shown.starts_with( name ) || shown.split_whitespace().any( |word| word.starts_with( name ) ) ) );
		if !fits {
			continue;
		}
		let ( mut rank , mut hidden ) = ( 2 , false );
		if let Some( own ) = viewer.id() {
			hidden = own != account.id
				&& ( graph::blocks( cx.tx , own , account.id )? || graph::blocks( cx.tx , account.id , own )? );
			if own == account.id || graph::follows( cx.tx , own , account.id )? {
				rank = 0;
			}
		}
		if hidden || ( only_followed && rank != 0 ) {
			continue;
		}
		if account.username.eq_ignore_ascii_case( name ) {
			rank -= 1;
		}
		found.push( ( rank , std::cmp::Reverse( account.followers ) , account.id ) );
	}
	found.sort_unstable();
	Ok( found.into_iter().take( limit ).map( |( _ , _ , id )| id ).collect() )
}

#[route(
	"GET /api/v1/accounts/search",
	summary = "Find people",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:accounts",
)]
fn search( c: &Ctx , p: Params ) -> Result<Value> {
	let query = p.text( "q" ).unwrap_or_default();
	let limit = p.number( "limit" ).unwrap_or( 40 ).clamp( 1 , 80 ) as usize;
	if p.is( "resolve" ) {
		super::search::resolve( c , &query )?;
	}
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let ids = find( cx , viewer , &query , p.is( "following" ) , limit )?;
		Ok( Render::new( cx , viewer )?.accounts( &ids )?.into() )
	} )
}

#[route(
	"GET /api/v1/accounts/{id}/statuses",
	summary = "An account's posts",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:statuses",
)]
fn statuses_of( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let author = accounts::shown( cx.tx , p.id()? )?;
		if p.is( "pinned" ) {
			let mut list = Vec::new();
			for id in &author.pins {
				if let Some( status ) = statuses::get( cx.tx , *id )?
					&& can_see( cx.tx , viewer , &status )?
				{
					list.push( status );
				}
			}
			return Ok( Render::new( cx , viewer )?.statuses( &list )?.into() );
		}
		let wanted = Wanted {
			only_media: p.is( "only_media" ),
			no_replies: p.is( "exclude_replies" ),
			no_reblogs: p.is( "exclude_reblogs" ),
			tagged: p.text( "tagged" ).unwrap_or_default(),
		};
		let page = page( &p , 20 , 40 );
		let list = timelines::account( cx , viewer , author.id , &wanted , &page )?;
		send_statuses( c , cx , viewer , &page , &list )
	} )
}

fn people( c: &Ctx , p: &Params , of: impl FnOnce( &Cx , u64 ) -> Result<Vec<u64>> ) -> Result<Value> {
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let account = accounts::shown( cx.tx , p.id()? )?;
		send_accounts( c , cx , viewer , &page( p , 40 , 80 ) , of( cx , account.id )? )
	} )
}

#[route(
	"GET /api/v1/accounts/{id}/followers",
	summary = "Who follows an account",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:accounts",
)]
fn followers( c: &Ctx , p: Params ) -> Result<Value> {
	people( c , &p , |cx , id| graph::follower_ids( cx.tx , id ) )
}

#[route(
	"GET /api/v1/accounts/{id}/following",
	summary = "Whom an account follows",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
	scope = "read:accounts",
)]
fn following( c: &Ctx , p: Params ) -> Result<Value> {
	people( c , &p , |cx , id| graph::following_ids( cx.tx , id ) )
}

#[route(
	"GET /api/v1/accounts/{id}/lists",
	summary = "The caller's lists an account is on",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:lists",
)]
fn lists_with( c: &Ctx , p: Params ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let found = lists::holding( cx.tx , p.id()? )?;
		let own_lists = found.iter().filter( |list| list.account_id == own.id );
		Ok( own_lists.map( crate::models::social::entities::list ).collect() )
	} )
}

#[route(
	"GET /api/v1/accounts/{id}/featured_tags",
	summary = "Always empty here",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn featured_tags( _c: &Ctx , _p: Params ) -> Result<Value> {
	Ok( json!( [] ) )
}

#[route(
	"GET /api/v1/accounts/relationships",
	summary = "How the caller stands to accounts",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:follows",
)]
fn relationships( c: &Ctx , p: Params ) -> Result<Value> {
	let mut ids = p.numbers( "id" );
	ids.truncate( 80 );
	read( c , |cx| {
		let own = me( c , cx )?;
		let render = Render::new( cx , Viewer::Account( own.id ) )?;
		let mut out = Vec::new();
		for id in ids {
			if accounts::get( cx.tx , id )?.is_some() {
				out.push( render.relationship( own.id , id )? );
			}
		}
		Ok( out.into() )
	} )
}

#[route(
	"GET /api/v1/accounts/familiar_followers",
	summary = "Followers of an account that the caller follows",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:follows",
)]
fn familiar_followers( c: &Ctx , p: Params ) -> Result<Value> {
	let mut ids = p.numbers( "id" );
	ids.truncate( 20 );
	read( c , |cx| {
		let own = me( c , cx )?;
		let render = Render::new( cx , Viewer::Account( own.id ) )?;
		let mut out = Vec::new();
		for id in ids {
			let mut known = Vec::new();
			for follower in graph::follower_ids( cx.tx , id )? {
				if known.len() < 10 && graph::follows( cx.tx , own.id , follower )? {
					known.push( follower );
				}
			}
			out.push( json!( { "id": id.to_string() , "accounts": render.accounts( &known )? } ) );
		}
		Ok( out.into() )
	} )
}

/// Does something to an account and answers how the caller stands to it now.
fn act( c: &Ctx , p: &Params , work: impl FnOnce( &Cx , &Account , &Account ) -> Result<()> ) -> Result<Value> {
	write( c , |cx| {
		let own = me( c , cx )?;
		let other = accounts::require( cx.tx , p.id()? )?;
		work( cx , &own , &other )?;
		Render::new( cx , Viewer::Account( own.id ) )?.relationship( own.id , other.id )
	} )
}

#[route(
	"POST /api/v1/accounts/{id}/follow",
	summary = "Follow an account",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:follows",
)]
fn follow( c: &Ctx , p: Params ) -> Result<Value> {
	let wishes = Wishes {
		reblogs: p.flag( "reblogs" ),
		notify: p.flag( "notify" ),
		languages: p.has( "languages" ).then( || p.list( "languages" ) ),
	};
	act( c , &p , |cx , own , other| graph::follow( cx , own , other , wishes ) )
}

#[route(
	"POST /api/v1/accounts/{id}/mute",
	summary = "Mute an account",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:mutes",
)]
fn mute( c: &Ctx , p: Params ) -> Result<Value> {
	let seconds = p.number( "duration" ).filter( |n| *n > 0 ).and_then( |n| i64::try_from( n ).ok() );
	let mute = Mute {
		notifications: p.flag( "notifications" ).unwrap_or( true ),
		expires_at: seconds.map( |n| Time::now().plus_seconds( n.min( 10 * 365 * 86_400 ) ) ),
	};
	act( c , &p , |cx , own , other| graph::mute( cx , own , other , mute ) )
}

macro_rules! action {
	( $name:ident , $address:literal , $summary:literal , $scope:literal , $work:expr ) => {
		#[route( $address , summary = $summary , tag = "Mastodon" , wire = "mastodon" , scope = $scope )]
		fn $name( c: &Ctx , p: Params ) -> Result<Value> {
			act( c , &p , $work )
		}
	};
}

action!( unfollow , "POST /api/v1/accounts/{id}/unfollow" , "Stop following an account" , "write:follows" , graph::unfollow );
action!( block , "POST /api/v1/accounts/{id}/block" , "Block an account" , "write:blocks" , graph::block );
action!( unblock , "POST /api/v1/accounts/{id}/unblock" , "Unblock an account" , "write:blocks" , graph::unblock );
action!( unmute , "POST /api/v1/accounts/{id}/unmute" , "Unmute an account" , "write:mutes" , graph::unmute );
action!( remove_follower , "POST /api/v1/accounts/{id}/remove_from_followers" , "Remove a follower" , "write:follows",
	|cx , own , other| graph::reject( cx , other , own ).map( |_| () ) );
action!( authorize , "POST /api/v1/follow_requests/{id}/authorize" , "Accept a follow request" , "write:follows",
	|cx , own , other| match graph::accept( cx , other , own )? {
		Some( _ ) => Ok( () ),
		None => Err( crate::models::social::no_record().into() ),
	} );
action!( reject , "POST /api/v1/follow_requests/{id}/reject" , "Refuse a follow request" , "write:follows",
	|cx , own , other| match graph::request_of( cx.tx , other.id , own.id )? {
		Some( _ ) => graph::reject( cx , other , own ).map( |_| () ),
		None => Err( crate::models::social::no_record().into() ),
	} );

fn own_people( c: &Ctx , p: &Params , of: impl FnOnce( &Cx , u64 ) -> Result<Vec<u64>> ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		send_accounts( c , cx , Viewer::Account( own.id ) , &page( p , 40 , 80 ) , of( cx , own.id )? )
	} )
}

#[route(
	"GET /api/v1/follow_requests",
	summary = "Who asks to follow the caller",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:follows",
)]
fn follow_requests( c: &Ctx , p: Params ) -> Result<Value> {
	own_people( c , &p , |cx , own| graph::requester_ids( cx.tx , own ) )
}

#[route(
	"GET /api/v1/blocks",
	summary = "Whom the caller blocks",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:blocks",
)]
fn blocks( c: &Ctx , p: Params ) -> Result<Value> {
	own_people( c , &p , |cx , own| graph::blocked_ids( cx.tx , own ) )
}

#[route(
	"GET /api/v1/mutes",
	summary = "Whom the caller mutes",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:mutes",
)]
fn mutes( c: &Ctx , p: Params ) -> Result<Value> {
	own_people( c , &p , |cx , own| graph::muted_ids( cx.tx , own ) )
}

#[route(
	"GET /api/v1/domain_blocks",
	summary = "The servers the caller blocks",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:blocks",
)]
fn domain_blocks( c: &Ctx ) -> Result<Value> {
	read( c , |cx| Ok( graph::blocked_domains( cx.tx , me( c , cx )?.id )?.into() ) )
}

#[route(
	"POST /api/v1/domain_blocks",
	summary = "Block a server for the caller",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:blocks",
)]
fn block_domain( c: &Ctx , p: Params ) -> Result<Value> {
	let domain = p.text( "domain" ).unwrap_or_default();
	write( c , |cx| {
		graph::block_domain( cx , &me( c , cx )? , &domain )?;
		Ok( json!( {} ) )
	} )
}

#[route(
	"DELETE /api/v1/domain_blocks",
	summary = "Unblock a server for the caller",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:blocks",
)]
fn unblock_domain( c: &Ctx , p: Params ) -> Result<Value> {
	let domain = p.text( "domain" ).unwrap_or_default();
	write( c , |cx| {
		graph::unblock_domain( cx , &me( c , cx )? , &domain )?;
		Ok( json!( {} ) )
	} )
}

#[route(
	"POST /api/v1/reports",
	summary = "Report an account",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:reports",
)]
fn report( c: &Ctx , p: Params ) -> Result<Value> {
	let report = Report {
		target: p.number( "account_id" ).ok_or_else( crate::models::social::no_record )?,
		statuses: p.numbers( "status_ids" ),
		comment: p.text( "comment" ).unwrap_or_default(),
		category: p.text( "category" ).unwrap_or_default(),
		forward: p.is( "forward" ),
		..Report::default()
	};
	write( c , |cx| {
		let own = me( c , cx )?;
		let made = reports::create( cx , &own , report )?;
		Render::new( cx , Viewer::Account( own.id ) )?.report( &made )
	} )
}
