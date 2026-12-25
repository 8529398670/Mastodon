//! What this server is, for an app that has only its address.

use macros::route;
use serde_json::{ Value , json };

use super::{ me , read , viewer , write };
use crate::errors::Result;
use crate::http::Ctx;
use crate::http::wire::Params;
use crate::models::social::entities::{ DEFAULT_HEADER , Render , maybe_iso };
use crate::models::social::{ Account , Mode , accounts , media , notifications , polls };

/// The version of Mastodon whose API this is. Apps decide by it what to offer.
const SPEAKS: &str = "4.3.0";

fn version() -> String {
	format!( "{SPEAKS} (compatible; {})" , crate::app_info::build().version )
}

fn configuration( c: &Ctx , mode: Mode ) -> Value {
	let social = &c.config().social;
	json!( {
		"urls": { "streaming": c.base_url().replacen( "http" , "ws" , 1 ) },
		"accounts": { "max_featured_tags": 0 , "max_pinned_statuses": 5 },
		"statuses": {
			"max_characters": social.max_characters,
			"max_media_attachments": 4,
			"characters_reserved_per_url": 23,
		},
		"media_attachments": {
			"supported_mime_types": media::TYPES,
			"image_size_limit": social.max_image_bytes,
			"image_matrix_limit": media::MAX_PIXELS,
			"video_size_limit": social.max_video_bytes,
			"video_frame_rate_limit": 120,
			"video_matrix_limit": 8_294_400,
			"description_limit": media::MAX_DESCRIPTION,
		},
		"polls": {
			"max_options": polls::MAX_OPTIONS,
			"max_characters_per_option": polls::MAX_OPTION,
			"min_expiration": polls::SHORTEST,
			"max_expiration": polls::LONGEST,
		},
		"translation": { "enabled": false },
		// Not Mastodon's: whether a public profile has a search box.
		"search": { "signed_out_posts": social.public_pages && social.public_search },
		"vapid": { "public_key": "" },
		"timelines_access": {
			"live_feeds": { "local": "authenticated" , "remote": "authenticated" },
		},
		"limited_federation": mode == Mode::Allowlist,
	} )
}

#[route(
	"GET /api/v2/instance",
	summary = "This server",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn instance_v2( c: &Ctx ) -> Result<Value> {
	let config = c.config();
	read( c , |cx| {
		Ok( json!( {
			"domain": cx.env.domain,
			"title": config.app.name,
			"version": version(),
			"source_url": config.app.repo,
			"description": "",
			"usage": { "users": { "active_month": accounts::count_local( cx.tx )? } },
			"thumbnail": { "url": format!( "{}{DEFAULT_HEADER}" , cx.env.base ) , "blurhash": null , "versions": {} },
			"icon": [],
			"languages": [ "en" ],
			"configuration": configuration( c , cx.env.mode ),
			"registrations": { "enabled": false , "approval_required": true , "message": null , "url": null },
			"api_versions": { "mastodon": 2 },
			"contact": { "email": "" , "account": null },
			"rules": [],
		} ) )
	} )
}

#[route(
	"GET /api/v1/instance",
	summary = "This server, for older apps",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn instance_v1( c: &Ctx ) -> Result<Value> {
	let config = c.config();
	read( c , |cx| {
		let statuses: u64 = accounts::list( cx.tx )?
			.iter()
			.filter( |account| account.is_local() )
			.map( |account| account.statuses )
			.sum();
		Ok( json!( {
			"uri": cx.env.domain,
			"title": config.app.name,
			"short_description": "",
			"description": "",
			"email": "",
			"version": version(),
			"urls": { "streaming_api": cx.env.base.replacen( "http" , "ws" , 1 ) },
			"stats": {
				"user_count": accounts::count_local( cx.tx )?,
				"status_count": statuses,
				"domain_count": crate::federation::servers::count( cx.tx )?,
			},
			"thumbnail": format!( "{}{DEFAULT_HEADER}" , cx.env.base ),
			"languages": [ "en" ],
			"registrations": false,
			"approval_required": true,
			"invites_enabled": false,
			"configuration": configuration( c , cx.env.mode ),
			"contact_account": null,
			"rules": [],
		} ) )
	} )
}

/// Lists an app asks for that this server has nothing for.
macro_rules! nothing {
	( $name:ident , $address:literal , $access:ident ) => {
		#[route(
			$address,
			summary = "Always empty here",
			tag = "Mastodon",
			access = $access,
			wire = "mastodon",
		)]
		fn $name( _c: &Ctx ) -> Result<Value> {
			Ok( json!( [] ) )
		}
	};
}

nothing!( rules , "GET /api/v1/instance/rules" , PUBLIC );
nothing!( emojis , "GET /api/v1/custom_emojis" , PUBLIC );
nothing!( announcements , "GET /api/v1/announcements" , SIGNED );
nothing!( trending , "GET /api/v1/trends" , PUBLIC );
nothing!( trending_tags , "GET /api/v1/trends/tags" , PUBLIC );
nothing!( trending_statuses , "GET /api/v1/trends/statuses" , PUBLIC );
nothing!( trending_links , "GET /api/v1/trends/links" , PUBLIC );
nothing!( suggestions_v1 , "GET /api/v1/suggestions" , SIGNED );
nothing!( endorsements , "GET /api/v1/endorsements" , SIGNED );
nothing!( featured_tags , "GET /api/v1/featured_tags" , SIGNED );

#[route(
	"GET /api/v1/instance/extended_description",
	summary = "More about this server",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn extended_description( _c: &Ctx ) -> Result<Value> {
	Ok( json!( { "updated_at": null , "content": "" } ) )
}

#[route(
	"GET /api/v1/instance/peers",
	summary = "The servers this one knows",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn peers( c: &Ctx ) -> Result<Value> {
	read( c , |cx| {
		viewer( c , cx )?;
		if !cx.env.federates() {
			return Ok( json!( [] ) );
		}
		Ok( crate::federation::servers::known( cx.tx )?.into() )
	} )
}

/// People here someone may like to follow.
#[route(
	"GET /api/v2/suggestions",
	summary = "People to follow",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read",
)]
fn suggestions( c: &Ctx ) -> Result<Value> {
	directory_of( c , true , 40 , |account| json!( { "source": "staff" , "sources": [ "featured" ] , "account": account } ) )
}

#[route(
	"GET /api/v1/directory",
	summary = "People here",
	tag = "Mastodon",
	access = PUBLIC,
	wire = "mastodon",
)]
fn directory( c: &Ctx , p: Params ) -> Result<Value> {
	let limit = p.number( "limit" ).unwrap_or( 40 ).clamp( 1 , 80 ) as usize;
	directory_of( c , false , limit , |account| account )
}

fn directory_of( c: &Ctx , only_new: bool , limit: usize , shape: impl Fn( Value ) -> Value ) -> Result<Value> {
	read( c , |cx| {
		let viewer = viewer( c , cx )?;
		let mut people: Vec<Account> = Vec::new();
		for account in accounts::list( cx.tx )? {
			let is_new = match viewer.id() {
				Some( own ) if only_new => {
					own != account.id
						&& !crate::models::social::graph::follows( cx.tx , own , account.id )?
						&& !crate::models::social::graph::hides( cx.tx , own , &account )?
				}
				_ => true,
			};
			if account.is_local() && account.is_shown() && account.discoverable && is_new {
				people.push( account );
			}
		}
		people.sort_by_key( |account| std::cmp::Reverse( account.last_status_at ) );
		people.truncate( limit );
		let render = Render::new( cx , viewer )?;
		let shown: Result<Vec<Value>> =
			people.iter().map( |account| Ok( shape( render.account( account )? ) ) ).collect();
		Ok( shown?.into() )
	} )
}

#[route(
	"GET /api/v1/preferences",
	summary = "How someone posts and reads",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:accounts",
)]
fn preferences( c: &Ctx ) -> Result<Value> {
	read( c , |cx| {
		let own = me( c , cx )?;
		let language = ( !own.default_language.is_empty() ).then_some( own.default_language );
		Ok( json!( {
			"posting:default:visibility": own.default_visibility.as_str(),
			"posting:default:sensitive": own.default_sensitive,
			"posting:default:language": language,
			"reading:expand:media": "default",
			"reading:expand:spoilers": false,
			"reading:autoplay:gifs": false,
		} ) )
	} )
}

fn markers_json( own: &notifications::Markers ) -> Value {
	let mut out = serde_json::Map::new();
	for ( name , marker ) in [ ( "home" , &own.home ) , ( "notifications" , &own.notifications ) ] {
		if let Some( marker ) = marker {
			out.insert( name.into() , json!( {
				"last_read_id": marker.last_read_id.to_string(),
				"version": marker.version,
				"updated_at": maybe_iso( marker.updated_at ),
			} ) );
		}
	}
	out.into()
}

#[route(
	"GET /api/v1/markers",
	summary = "How far someone has read",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "read:statuses",
)]
fn markers( c: &Ctx ) -> Result<Value> {
	read( c , |cx| Ok( markers_json( &notifications::markers( cx.tx , me( c , cx )?.id )? ) ) )
}

#[route(
	"POST /api/v1/markers",
	summary = "Remember how far someone has read",
	tag = "Mastodon",
	wire = "mastodon",
	scope = "write:statuses",
)]
fn set_markers( c: &Ctx , p: Params ) -> Result<Value> {
	let at = |name: &str| p.inner( name ).and_then( |inner| inner.number( "last_read_id" ) );
	write( c , |cx| {
		let own = me( c , cx )?;
		Ok( markers_json( &notifications::mark_read( cx.tx , own.id , at( "home" ) , at( "notifications" ) )? ) )
	} )
}
