use macros::{ route , schema };

use super::sign_in::{ audit_as , finish };
use super::types::*;
use crate::errors::Result;
use crate::http::Ctx;
use crate::models::owner::{ self , Act };
use crate::models::sessions::SignIn as Entered;
use crate::models::view_links::{ self as model , NewViewLink };
use crate::security;
use crate::time::Time;
use serde_json::json;

use crate::logs::Kind;

/// A link as the API shows it (AUTH-62).
pub( super ) fn row_of( link: &model::ViewLink ) -> ViewLink {
	ViewLink {
		auto_open: link.auto_open,
		created_at: link.created_at.unwrap_or_else( Time::now ),
		created_by: link.created_by,
		expires_at: link.expires_at,
		id: link.id.clone(),
		label: link.label.clone(),
		last_used_at: link.last_used_at,
		live: link.is_live(),
		max_uses: u64::from( link.max_uses ),
		revoked_at: link.revoked_at,
		show_banner: link.show_banner,
		user_id: link.user_id,
		uses: u64::from( link.uses ),
	}
}

/// What a request to make a link asked for.
struct Asked {
	auto_open: Option<bool>,
	expires_in_minutes: Option<u64>,
	label: Option<String>,
	max_uses: Option<u64>,
	show_banner: Option<bool>,
}

fn new_link( asked: Asked ) -> NewViewLink {
	let wide = |value: Option<u64>| value.map( |n| i64::try_from( n ).unwrap_or( i64::MAX ) );
	NewViewLink {
		label: asked.label.unwrap_or_default(),
		max_uses: wide( asked.max_uses ),
		expires_in_minutes: wide( asked.expires_in_minutes ),
		show_banner: asked.show_banner.unwrap_or( false ),
		auto_open: asked.auto_open.unwrap_or( false ),
	}
}

/// Makes a link for `user_id` and says so in the log.
fn make( c: &Ctx , user_id: u64 , asked: Asked , kind_admin: bool ) -> Result<( ViewLink , String )> {
	let by = c.actor()?.by();
	let scope = c.scope()?;
	let new = new_link( asked );
	let made = scope.store.write( |tx| model::create( tx , &by , user_id , new ) )?;
	let link = row_of( &made.link );
	let kind = if kind_admin { Kind::Admin } else { Kind::Auth };
	c.audit(
		kind,
		"view link created",
		json!( {
			"user_id": user_id , "link_id": link.id , "label": link.label , "max_uses": link.max_uses,
			"expires_at": link.expires_at , "show_banner": link.show_banner , "auto_open": link.auto_open,
		} ),
	);
	Ok( ( link , format!( "/view/{}.{}" , scope.id , made.credential ) ) )
}

/// Ends a link and says so in the log.
fn end( c: &Ctx , user_id: u64 , link_id: &str , kind_admin: bool ) -> Result<( ViewLink , u64 )> {
	let by = c.actor()?.by();
	let ( link , ended ) = c.store()?.write( |tx| model::revoke( tx , &by , user_id , link_id ) )?;
	let kind = if kind_admin { Kind::Admin } else { Kind::Auth };
	c.audit(
		kind,
		"view link revoked",
		json!( { "user_id": user_id , "link_id": link_id , "ended": ended } ),
	);
	Ok( ( row_of( &link ) , ended as u64 ) )
}

/// The account's links, after the ladder says the caller may see them.
fn links_of( c: &Ctx , user_id: u64 ) -> Result<Vec<ViewLink>> {
	let by = c.actor()?.by();
	c.store()?.read( |tx| {
		owner::guard_id( tx , &by , user_id , Act::Other )?;
		Ok( model::list( tx , user_id )?.iter().map( row_of ).collect() )
	} )
}

#[schema]
pub struct ListMyViewLinksOut {
	/// Newest first, revoked and expired ones included for 30 days.
	pub links: Vec<ViewLink>,
}

#[route(
	"GET /api/account/view-links",
	summary = "Your view links",
	tag = "Account",
	access = SESSION_ONLY,
)]
fn list_my_view_links( c: &Ctx ) -> Result<ListMyViewLinksOut> {
	Ok( ListMyViewLinksOut { links: links_of( c , c.user_id()? )? } )
}

#[schema]
pub struct CreateMyViewLinkIn {
	/// Open the view as soon as the link is visited, without the visitor pressing Open view. Needs
	/// max_uses 0 (unlimited). Default false.
	#[field( omit )]
	pub auto_open: Option<bool>,
	/// 0 never expires. Default 10080 (7 days).
	#[field(
		omit,
		nullable,
		minimum = 0,
		maximum = 525600,
		error = "label must be at most 80 characters, max_uses 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"
	)]
	pub expires_in_minutes: Option<u64>,
	/// What the link is for, shown in the list of links. At most 80 characters.
	#[field(
		omit,
		max_length = 80,
		error = "label must be at most 80 characters, max_uses 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"
	)]
	pub label: Option<String>,
	/// Visits the link allows: 1-1000, or 0 (the default) for unlimited.
	#[field(
		omit,
		nullable,
		minimum = 0,
		maximum = 1000,
		error = "label must be at most 80 characters, max_uses 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"
	)]
	pub max_uses: Option<u64>,
	/// Show the visitor a banner saying whose account this is, read-only, with a Stop viewing
	/// button. Default false: the view is read-only either way, with nothing saying so.
	#[field( omit )]
	pub show_banner: Option<bool>,
}

#[schema]
pub struct CreateMyViewLinkOut {
	pub link: ViewLink,
	/// Path of the view link. Anyone holding it sees the account read-only: treat it like a
	/// password. Shown only now.
	pub view_path: String,
}

/// A link that shows your account to whoever opens it, read-only, with no sign-in. It lasts 7 days
/// and any number of visits unless you say otherwise. The path is shown only now.
#[route(
	"POST /api/account/view-links",
	summary = "Make a view link to your account",
	tag = "Account",
	access = SESSION_ONLY,
)]
fn create_my_view_link( c: &Ctx , input: CreateMyViewLinkIn ) -> Result<CreateMyViewLinkOut> {
	let asked = Asked {
		auto_open: input.auto_open,
		expires_in_minutes: input.expires_in_minutes,
		label: input.label,
		max_uses: input.max_uses,
		show_banner: input.show_banner,
	};
	let ( link , view_path ) = make( c , c.user_id()? , asked , false )?;
	Ok( CreateMyViewLinkOut { link , view_path } )
}

#[schema]
pub struct RevokeMyViewLinkIn {
	/// The link's id, from the list of the account's view links.
	#[field( path , min_length = 1 , max_length = 64 , error = "invalid link id" )]
	pub link_id: String,
}

#[schema]
pub struct RevokeMyViewLinkOut {
	/// Views it had open, now ended.
	pub ended: u64,
	pub link: ViewLink,
}

/// The link stops working, and every view it has open ends.
#[route(
	"POST /api/account/view-links/{link_id}/revoke",
	summary = "Stop one of your view links",
	tag = "Account",
	access = SESSION_ONLY,
	errors = [ 404 ],
)]
fn revoke_my_view_link( c: &Ctx , input: RevokeMyViewLinkIn ) -> Result<RevokeMyViewLinkOut> {
	let ( link , ended ) = end( c , c.user_id()? , &input.link_id , false )?;
	Ok( RevokeMyViewLinkOut { ended , link } )
}

#[schema]
pub struct ListUserViewLinksIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
}

#[schema]
pub struct ListUserViewLinksOut {
	/// Newest first, revoked and expired ones included for 30 days.
	pub links: Vec<ViewLink>,
}

/// The account's view links, newest first, with what each allows and whether it still opens the
/// account. Revoked and expired ones stay listed for 30 days.
#[route(
	"GET /api/admin/users/{user_id}/view-links",
	summary = "An account's view links",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 ],
	mcp = "admin_list_view_links",
)]
fn list_user_view_links( c: &Ctx , input: ListUserViewLinksIn ) -> Result<ListUserViewLinksOut> {
	Ok( ListUserViewLinksOut { links: links_of( c , input.user_id )? } )
}

#[schema]
pub struct CreateUserViewLinkIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// Open the view as soon as the link is visited, without the visitor pressing Open view. Needs
	/// max_uses 0 (unlimited). Default false.
	#[field( omit )]
	pub auto_open: Option<bool>,
	/// 0 never expires. Default 10080 (7 days).
	#[field(
		omit,
		nullable,
		minimum = 0,
		maximum = 525600,
		error = "label must be at most 80 characters, max_uses 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"
	)]
	pub expires_in_minutes: Option<u64>,
	/// What the link is for, shown in the list of links. At most 80 characters.
	#[field(
		omit,
		max_length = 80,
		error = "label must be at most 80 characters, max_uses 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"
	)]
	pub label: Option<String>,
	/// Visits the link allows: 1-1000, or 0 (the default) for unlimited.
	#[field(
		omit,
		nullable,
		minimum = 0,
		maximum = 1000,
		error = "label must be at most 80 characters, max_uses 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"
	)]
	pub max_uses: Option<u64>,
	/// Show the visitor a banner saying whose account this is, read-only, with a Stop viewing
	/// button. Default false: the view is read-only either way, with nothing saying so.
	#[field( omit )]
	pub show_banner: Option<bool>,
}

#[schema]
pub struct CreateUserViewLinkOut {
	pub link: ViewLink,
	/// Path of the view link. Anyone holding it sees the account read-only: treat it like a
	/// password. Shown only now.
	pub view_path: String,
}

/// A link that shows the account to whoever opens it, read-only, with no sign-in: what the person
/// sees, minus their sign-in settings. It lasts 7 days and any number of visits unless you say
/// otherwise. The owner rule applies; an owner seat and a service account have none. The path is
/// shown only now.
#[route(
	"POST /api/admin/users/{user_id}/view-links",
	summary = "Make a view link to an account",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 , 409 ],
	mcp = "admin_create_view_link",
	call = with_view_url,
)]
fn create_user_view_link( c: &Ctx , input: CreateUserViewLinkIn ) -> Result<CreateUserViewLinkOut> {
	let asked = Asked {
		auto_open: input.auto_open,
		expires_in_minutes: input.expires_in_minutes,
		label: input.label,
		max_uses: input.max_uses,
		show_banner: input.show_banner,
	};
	let ( link , view_path ) = make( c , input.user_id , asked , true )?;
	Ok( CreateUserViewLinkOut { link , view_path } )
}

#[schema]
pub struct RevokeUserViewLinkIn {
	/// The account's id, from GET /api/admin/users (admin_list_users over MCP).
	#[field( path , minimum = 1 , error = "invalid user id" )]
	pub user_id: u64,
	/// The link's id, from the list of the account's view links.
	#[field( path , min_length = 1 , max_length = 64 , error = "invalid link id" )]
	pub link_id: String,
}

#[schema]
pub struct RevokeUserViewLinkOut {
	/// Views it had open, now ended.
	pub ended: u64,
	pub link: ViewLink,
}

/// The link stops working, and every view it has open ends. The owner rule applies.
#[route(
	"POST /api/admin/users/{user_id}/view-links/{link_id}/revoke",
	summary = "Stop an account's view link",
	tag = "Admin",
	role = ADMIN,
	errors = [ 404 ],
	mcp = "admin_revoke_view_link",
	destructive,
)]
fn revoke_user_view_link( c: &Ctx , input: RevokeUserViewLinkIn ) -> Result<RevokeUserViewLinkOut> {
	let ( link , ended ) = end( c , input.user_id , &input.link_id , true )?;
	Ok( RevokeUserViewLinkOut { ended , link } )
}

#[schema]
pub struct RedeemViewLinkIn {
	#[field( omit )]
	pub auto: Option<bool>,
	pub credential: String,
}

#[schema]
pub struct RedeemViewLinkOut {
	pub ok: bool,
}

/// Opens the account a view link shows, read-only, in this browser. Any session the browser held
/// ends first. A view never asks for a two-factor code: it can change nothing. With auto, a link
/// made without auto_open answers 409 and spends nothing.
#[route(
	"POST /api/view",
	summary = "Open a view link",
	tag = "Sign-in",
	access = PUBLIC,
	errors = [ 409 ],
)]
fn redeem_view_link( c: &Ctx , input: RedeemViewLinkIn ) -> Result<RedeemViewLinkOut> {
	let refused = || crate::errors::invalid( "invalid view link" );
	let Some( ( scope , credential ) ) = security::open_scope( &c.app , &input.credential )? else {
		return Err( refused().into() );
	};
	let scope = c.bind( scope );
	let policy = security::policy( &c.config() );
	let auto = input.auto.unwrap_or( false );
	let opened = match model::redeem( &scope.store , &policy , credential , auto , None ) {
		Ok( opened ) => opened,
		Err( err ) => {
			let spent_nothing = crate::errors::as_refusal( &err ).is_some_and( |r| r.status == 400 );
			if spent_nothing {
				audit_as( c , &scope , None , true , "view link refused" , json!( {} ) );
			}
			return Err( err );
		}
	};
	audit_as(
		c,
		&scope,
		Some( &opened.user ),
		false,
		"view link used",
		json!( { "link_id": opened.link.id , "ip": c.ip.to_string() } ),
	);
	finish( c , &scope , &Entered::Session( opened.created ) )?;
	Ok( RedeemViewLinkOut { ok: true } )
}

/// The tool answers with the whole address beside the path.
fn with_view_url( c: &Ctx , input: CreateUserViewLinkIn ) -> Result<serde_json::Value> {
	crate::mcp::with_address( c , create_user_view_link( c , input )? , "view_path" , "view_url" )
}
