//! What a moderator does: reports, and accounts that are hidden or kept out
//! of the public timelines.

use macros::{ route , schema };
use serde_json::{ Value , json };

use super::{ read , write };
use crate::errors::{ Result , invalid };
use crate::http::Ctx;
use crate::logs::Kind;
use crate::models::social::entities::Render;
use crate::models::social::reports::{ self , Report };
use crate::models::social::visibility::Viewer;
use crate::models::social::{ Cx , accounts , statuses };
use crate::time::Time;

#[schema]
pub struct ModeratedReport {
	pub id: String,
	pub comment: String,
	#[field( one_of = [ "spam" , "legal" , "violation" , "other" ] )]
	pub category: String,
	pub created_at: Option<Time>,
	pub resolved_at: Option<Time>,
	/// Who reported it, as Mastodon's Account.
	pub from: Value,
	/// Who it is about, as Mastodon's Account.
	pub target: Value,
	pub suspended: bool,
	pub silenced: bool,
	/// The posts it is about, as text.
	pub posts: Vec<ReportedPost>,
}

#[schema]
pub struct ReportedPost {
	pub id: String,
	pub text: String,
	pub url: String,
}

#[schema]
pub struct ModeratedReports {
	pub reports: Vec<ModeratedReport>,
}

fn shown( cx: &Cx , report: &Report ) -> Result<ModeratedReport> {
	let render = Render::new( cx , Viewer::Anonymous )?;
	let account = |id: u64| -> Result<Value> {
		Ok( match accounts::get( cx.tx , id )? {
			Some( account ) => render.account( &account )?,
			None => Value::Null,
		} )
	};
	let target = accounts::get( cx.tx , report.target )?;
	let mut posts = Vec::new();
	for id in &report.statuses {
		// A moderator sees what was reported to them, and nothing around it.
		if let Some( status ) = statuses::get( cx.tx , *id )? {
			posts.push( ReportedPost {
				id: status.id.to_string(),
				text: status.words(),
				url: match &target {
					Some( author ) => crate::models::social::entities::status_url( cx , author , &status ),
					None => String::new(),
				},
			} );
		}
	}
	Ok( ModeratedReport {
		id: report.id.to_string(),
		comment: report.comment.clone(),
		category: report.category.clone(),
		created_at: report.created_at,
		resolved_at: report.resolved_at,
		from: account( report.from )?,
		target: account( report.target )?,
		suspended: target.as_ref().is_some_and( |own| own.suspended_at.is_some() ),
		silenced: target.as_ref().is_some_and( |own| own.silenced_at.is_some() ),
		posts,
	} )
}

#[route(
	"GET /api/admin/social/reports",
	summary = "What people reported",
	tag = "Moderation",
	access = SESSION_ONLY,
	role = ADMIN,
)]
fn list_reports( c: &Ctx ) -> Result<ModeratedReports> {
	read( c , |cx| {
		let reports: Result<Vec<_>> =
			reports::list( cx.tx )?.iter().map( |report| shown( cx , report ) ).collect();
		Ok( ModeratedReports { reports: reports? } )
	} )
}

fn id_of( text: &str ) -> Result<u64> {
	text.parse().map_err( |_| invalid( "bad_id" ).into() )
}

#[schema]
pub struct CloseReportIn {
	#[field( path )]
	pub id: String,
	/// true opens it again.
	#[field( omit )]
	pub open: Option<bool>,
}

#[route(
	"POST /api/admin/social/reports/{id}/close",
	summary = "Close a report",
	tag = "Moderation",
	access = SESSION_ONLY,
	role = ADMIN,
)]
fn close_report( c: &Ctx , input: CloseReportIn ) -> Result<ModeratedReport> {
	let ( id , by ) = ( id_of( &input.id )? , c.user_id()? );
	let open = input.open.unwrap_or( false );
	let report = write( c , |cx| shown( cx , &reports::close( cx.tx , id , by , open )? ) )?;
	c.audit( Kind::Admin , if open { "report reopened" } else { "report closed" } , json!( { "report_id": input.id } ) );
	Ok( report )
}

#[schema]
pub struct LimitedAccount {
	pub id: String,
	pub acct: String,
	pub display_name: String,
	pub suspended: bool,
	pub silenced: bool,
}

#[schema]
pub struct LimitedAccounts {
	pub accounts: Vec<LimitedAccount>,
}

fn limited( account: &crate::models::social::Account ) -> LimitedAccount {
	LimitedAccount {
		id: account.id.to_string(),
		acct: account.acct(),
		display_name: account.shown_name().to_string(),
		suspended: account.suspended_at.is_some(),
		silenced: account.silenced_at.is_some(),
	}
}

#[route(
	"GET /api/admin/social/limited",
	summary = "Accounts a moderator suspended or silenced",
	tag = "Moderation",
	access = SESSION_ONLY,
	role = ADMIN,
)]
fn list_limited( c: &Ctx ) -> Result<LimitedAccounts> {
	read( c , |cx| {
		let all = accounts::list( cx.tx )?;
		let found = all.iter().filter( |own| own.suspended_at.is_some() || own.silenced_at.is_some() );
		Ok( LimitedAccounts { accounts: found.map( limited ).collect() } )
	} )
}

#[schema]
pub struct LimitAccountIn {
	#[field( path )]
	pub id: String,
	/// Hides the account and everything it posted. It can post no more.
	#[field( omit )]
	pub suspended: Option<bool>,
	/// Keeps its posts out of the public timelines.
	#[field( omit )]
	pub silenced: Option<bool>,
}

#[route(
	"POST /api/admin/social/accounts/{id}/limit",
	summary = "Suspend or silence an account, or stop",
	tag = "Moderation",
	access = SESSION_ONLY,
	role = ADMIN,
)]
fn limit_account( c: &Ctx , input: LimitAccountIn ) -> Result<LimitedAccount> {
	let id = id_of( &input.id )?;
	let account = write( c , |cx| {
		let mut account = accounts::require( cx.tx , id )?;
		if let Some( on ) = input.suspended {
			account = reports::suspend( cx , id , on )?;
		}
		if let Some( on ) = input.silenced {
			account = reports::silence( cx , id , on )?;
		}
		Ok( account )
	} )?;
	c.audit(
		Kind::Admin,
		"account limited",
		json!( { "account": account.acct() , "suspended": input.suspended , "silenced": input.silenced } ),
	);
	Ok( limited( &account ) )
}

#[schema]
pub struct RemovePostIn {
	#[field( path )]
	pub id: String,
}

#[schema]
pub struct RemovedPost {
	pub ok: bool,
}

#[route(
	"POST /api/admin/social/posts/{id}/remove",
	summary = "Remove someone's post",
	tag = "Moderation",
	access = SESSION_ONLY,
	role = ADMIN,
)]
fn remove_post( c: &Ctx , input: RemovePostIn ) -> Result<RemovedPost> {
	let id = id_of( &input.id )?;
	let status = write( c , |cx| reports::remove_status( cx , id ) )?;
	c.audit(
		Kind::Admin,
		"post removed",
		json!( { "post_id": input.id , "account_id": status.account_id.to_string() } ),
	);
	Ok( RemovedPost { ok: true } )
}
