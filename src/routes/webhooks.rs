use macros::{ route , schema };
use serde_json::{ Value , json };

use super::paging::{ self , Page , SortKey };
use super::types::*;
use crate::errors::{ Result , conflict };
use crate::http::Ctx;
use crate::logs::Kind;
use crate::models::webhooks::{ self , DeliveryView , Settings , WebhookView };
use crate::time::Time;

fn settings( c: &Ctx ) -> Settings {
	let config = &c.config().webhooks;
	Settings {
		timeout_seconds: config.timeout_seconds.max( 1 ) as u64,
		allow_private_targets: config.allow_private_targets,
	}
}

fn row( view: WebhookView ) -> Webhook {
	Webhook {
		created_at: view.created_at,
		enabled: view.enabled,
		events: view.events,
		id: view.id,
		name: view.name,
		url: view.url,
	}
}

fn delivery( view: DeliveryView ) -> WebhookDelivery {
	WebhookDelivery {
		attempts: u64::from( view.attempts ),
		created_at: view.created_at,
		event: view.event,
		finished_at: view.finished_at,
		id: view.id,
		last_error: view.last_error,
		last_status: view.last_status.map( u64::from ),
		next_attempt_at: view.next_attempt_at,
		status: view.status,
	}
}

/// Writes down what the owner did to an endpoint. Never the url, which can
/// hold a token of its own.
#[allow( unused_variables )]
fn note( c: &Ctx , message: &str , detail: Value ) {
	c.audit( Kind::Admin , message , detail );
}

#[schema]
pub struct ListWebhooksIn {
	#[field( flatten )]
	pub page: Page,
	/// Keep webhooks whose name or address contains this, in any case.
	#[field( query )]
	pub q: Option<String>,
	/// Field to sort the whole list by. Rows without it go last.
	#[field( query , one_of = [ "name" , "url" , "enabled" ] )]
	pub sort: Option<String>,
	/// Default asc.
	#[field( query , one_of = [ "asc" , "desc" ] , error = "dir must be asc or desc" )]
	pub dir: Option<String>,
}

#[schema]
pub struct ListWebhooksOut {
	/// Offset of the next page, or null on the last one.
	pub next: Option<u64>,
	pub total: u64,
	pub webhooks: Vec<Webhook>,
}

#[route(
	"GET /api/owner/webhooks",
	summary = "Webhooks",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
)]
fn list_webhooks( c: &Ctx , input: ListWebhooksIn ) -> Result<ListWebhooksOut> {
	let hooks = c.store()?.read( webhooks::list )?;
	let mut rows: Vec<Webhook> = hooks.iter().map( |hook| row( hook.view() ) ).collect();
	rows.retain( |row| paging::contains( input.q.as_deref() , &[ &row.name , &row.url ] ) );
	match input.sort.as_deref() {
		None => rows.sort_by( |a , b| a.created_at.cmp( &b.created_at ) ),
		Some( by ) => paging::sort_rows( &mut rows , input.dir.as_deref() , |row| match by {
			"url" => SortKey::text( &row.url ),
			"enabled" => SortKey::Number( f64::from( u8::from( row.enabled ) ) ),
			_ => SortKey::text( &row.name ),
		} ),
	}
	let cut = input.page.cut( rows );
	Ok( ListWebhooksOut { next: cut.next , total: cut.total , webhooks: cut.rows } )
}

#[schema]
pub struct CreateWebhookIn {
	#[field(
		min_items = 1,
		error = "name must be 1-80 characters, the url at most 2000, and at least one known event picked"
	)]
	pub events: Vec<String>,
	#[field(
		min_length = 1,
		max_length = 80,
		error = "name must be 1-80 characters, the url at most 2000, and at least one known event picked"
	)]
	pub name: String,
	#[field(
		min_length = 1,
		max_length = 2000,
		error = "name must be 1-80 characters, the url at most 2000, and at least one known event picked"
	)]
	pub url: String,
}

#[schema]
pub struct CreateWebhookOut {
	pub created_at: Time,
	pub enabled: bool,
	pub events: Vec<String>,
	pub id: String,
	pub name: String,
	/// Shown in this response only.
	pub secret: String,
	pub url: String,
}

#[route(
	"POST /api/owner/webhooks",
	summary = "Create a webhook",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
	status = 201,
)]
fn create_webhook( c: &Ctx , input: CreateWebhookIn ) -> Result<CreateWebhookOut> {
	let by = c.actor()?.by();
	let settings = settings( c );
	let made = c
		.store()?
		.write( |tx| webhooks::create( tx , &settings , &by , &input.name , &input.url , &input.events ) )?;
	note( c , "webhook created" , json!( { "webhook_id": made.webhook.id , "name": made.webhook.name } ) );
	let hook = row( made.webhook );
	Ok( CreateWebhookOut {
		created_at: hook.created_at,
		enabled: hook.enabled,
		events: hook.events,
		id: hook.id,
		name: hook.name,
		secret: made.secret,
		url: hook.url,
	} )
}

#[schema]
pub struct ListWebhookEventsOut {
	pub events: Vec<String>,
}

#[route(
	"GET /api/owner/webhooks/events",
	summary = "Events a webhook can ask for",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
)]
fn list_webhook_events( _c: &Ctx ) -> Result<ListWebhookEventsOut> {
	Ok( ListWebhookEventsOut {
		events: webhooks::event::ALL.iter().map( |name| name.to_string() ).collect(),
	} )
}

#[schema]
pub struct DeleteWebhookIn {
	/// The webhook's id, from GET /api/owner/webhooks.
	#[field( path )]
	pub webhook_id: String,
}

#[schema]
pub struct DeleteWebhookOut {
	pub ok: bool,
}

#[route(
	"POST /api/owner/webhooks/{webhook_id}/delete",
	summary = "Delete a webhook",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
)]
fn delete_webhook( c: &Ctx , input: DeleteWebhookIn ) -> Result<DeleteWebhookOut> {
	let by = c.actor()?.by();
	c.store()?.write( |tx| webhooks::delete( tx , &by , &input.webhook_id ) )?;
	note( c , "webhook deleted" , json!( { "webhook_id": input.webhook_id } ) );
	Ok( DeleteWebhookOut { ok: true } )
}

#[schema]
pub struct ListWebhookDeliveriesIn {
	/// The webhook's id, from GET /api/owner/webhooks.
	#[field( path )]
	pub webhook_id: String,
	/// Rows to return. Default 200.
	#[field( query , default = 200 , minimum = 1 , maximum = 1000 , error = "limit must be 1-1000" )]
	pub limit: u64,
	/// Rows to skip: the next value of the previous page.
	#[field( query , minimum = 0 , error = "offset must be 0 or more" )]
	pub offset: Option<u64>,
}

#[schema]
pub struct ListWebhookDeliveriesOut {
	pub deliveries: Vec<WebhookDelivery>,
	/// Offset of the next page, or null on the last one.
	pub next: Option<u64>,
	pub total: u64,
}

#[route(
	"GET /api/owner/webhooks/{webhook_id}/deliveries",
	summary = "Recent deliveries",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
)]
fn list_webhook_deliveries(
	c: &Ctx,
	input: ListWebhookDeliveriesIn,
) -> Result<ListWebhookDeliveriesOut> {
	let offset = input.offset.unwrap_or( 0 ) as usize;
	let page = c
		.store()?
		.read( |tx| webhooks::deliveries( tx , &input.webhook_id , input.limit as usize , offset ) )?;
	Ok( ListWebhookDeliveriesOut {
		deliveries: page.rows.into_iter().map( delivery ).collect(),
		next: page.next.map( |next| next as u64 ),
		total: page.total as u64,
	} )
}

#[schema]
pub struct ResendWebhookDeliveryIn {
	/// The webhook's id, from GET /api/owner/webhooks.
	#[field( path )]
	pub webhook_id: String,
	/// The delivery's id, from GET /api/owner/webhooks/{webhook_id}/deliveries.
	#[field( path )]
	pub delivery_id: String,
}

#[schema]
pub struct ResendWebhookDeliveryOut {
	pub ok: bool,
}

/// A new delivery with the same body. The failed one stays listed.
#[route(
	"POST /api/owner/webhooks/{webhook_id}/deliveries/{delivery_id}/resend",
	summary = "Send a failed delivery again",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
	status = 202,
	errors = [ 401 , 409 ],
)]
fn resend_webhook_delivery(
	c: &Ctx,
	input: ResendWebhookDeliveryIn,
) -> Result<ResendWebhookDeliveryOut> {
	let by = c.actor()?.by();
	c.store()?.write( |tx| webhooks::resend( tx , &by , &input.webhook_id , &input.delivery_id ) )?;
	note(
		c,
		"webhook delivery resent",
		json!( { "webhook_id": input.webhook_id , "delivery_id": input.delivery_id } ),
	);
	Ok( ResendWebhookDeliveryOut { ok: true } )
}

#[schema]
pub struct SetWebhookEnabledIn {
	/// The webhook's id, from GET /api/owner/webhooks.
	#[field( path )]
	pub webhook_id: String,
	pub enabled: bool,
}

#[schema]
pub struct SetWebhookEnabledOut {
	pub ok: bool,
}

#[route(
	"POST /api/owner/webhooks/{webhook_id}/enabled",
	summary = "Switch a webhook on or off",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
)]
fn set_webhook_enabled( c: &Ctx , input: SetWebhookEnabledIn ) -> Result<SetWebhookEnabledOut> {
	let by = c.actor()?.by();
	c.store()?.write( |tx| {
		webhooks::set_enabled_for( tx , &by , &input.webhook_id , input.enabled ).map( |_| () )
	} )?;
	note(
		c,
		"webhook enabled set",
		json!( { "webhook_id": input.webhook_id , "enabled": input.enabled } ),
	);
	Ok( SetWebhookEnabledOut { ok: true } )
}

#[schema]
pub struct RenameWebhookIn {
	/// The webhook's id, from GET /api/owner/webhooks.
	#[field( path )]
	pub webhook_id: String,
	/// The name you think it has. Answers 409 if it has another.
	#[field( omit , nullable )]
	pub expect: Option<String>,
	/// 1-80 characters.
	#[field( min_length = 1 , max_length = 80 , error = "name must be 1-80 characters" )]
	pub name: String,
}

#[schema]
pub struct RenameWebhookOut {
	pub name: String,
	pub ok: bool,
}

#[route(
	"POST /api/owner/webhooks/{webhook_id}/rename",
	summary = "Rename a webhook",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
	errors = [ 409 ],
)]
fn rename_webhook( c: &Ctx , input: RenameWebhookIn ) -> Result<RenameWebhookOut> {
	let by = c.actor()?.by();
	let hook = c.store()?.write( |tx| {
		webhooks::rename( tx , &by , &input.webhook_id , &input.name , input.expect.as_deref() )
	} )?;
	note( c , "webhook renamed" , json!( { "webhook_id": hook.id , "name": hook.name } ) );
	Ok( RenameWebhookOut { name: hook.name , ok: true } )
}

#[schema]
pub struct RestoreWebhookIn {
	/// The webhook's id, from GET /api/owner/webhooks.
	#[field( path )]
	pub webhook_id: String,
}

#[route(
	"POST /api/owner/webhooks/{webhook_id}/restore",
	summary = "Undo deleting a webhook",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
	errors = [ 409 ],
)]
fn restore_webhook( c: &Ctx , input: RestoreWebhookIn ) -> Result<Webhook> {
	let by = c.actor()?.by();
	let hook = c.store()?.write( |tx| webhooks::restore( tx , &by , &input.webhook_id ) )?;
	note( c , "webhook restored" , json!( { "webhook_id": hook.id } ) );
	Ok( row( hook.view() ) )
}

#[schema]
pub struct RotateWebhookSecretIn {
	/// The webhook's id, from GET /api/owner/webhooks.
	#[field( path )]
	pub webhook_id: String,
}

#[schema]
pub struct RotateWebhookSecretOut {
	/// Shown only here. The old one has stopped working.
	pub secret: String,
}

#[route(
	"POST /api/owner/webhooks/{webhook_id}/rotate-secret",
	summary = "Replace a webhook's signing secret",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
)]
fn rotate_webhook_secret( c: &Ctx , input: RotateWebhookSecretIn ) -> Result<RotateWebhookSecretOut> {
	let by = c.actor()?.by();
	let made = c.store()?.write( |tx| webhooks::rotate_secret( tx , &by , &input.webhook_id ) )?;
	note( c , "webhook secret rotated" , json!( { "webhook_id": input.webhook_id } ) );
	Ok( RotateWebhookSecretOut { secret: made.secret } )
}

#[schema]
pub struct SetWebhookTargetExpect {
	#[field(
		error = "the url must be at most 2000 characters, with at least one known event picked"
	)]
	pub events: Vec<String>,
	#[field(
		error = "the url must be at most 2000 characters, with at least one known event picked"
	)]
	pub url: String,
}

#[schema]
pub struct SetWebhookTargetIn {
	/// The webhook's id, from GET /api/owner/webhooks.
	#[field( path )]
	pub webhook_id: String,
	#[field(
		min_items = 1,
		error = "the url must be at most 2000 characters, with at least one known event picked"
	)]
	pub events: Vec<String>,
	/// What you think it has now. Answers 409 if it has something else.
	#[field( omit , nullable )]
	pub expect: Option<SetWebhookTargetExpect>,
	/// Checked like a new webhook's.
	#[field(
		min_length = 1,
		max_length = 2000,
		error = "the url must be at most 2000 characters, with at least one known event picked"
	)]
	pub url: String,
}

#[schema]
pub struct SetWebhookTargetOut {
	pub ok: bool,
}

#[route(
	"POST /api/owner/webhooks/{webhook_id}/target",
	summary = "Change a webhook's address and events",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
	errors = [ 409 ],
)]
fn set_webhook_target( c: &Ctx , input: SetWebhookTargetIn ) -> Result<SetWebhookTargetOut> {
	let by = c.actor()?.by();
	let settings = settings( c );
	let events = input.events.clone();
	c.store()?.write( |tx| {
		// The 409 compares the address and the events together (HOOK-15).
		if let Some( expect ) = &input.expect {
			let hook = webhooks::get( tx , &input.webhook_id )?;
			if hook.url != expect.url || hook.events != expect.events {
				return Err(
					conflict( "the webhook was changed somewhere else in the meantime" ).into()
				);
			}
		}
		webhooks::set_target( tx , &settings , &by , &input.webhook_id , &input.url , &input.events , None )
			.map( |_| () )
	} )?;
	note( c , "webhook target changed" , json!( { "webhook_id": input.webhook_id , "events": events } ) );
	Ok( SetWebhookTargetOut { ok: true } )
}

#[schema]
pub struct TestWebhookIn {
	/// The webhook's id, from GET /api/owner/webhooks.
	#[field( path )]
	pub webhook_id: String,
}

#[schema]
pub struct TestWebhookOut {
	pub ok: bool,
}

#[route(
	"POST /api/owner/webhooks/{webhook_id}/test",
	summary = "Send a test event",
	tag = "Webhooks",
	access = SESSION_ONLY,
	role = OWNER,
	feature = "webhooks",
	status = 202,
)]
fn test_webhook( c: &Ctx , input: TestWebhookIn ) -> Result<TestWebhookOut> {
	let by = c.actor()?.by();
	c.store()?.write( |tx| webhooks::send_test( tx , &by , &input.webhook_id ) )?;
	Ok( TestWebhookOut { ok: true } )
}
