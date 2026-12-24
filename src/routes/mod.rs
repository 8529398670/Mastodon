//! Every route, one file per area. A route is a function with `#[route(...)]`
//! above it; that is all it takes to exist.

mod account;
mod account_move;
mod activitypub;
mod admin;
mod api_keys;
mod appearance;
mod changes;
mod federation;
mod files;
mod instances;
mod invite_links;
mod jobs;
mod join;
pub mod live_reload;
mod logs;
mod meta;
mod metrics;
mod mirrors;
mod paging;
mod passwords;
mod portal;
mod references;
mod sessions;
mod settings;
mod shortcuts;
mod sign_in;
pub mod social;
mod transfer;
mod two_factor;
mod types;
mod user_data;
mod view_links;
mod webhooks;
