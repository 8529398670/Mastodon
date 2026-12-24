//! What the declared routes say about themselves: the JSON Schema of their
//! types, the checks a request goes through because of it, and the reference
//! files made from it (`config/api.json`, `api.md`, `mcp.json`, `mcp.md`).

mod document;
mod input;
mod manifest;
mod markdown;
mod schema;

pub use document::{ Access , Op , Role , RouteDoc };
#[cfg( test )]
pub use document::{ api_json , encode };
pub use input::{ Input , bulk_input };
#[cfg( test )]
pub use manifest::manifest_json;
pub use manifest::{ Manifest , PROTOCOL_VERSIONS , Tool , instructions , manifest };
#[cfg( test )]
pub use markdown::{ api_md , mcp_md };
pub use schema::{
	ApiType , Builder , Field , Place , describe , field_schema , is_empty , object , one_of , words,
};

#[cfg( test )]
pub use schema::nullable;
