//! The activity log (spec 08, LOG-1 to LOG-23): one JSON line per entry in a
//! file per UTC day, written by one thread so no request waits for the disk.
//!
//! The module takes plain values (a folder, a key, limits), never the whole
//! config.

mod entry;
mod files;
mod ip_names;
mod prune;
mod reader;
mod redact;
mod search;
mod store;

#[allow( unused_imports )]
pub use entry::{
	MSG_LIMIT,
	ACTIONS , Actor , ClientBatch , ClientEvent , Entry , EventBudget , Kind , Level , RequestInfo , UiInfo,
	bound_events , cut,
};
#[allow( unused_imports )]
pub use files::{ DayFile , list as list_days , scan as scan_day , seal_line , valid_day };
#[allow( unused_imports )]
pub use ip_names::{ BadName , BadTarget , IpNames , clean_name , normalize_target };
#[allow( unused_imports )]
pub use prune::{ PruneResult , Retention };
#[allow( unused_imports )]
pub use reader::{ DayList , DayPage , DayRow , LogError , Record };
#[allow( unused_imports )]
pub use redact::{ clean_referer , clean_target };
pub use search::Query;
pub use store::{ LogSettings , Logs };
