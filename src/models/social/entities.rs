//! What apps are shown: the JSON shapes of the Mastodon API, made for one
//! viewer at a time.

use serde_json::{ Map , Value , json };

use super::accounts::{ self , Account , Field };
use super::filters::{ Filter , Filters , Hit };
use super::graph;
use super::lists::List;
use super::media::{ self , Media };
use super::notifications::{ self , Conversation , Kind , Notification };
use super::polls;
use super::reports::Report;
use super::statuses::{ self , Mark , Status , Tag , Version };
use super::text;
use super::visibility::{ Viewer , can_see };
use super::{ Cx , timelines };
use crate::errors::Result;
use crate::time::Time;
use crate::tint;

/// A time as every app reads it, always with thousandths.
pub fn iso( at: Time ) -> String {
	format!( "{:.3}" , at.timestamp() )
}

pub fn maybe_iso( at: Option<Time> ) -> Value {
	at.map_or( Value::Null , |at| Value::String( iso( at ) ) )
}

fn id( id: u64 ) -> Value {
	Value::String( id.to_string() )
}

fn maybe_id( own: Option<u64> ) -> Value {
	own.map_or( Value::Null , id )
}

/// The address other servers know a post by.
pub fn status_uri( cx: &Cx , author: &Account , status: &Status ) -> String {
	if !status.uri.is_empty() {
		return status.uri.clone();
	}
	let end = if status.reblog_of.is_some() { "/activity" } else { "" };
	format!( "{}/users/{}/statuses/{}{end}" , cx.env.origin , author.username , status.id )
}

/// The page people read it on.
pub fn status_url( cx: &Cx , author: &Account , status: &Status ) -> String {
	if status.uri.is_empty() {
		format!( "{}/@{}/{}" , cx.env.origin , author.username , status.id )
	} else if status.url.is_empty() {
		status.uri.clone()
	} else {
		status.url.clone()
	}
}

pub fn account_uri( cx: &Cx , account: &Account ) -> String {
	if account.is_local() {
		format!( "{}/users/{}" , cx.env.origin , account.username )
	} else {
		account.uri.clone()
	}
}

/// The people a post names.
pub fn mentioned( cx: &Cx , status: &Status ) -> Result<Vec<Account>> {
	let mut people = Vec::new();
	for id in &status.mentions {
		people.extend( accounts::get( cx.tx , *id )? );
	}
	Ok( people )
}

/// The HTML of a post.
pub fn content( cx: &Cx , status: &Status ) -> Result<String> {
	if status.html.is_empty() {
		Ok( text::to_html( cx.env , &status.text , &mentioned( cx , status )? ) )
	} else {
		Ok( status.html.clone() )
	}
}

pub fn media_url( cx: &Cx , media: &Media , small: bool ) -> String {
	let end = if small { "/small" } else { "" };
	format!( "{}/media/{}{end}" , cx.env.base , media.name() )
}

/// Makes the JSON one viewer gets.
pub struct Render<'a> {
	pub cx: Cx<'a>,
	pub viewer: Viewer<'a>,
	filters: Filters,
}

/// The pictures of a profile that has none of its own. Browsers keep them for
/// a week, so raise `v` whenever the file changes.
pub const DEFAULT_AVATAR: &str = "/img/avatar.png?v=2";
pub const DEFAULT_HEADER: &str = "/img/header.png?v=2";

impl<'a> Render<'a> {
	pub fn new( cx: &Cx<'a> , viewer: Viewer<'a> ) -> Result<Render<'a>> {
		let filters = match viewer.id() {
			Some( id ) => Filters::load( cx.tx , id )?,
			None => Filters::default(),
		};
		Ok( Render { cx: *cx , viewer , filters } )
	}

	fn picture( &self , id: u64 , fallback: &str ) -> Result<String> {
		Ok( match media::get( self.cx.tx , id )?.filter( |_| id != 0 ) {
			Some( media ) => media_url( &self.cx , &media , false ),
			None => format!( "{}{fallback}" , self.cx.env.base ),
		} )
	}

	pub fn account( &self , account: &Account ) -> Result<Value> {
		let cx = &self.cx;
		let ( avatar , header ) = if account.color.is_empty() {
			( DEFAULT_AVATAR.to_string() , DEFAULT_HEADER.to_string() )
		} else {
			( tint::avatar_path( &account.color ) , tint::header_path( &account.color ) )
		};
		let avatar = self.picture( account.avatar , &avatar )?;
		let header = self.picture( account.header , &header )?;
		let html = |own: &str| {
			if account.is_local() { text::to_html( cx.env , own , &[] ) } else { text::clean_html( own ) }
		};
		let is_shown = account.is_shown();
		let fields: Vec<Value> = account
			.fields
			.iter()
			.filter( |_| is_shown )
			.map( |field| json!( { "name": field.name , "value": inline( &html( &field.value ) ) , "verified_at": null } ) )
			.collect();
		let mut out = json!( {
			"id": id( account.id ),
			"username": account.username,
			"acct": account.acct(),
			"display_name": if is_shown { account.shown_name() } else { "" },
			"locked": account.locked,
			"bot": account.bot,
			"group": false,
			"discoverable": account.discoverable,
			"indexable": !account.hidden_from_search,
			"noindex": !account.discoverable,
			"created_at": account.created_at.map( |at| format!( "{}T00:00:00.000Z" , at.date() ) ),
			"note": if is_shown { html( &account.note ) } else { String::new() },
			"url": text::profile_url( cx.env , account ),
			"uri": account_uri( cx , account ),
			"avatar": avatar,
			"avatar_static": avatar,
			"header": header,
			"header_static": header,
			"followers_count": account.followers,
			"following_count": account.following,
			"statuses_count": account.statuses,
			"last_status_at": account.last_status_at.map( |at| at.date() ),
			"hide_collections": false,
			"emojis": [],
			"roles": [],
			"fields": fields,
		} );
		if account.suspended_at.is_some() {
			out[ "suspended" ] = true.into();
		}
		if account.silenced_at.is_some() {
			out[ "limited" ] = true.into();
		}
		Ok( out )
	}

	/// One's own account, with what only they are told.
	pub fn own_account( &self , account: &Account , is_moderator: bool ) -> Result<Value> {
		let mut out = self.account( account )?;
		let raw = |field: &Field| json!( { "name": field.name , "value": field.value , "verified_at": null } );
		out[ "source" ] = json!( {
			"privacy": account.default_visibility.as_str(),
			"sensitive": account.default_sensitive,
			"language": ( !account.default_language.is_empty() ).then_some( &account.default_language ),
			"note": account.note,
			"fields": account.fields.iter().map( raw ).collect::<Vec<_>>(),
			"follow_requests_count": graph::requester_ids( self.cx.tx , account.id )?.len(),
			"discoverable": account.discoverable,
			"hide_collections": false,
			"indexable": !account.hidden_from_search,
			"b91_button": account.b91_button,
			"color": if account.color.is_empty() { tint::DEFAULT_COLOR } else { &account.color },
		} );
		let ( role , name ) = if is_moderator { ( "3" , "Admin" ) } else { ( "-99" , "" ) };
		out[ "role" ] = json!( {
			"id": role , "name": name , "permissions": "0" , "color": "" , "highlighted": false,
		} );
		Ok( out )
	}

	fn account_of( &self , id: u64 ) -> Result<Value> {
		match accounts::get( self.cx.tx , id )? {
			Some( account ) => self.account( &account ),
			None => Ok( Value::Null ),
		}
	}

	pub fn accounts( &self , ids: &[ u64 ] ) -> Result<Vec<Value>> {
		let mut out = Vec::new();
		for id in ids {
			if let Some( account ) = accounts::get( self.cx.tx , *id )?.filter( Account::is_shown ) {
				out.push( self.account( &account )? );
			}
		}
		Ok( out )
	}

	pub fn media( &self , media: &Media ) -> Value {
		let size = |width: u32 , height: u32| {
			json!( {
				"width": width,
				"height": height,
				"size": format!( "{width}x{height}" ),
				"aspect": f64::from( width ) / f64::from( height.max( 1 ) ),
			} )
		};
		let mut meta = Map::new();
		if media.width > 0 {
			meta.insert( "original".into() , size( media.width , media.height ) );
		}
		if media.small_width > 0 {
			meta.insert( "small".into() , size( media.small_width , media.small_height ) );
		}
		if let Some( ( x , y ) ) = media.focus {
			meta.insert( "focus".into() , json!( { "x": x , "y": y } ) );
		}
		let has_small = media.kind == "image";
		json!( {
			"id": id( media.id ),
			"type": media.kind,
			"url": media_url( &self.cx , media , false ),
			"preview_url": has_small.then( || media_url( &self.cx , media , true ) ),
			"remote_url": ( !media.is_local() ).then_some( &media.remote_url ),
			"text_url": null,
			"meta": meta,
			"description": ( !media.description.is_empty() ).then_some( &media.description ),
			"blurhash": ( !media.blurhash.is_empty() ).then_some( &media.blurhash ),
		} )
	}

	fn media_of( &self , ids: &[ u64 ] ) -> Result<Vec<Value>> {
		let mut out = Vec::new();
		for id in ids {
			out.extend( media::get( self.cx.tx , *id )?.map( |media| self.media( &media ) ) );
		}
		Ok( out )
	}

	pub fn poll( &self , status: &Status ) -> Result<Value> {
		let Some( poll ) = &status.poll else { return Ok( Value::Null ) };
		let shows = !poll.hide_totals || poll.is_over();
		let mut out = json!( {
			"id": id( status.id ),
			"expires_at": maybe_iso( poll.expires_at ),
			"expired": poll.is_over(),
			"multiple": poll.multiple,
			"votes_count": poll.options.iter().map( |option| option.votes ).sum::<u64>(),
			"voters_count": poll.voters,
			"options": poll.options.iter().map( |option| json!( {
				"title": option.title,
				"votes_count": shows.then_some( option.votes ),
			} ) ).collect::<Vec<_>>(),
			"emojis": [],
		} );
		if let Some( viewer ) = self.viewer.id() {
			let own = polls::votes_of( self.cx.tx , status.id , viewer )?;
			out[ "voted" ] = ( !own.is_empty() || viewer == status.account_id ).into();
			out[ "own_votes" ] = own.into();
		}
		Ok( out )
	}

	pub fn status( &self , status: &Status ) -> Result<Value> {
		let cx = &self.cx;
		let author = accounts::require( cx.tx , status.account_id )?;
		// A boost shows what is asked of the post it boosts.
		let ( reblog , counts ) = match status.reblog_of {
			Some( original ) => match statuses::get( cx.tx , original )? {
				Some( original ) if can_see( cx.tx , self.viewer , &original )? => {
					( self.status( &original )? , original )
				}
				_ => ( Value::Null , status.clone() ),
			},
			None => ( Value::Null , status.clone() ),
		};
		let mentions: Vec<Value> = mentioned( cx , &counts )?
			.iter()
			.map( |account| json!( {
				"id": id( account.id ),
				"username": account.username,
				"acct": account.acct(),
				"url": text::profile_url( cx.env , account ),
			} ) )
			.collect();
		let tags: Vec<Value> = counts
			.tags
			.iter()
			.map( |tag| json!( { "name": tag.to_lowercase() , "url": text::tag_url( cx.env , &tag.to_lowercase() ) } ) )
			.collect();
		let app = ( !counts.app_name.is_empty() ).then( || {
			let website = ( !counts.app_website.is_empty() ).then_some( &counts.app_website );
			json!( { "name": counts.app_name , "website": website } )
		} );
		let mut out = json!( {
			"id": id( status.id ),
			"created_at": maybe_iso( status.created_at ),
			"edited_at": maybe_iso( counts.edited_at ),
			"in_reply_to_id": maybe_id( counts.in_reply_to ),
			"in_reply_to_account_id": maybe_id( counts.in_reply_to_account ),
			"sensitive": counts.sensitive,
			"spoiler_text": counts.spoiler,
			"visibility": status.visibility.as_str(),
			"language": ( !counts.language.is_empty() ).then_some( &counts.language ),
			"uri": status_uri( cx , &author , status ),
			"url": status_url( cx , &author , status ),
			"replies_count": counts.replies,
			"reblogs_count": counts.reblogs,
			"favourites_count": counts.favourites,
			"content": content( cx , &counts )?,
			"reblog": reblog,
			"application": app,
			"account": self.account( &author )?,
			"media_attachments": self.media_of( &counts.media )?,
			"mentions": mentions,
			"tags": tags,
			"emojis": [],
			"card": null,
			"poll": self.poll( &counts )?,
		} );
		if let Some( viewer ) = self.viewer.id() {
			let marked = |mark| statuses::is_marked( cx.tx , mark , viewer , counts.id );
			out[ "favourited" ] = marked( Mark::Favourite )?.into();
			out[ "reblogged" ] = marked( Mark::Reblog )?.into();
			out[ "bookmarked" ] = marked( Mark::Bookmark )?.into();
			let root = notifications::root_of( cx.tx , &counts )?;
			out[ "muted" ] = statuses::is_marked( cx.tx , Mark::Mute , viewer , root )?.into();
			if status.account_id == viewer {
				out[ "pinned" ] = author.pins.contains( &status.id ).into();
			}
			let hits = if counts.account_id == viewer { Vec::new() } else { self.filters.against( &counts ) };
			out[ "filtered" ] = hits.iter().map( filter_result ).collect();
		}
		Ok( out )
	}

	pub fn statuses( &self , list: &[ Status ] ) -> Result<Vec<Value>> {
		list.iter().map( |status| self.status( status ) ).collect()
	}

	/// Every version of a post, the first one first.
	pub fn history( &self , status: &Status ) -> Result<Vec<Value>> {
		let author = accounts::require( self.cx.tx , status.account_id )?;
		let account = self.account( &author )?;
		let now = Version {
			text: status.text.clone(),
			html: status.html.clone(),
			spoiler: status.spoiler.clone(),
			sensitive: status.sensitive,
			media: status.media.clone(),
			poll_options: status
				.poll
				.iter()
				.flat_map( |poll| poll.options.iter().map( |option| option.title.clone() ) )
				.collect(),
			created_at: status.edited_at.or( status.created_at ),
		};
		let mut out = Vec::new();
		for version in status.versions.iter().chain( [ &now ] ) {
			let shown = Status {
				text: version.text.clone(),
				html: version.html.clone(),
				mentions: status.mentions.clone(),
				..Status::default()
			};
			let mut entry = json!( {
				"content": content( &self.cx , &shown )?,
				"spoiler_text": version.spoiler,
				"sensitive": version.sensitive,
				"created_at": maybe_iso( version.created_at ),
				"account": account,
				"media_attachments": self.media_of( &version.media )?,
				"emojis": [],
			} );
			if !version.poll_options.is_empty() {
				let options: Vec<Value> =
					version.poll_options.iter().map( |title| json!( { "title": title } ) ).collect();
				entry[ "poll" ] = json!( { "options": options } );
			}
			out.push( entry );
		}
		Ok( out )
	}

	pub fn notification( &self , told: &Notification ) -> Result<Value> {
		let mut out = json!( {
			"id": id( told.id ),
			"type": told.kind.as_str(),
			"group_key": format!( "ungrouped-{}" , told.id ),
			"created_at": maybe_iso( told.created_at ),
			"account": self.account_of( told.from )?,
		} );
		if let Some( status ) = told.status
			&& let Some( status ) = statuses::get( self.cx.tx , status )?
		{
			out[ "status" ] = self.status( &status )?;
		}
		if told.kind == Kind::Report {
			let reports = super::reports::list( self.cx.tx )?;
			if let Some( report ) = reports.iter().find( |report| report.from == told.from ) {
				out[ "report" ] = self.report( report )?;
			}
		}
		Ok( out )
	}

	pub fn report( &self , report: &Report ) -> Result<Value> {
		Ok( json!( {
			"id": id( report.id ),
			"action_taken": report.resolved_at.is_some(),
			"action_taken_at": maybe_iso( report.resolved_at ),
			"category": report.category,
			"comment": report.comment,
			"forwarded": report.forward,
			"created_at": maybe_iso( report.created_at ),
			"status_ids": report.statuses.iter().map( |own| id( *own ) ).collect::<Vec<_>>(),
			"rule_ids": [],
			"target_account": self.account_of( report.target )?,
		} ) )
	}

	pub fn conversation( &self , own: &Conversation , last: &Status ) -> Result<Value> {
		Ok( json!( {
			"id": id( own.id ),
			"unread": own.unread,
			"accounts": self.accounts( &own.people )?,
			"last_status": self.status( last )?,
		} ) )
	}

	pub fn relationship( &self , viewer: u64 , other: u64 ) -> Result<Value> {
		let tx = self.cx.tx;
		let follow = graph::follow_of( tx , viewer , other )?;
		let asked = graph::request_of( tx , viewer , other )?;
		let mute = graph::mute_of( tx , viewer , other )?;
		let either = follow.as_ref().or( asked.as_ref() );
		let blocks_domain = match accounts::get( tx , other )? {
			Some( other ) => graph::blocks_domain( tx , viewer , &other )?,
			None => false,
		};
		Ok( json!( {
			"id": id( other ),
			"following": follow.is_some(),
			"showing_reblogs": either.is_some_and( |follow| follow.reblogs ),
			"notifying": either.is_some_and( |follow| follow.notify ),
			"languages": either.map( |follow| &follow.languages ).filter( |list| !list.is_empty() ),
			"followed_by": graph::follows( tx , other , viewer )?,
			"blocking": graph::blocks( tx , viewer , other )?,
			"blocked_by": graph::blocks( tx , other , viewer )?,
			"muting": mute.is_some(),
			"muting_notifications": mute.as_ref().is_some_and( |mute| mute.notifications ),
			"muting_expires_at": maybe_iso( mute.and_then( |mute| mute.expires_at ) ),
			"requested": asked.is_some(),
			"requested_by": graph::request_of( tx , other , viewer )?.is_some(),
			"domain_blocking": blocks_domain,
			"endorsed": false,
			"note": "",
		} ) )
	}

	pub fn tag( &self , tag: &Tag ) -> Result<Value> {
		let name = tag.name.to_lowercase();
		let mut out = json!( {
			"id": id( tag.id ),
			"name": name,
			"url": text::tag_url( self.cx.env , &name ),
			"history": [],
		} );
		if let Some( viewer ) = self.viewer.id() {
			out[ "following" ] = timelines::follows_tag( self.cx.tx , viewer , tag.id )?.into();
		}
		Ok( out )
	}
}

/// The HTML of a profile field, which stands on one line.
fn inline( html: &str ) -> &str {
	html.strip_prefix( "<p>" ).and_then( |html| html.strip_suffix( "</p>" ) ).unwrap_or( html )
}

fn filter_result( hit: &Hit ) -> Value {
	json!( {
		"filter": filter_head( hit.filter ),
		"keyword_matches": hit.keywords,
		"status_matches": hit.statuses.iter().map( |own| id( *own ) ).collect::<Vec<_>>(),
	} )
}

fn filter_head( filter: &Filter ) -> Value {
	json!( {
		"id": id( filter.id ),
		"title": filter.title,
		"context": filter.context,
		"expires_at": maybe_iso( filter.expires_at ),
		"filter_action": filter.action,
	} )
}

pub fn filter( filter: &Filter ) -> Value {
	let mut out = filter_head( filter );
	out[ "keywords" ] = filter.keywords.iter().map( filter_keyword ).collect();
	out[ "statuses" ] = filter.statuses.iter().map( filter_status ).collect();
	out
}

pub fn filter_keyword( own: &super::filters::Keyword ) -> Value {
	json!( { "id": id( own.id ) , "keyword": own.keyword , "whole_word": own.whole_word } )
}

pub fn filter_status( own: &super::filters::FilteredStatus ) -> Value {
	json!( { "id": id( own.id ) , "status_id": id( own.status_id ) } )
}

pub fn list( list: &List ) -> Value {
	json!( {
		"id": id( list.id ),
		"title": list.title,
		"replies_policy": list.replies_policy,
		"exclusive": list.exclusive,
	} )
}

#[cfg( test )]
mod tests {
	use super::super::Visibility;
	use super::super::test_support::Town;
	use super::*;

	#[test]
	fn a_status_has_the_shape_apps_expect() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let status = town.post( &ann , "Hi @bob #Fun" , Visibility::Public );
		town.write( |cx| statuses::favourite( cx , &bob , status.id ) ).unwrap();
		let boost = town.write( |cx| statuses::reblog( cx , &bob , status.id , None ) ).unwrap();
		let shown = town.read( |cx| Render::new( cx , Viewer::Account( bob.id ) )?.status( &boost ) );
		assert_eq!( shown[ "id" ] , boost.id.to_string() );
		assert_eq!( shown[ "account" ][ "acct" ] , "bob" );
		let inner = &shown[ "reblog" ];
		assert_eq!( inner[ "id" ] , status.id.to_string() );
		assert_eq!( inner[ "favourited" ] , true );
		assert_eq!( inner[ "reblogged" ] , true );
		assert_eq!( inner[ "favourites_count" ] , 1 );
		assert_eq!( inner[ "mentions" ][ 0 ][ "acct" ] , "bob" );
		assert_eq!( inner[ "tags" ][ 0 ][ "name" ] , "fun" );
		assert_eq!( inner[ "url" ] , format!( "https://here.example/@ann/{}" , status.id ) );
		let at = inner[ "created_at" ].as_str().unwrap();
		assert_eq!( ( at.len() , &at[ 19..20 ] , &at[ 23.. ] ) , ( 24 , "." , "Z" ) , "{at}" );
		let anonymous = town.read( |cx| Render::new( cx , Viewer::Anonymous )?.status( &status ) );
		assert!( anonymous.get( "favourited" ).is_none() );
	}

	#[test]
	fn a_profile_shows_text_and_not_html() {
		let town = Town::new();
		let ann = town.person( "ann" );
		let changes = accounts::Changes {
			note: Some( "<b>x</b>\nhttps://a.example".into() ),
			fields: Some( vec![ Field { name: "Site".into() , value: "https://b.example".into() } ] ),
			..Default::default()
		};
		let ann = town.write( |cx| accounts::change( cx , ann.id , changes ) ).unwrap();
		let shown = town.read( |cx| Render::new( cx , Viewer::Anonymous )?.account( &ann ) );
		let note = shown[ "note" ].as_str().unwrap();
		assert!( note.starts_with( "<p>&lt;b&gt;x&lt;/b&gt;<br /><a href" ) , "{note}" );
		assert!( shown[ "fields" ][ 0 ][ "value" ].as_str().unwrap().starts_with( "<a href" ) );
	}
}
