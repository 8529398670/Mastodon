//! Reports, and what the people who moderate do about an account.

use serde::{ Deserialize , Serialize };

use super::accounts::{ self , Account };
use super::notifications::{ self , Kind };
use super::visibility::{ Viewer , can_see };
use super::{ Cx , new_id , no_record , statuses , unprocessable };
use crate::db::{ REPORTS , Tx };
use crate::errors::Result;
use crate::models::{ Role , users };
use crate::time::Time;

pub const CATEGORIES: &[ &str ] = &[ "spam" , "legal" , "violation" , "other" ];

#[derive( Debug , Clone , Default , Serialize , Deserialize )]
#[serde( default )]
pub struct Report {
	pub id: u64,
	/// Who reported it. For one from another server, that server's account.
	pub from: u64,
	pub target: u64,
	pub statuses: Vec<u64>,
	pub comment: String,
	pub category: String,
	/// Sent on to the server of the account it is about.
	pub forward: bool,
	pub created_at: Option<Time>,
	pub resolved_at: Option<Time>,
	/// The user who closed it.
	pub resolved_by: u64,
}

pub fn create( cx: &Cx , from: &Account , mut report: Report ) -> Result<Report> {
	let target = accounts::require( cx.tx , report.target )?;
	if report.comment.chars().count() > 1000 {
		return Err( unprocessable( "Validation failed: Comment is longer than 1000 characters" ).into() );
	}
	let mut kept = Vec::new();
	for id in &report.statuses {
		if let Some( status ) = statuses::get( cx.tx , *id )?
			&& status.account_id == target.id
			&& ( !from.is_local() || can_see( cx.tx , Viewer::Account( from.id ) , &status )? )
		{
			kept.push( status.id );
		}
	}
	report.statuses = kept;
	report.id = new_id();
	report.from = from.id;
	report.created_at = Some( Time::now() );
	if !CATEGORIES.contains( &report.category.as_str() ) {
		report.category = "other".into();
	}
	cx.tx.put( REPORTS , report.id , &report )?;
	for user in users::list( cx.tx )? {
		if user.role >= Role::Admin
			&& let Some( account ) = accounts::of_user( cx.tx , user.id )?
		{
			notifications::tell( cx , &account , Kind::Report , from , None )?;
		}
	}
	if report.forward && !target.is_local() {
		crate::federation::outbox::reported( cx , &target , &report )?;
	}
	Ok( report )
}

/// Every report, newest first.
pub fn list( tx: &Tx ) -> Result<Vec<Report>> {
	let mut reports = tx.list::<Report>( REPORTS )?;
	reports.reverse();
	Ok( reports )
}

pub fn close( tx: &Tx , id: u64 , by: u64 , open: bool ) -> Result<Report> {
	tx.update::<Report>( REPORTS , id , |report| {
		report.resolved_at = ( !open ).then( Time::now );
		report.resolved_by = if open { 0 } else { by };
		Ok( () )
	} )?
	.ok_or_else( || no_record().into() )
}

/// Hides an account from everyone, or shows it again.
pub fn suspend( cx: &Cx , id: u64 , on: bool ) -> Result<Account> {
	accounts::update( cx.tx , id , |account| {
		account.suspended_at = on.then( Time::now );
		Ok( () )
	} )
}

/// Leaves an account out of the public timelines, or lets it back in. What is
/// in them already goes too.
pub fn silence( cx: &Cx , id: u64 , on: bool ) -> Result<Account> {
	if on {
		for bucket in [ crate::db::PUBLIC_ALL , crate::db::PUBLIC_LOCAL ] {
			for ( key , ( author , _ ) ) in cx.tx.entries::<( u64 , Option<u64> )>( bucket )? {
				if author == id {
					cx.tx.delete( bucket , key )?;
				}
			}
		}
	}
	accounts::update( cx.tx , id , |account| {
		account.silenced_at = on.then( Time::now );
		Ok( () )
	} )
}

/// Removes someone's post, whoever they are.
pub fn remove_status( cx: &Cx , id: u64 ) -> Result<statuses::Status> {
	let status = statuses::get( cx.tx , id )?.ok_or_else( no_record )?;
	let author = accounts::require( cx.tx , status.account_id )?;
	if author.is_local() {
		statuses::delete( cx , &author , id )
	} else {
		statuses::remove( cx , &status )?;
		Ok( status )
	}
}

#[cfg( test )]
mod tests {
	use super::super::Visibility;
	use super::super::test_support::Town;
	use super::*;
	use crate::db::Page;

	#[test]
	fn a_report_holds_only_posts_of_who_it_is_about() {
		let town = Town::new();
		let [ ann , bob ] = [ "ann" , "bob" ].map( |name| town.person( name ) );
		let bad = town.post( &bob , "rude" , Visibility::Public );
		let own = town.post( &ann , "mine" , Visibility::Public );
		let hidden = town.post( &bob , "secret" , Visibility::Private );
		let draft = Report {
			target: bob.id,
			statuses: vec![ bad.id , own.id , hidden.id , 5 ],
			category: "nonsense".into(),
			..Report::default()
		};
		let report = town.write( |cx| create( cx , &ann , draft ) ).unwrap();
		assert_eq!( ( report.statuses , report.category.as_str() ) , ( vec![ bad.id ] , "other" ) );
		town.write( |cx| close( cx.tx , report.id , 1 , false ) ).unwrap();
		assert!( town.read( |cx| list( cx.tx ) )[ 0 ].resolved_at.is_some() );
	}

	#[test]
	fn a_silenced_account_is_left_out_of_public_timelines() {
		let town = Town::new();
		let [ ann , fan ] = [ "ann" , "fan" ].map( |name| town.person( name ) );
		town.follow( &fan , &ann );
		town.post( &ann , "before" , Visibility::Public );
		town.write( |cx| silence( cx , ann.id , true ) ).unwrap();
		town.post( &ann , "after" , Visibility::Public );
		let page = Page { limit: 20 , ..Page::default() };
		let public = town.read( |cx| {
			super::super::timelines::public( cx , Viewer::Anonymous , true , false , &page )
		} );
		assert!( public.is_empty() );
		assert_eq!( town.read( |cx| super::super::timelines::home( cx , fan.id , &page ) ).len() , 2 );
	}
}
