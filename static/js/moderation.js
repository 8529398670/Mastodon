// The Moderation screen: what people reported, and the accounts that are
// suspended or kept out of the public timelines. For admins.
const Moderation = {
	async init( me ) {
		if ( !App.isAdmin( me ) || me.viewing ) return;
		Dom.show( Social.view( "moderation" ) , true );
		window.addEventListener( "nav" , ( event ) => {
			if ( event.detail.screen === "moderation" ) SocialApi.attempt( () => this.refresh() );
		} );
	},

	// For the menu of an account.
	menu( account ) {
		return [
			SocialApi.button( "silence" , { class: "btn-outline-danger" , run: () => this.limit( account , { silenced: true } , "silence_confirm" ) } ),
			SocialApi.button( "suspend" , { class: "btn-outline-danger" , run: () => this.limit( account , { suspended: true } , "suspend_confirm" ) } ),
		];
	},

	async limit( account , change , asks , done ) {
		if ( asks && !( await Dom.confirm( SocialApi.text( asks , { name: "@" + account.acct } ) ) ) ) return;
		await SocialApi.attempt( async () => {
			await Api.post( "/api/admin/social/accounts/" + account.id + "/limit" , change );
			Dom.toast( SocialApi.text( "limited_done" ) , "ok" );
			if ( done ) await done();
		} );
	},

	async removePost( status ) {
		if ( !( await Dom.confirm( SocialApi.text( "moderate_remove_confirm" ) ) ) ) return;
		await SocialApi.attempt( async () => {
			await Api.post( "/api/admin/social/posts/" + status.id + "/remove" );
			Posts.gone( status.id );
			Dom.toast( SocialApi.text( "deleted" ) , "ok" );
		} );
	},

	async refresh() {
		const [ { reports } , { accounts } ] = await Promise.all( [
			SocialApi.get( "/api/admin/social/reports" ),
			SocialApi.get( "/api/admin/social/limited" ),
		] );
		const again = () => this.refresh();
		const order = reports.filter( ( each ) => !each.resolved_at ).concat( reports.filter( ( each ) => each.resolved_at ) );
		Dom.get( "reports-list" ).replaceChildren( ...( order.length > 0 ? order.map( ( report ) => this.report( report , again ) ) : [ Social.empty( "reports" ) ] ) );
		Dom.get( "limited-list" ).replaceChildren( ...( accounts.length > 0 ? accounts.map( ( account ) => Dom.el( "div" , { class: "person" , children: [
			Dom.el( "div" , { class: "post-who" , children: [ Dom.el( "span" , { class: "post-name" , text: account.display_name } ) , Dom.el( "span" , { class: "post-acct" , text: "@" + account.acct } ) ] } ),
			Dom.el( "div" , { class: "row-actions ms-auto" , children: [
				account.suspended ? SocialApi.button( "unsuspend" , { run: () => this.limit( account , { suspended: false } , "" , again ) } ) : null,
				account.silenced ? SocialApi.button( "unsilence" , { run: () => this.limit( account , { silenced: false } , "" , again ) } ) : null,
			].filter( Boolean ) } ),
		] } ) ) : [ Social.empty( "limited" ) ] ) );
	},

	report( report , again ) {
		const target = report.target || { acct: "?" , id: "" };
		const from = report.from ? "@" + report.from.acct : "?";
		const posts = report.posts.map( ( post ) => Dom.el( "blockquote" , { class: "report-post" , children: [
			Dom.el( "p" , { class: "mb-1" , text: post.text || SocialApi.text( "report_no_words" ) } ),
			SocialApi.button( "moderate_remove" , { class: "btn-outline-danger" , run: () => this.removePost( post ).then( again ) } ),
		] } ) );
		const close = SocialApi.button( report.resolved_at ? "report_open" : "report_close" , { class: report.resolved_at ? "btn-outline-secondary" : "btn-primary" , run: () => SocialApi.attempt( async () => {
			await Api.post( "/api/admin/social/reports/" + report.id + "/close" , { open: Boolean( report.resolved_at ) } );
			await again();
		} ) } );
		return Dom.el( "section" , { class: "card" + ( report.resolved_at ? " opacity-75" : "" ) , children: [ Dom.el( "div" , { class: "card-body vstack gap-2" , children: [
			Dom.el( "div" , { class: "d-flex flex-wrap align-items-center gap-2" , children: [
				Dom.el( "a" , { class: "fw-semibold" , text: "@" + target.acct , attrs: { href: "/@" + target.acct } } ),
				Dom.badge( SocialApi.text( "report_" + report.category ) || report.category ),
				report.resolved_at ? Dom.badge( SocialApi.text( "report_closed" ) , "success" ) : Dom.el( "span" ),
				Dom.el( "span" , { class: "text-body-secondary small ms-auto" , children: [ Dom.el( "span" , { text: SocialApi.text( "report_from" , { name: from } ) + " " } ) , Dom.when( report.created_at ) ] } ),
			] } ),
			Dom.el( "p" , { class: "mb-0" , text: report.comment } ),
			...posts,
			Dom.el( "div" , { class: "row-actions" , children: [ close , ...( report.target ? this.menu( target ) : [] ) ] } ),
		] } ) ] } );
	},
};
