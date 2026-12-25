// The social screens: timelines, a post with its thread, people, and what
// each of them needs. Every one is a .view in index.html with an empty holder
// that is filled when the screen is opened.
const Social = {
	// The caller's own account as the API shows it, and what this server says
	// of itself. Both are empty for someone who is not signed in.
	me: { id: "" },
	profile: { max_characters: 500 , domain: "" , is_moderator: false },
	stream: null,
	place: null,
	unread: 0,
	// Only on a public page: whether its visitor may search posts.
	canVisitorsSearch: false,

	screens: [ "home" , "local" , "notifications" , "direct" , "search" , "people" , "bookmarks" , "favourites" , "lists" , "filters" , "profile-settings" , "profile" , "post" , "tag" , "list" ],

	// Addresses that hold a name or an id: nav.js asks which screen they are.
	viewFor( path ) {
		if ( /^\/@[^/]+$/.test( path ) ) return "profile";
		if ( /^\/@[^/]+\/\d+$/.test( path ) ) return "post";
		if ( /^\/tags\/[^/]+$/.test( path ) ) return "tag";
		if ( /^\/lists\/\d+$/.test( path ) ) return "list";
		return "";
	},

	view( name ) { return document.querySelector( '.view[data-view="' + name + '"]' ); },

	async init( me ) {
		window.addEventListener( "nav" , ( event ) => this.show( event.detail.screen ) );
		this.profile = await SocialApi.get( "/api/social/profile" );
		if ( this.profile.id === "" ) {
			// Someone who only looks cannot take a name.
			if ( me.viewing || me.role === "viewer" ) return;
			Dom.show( this.view( "welcome" ) , true );
			Nav.fallback = "welcome";
			Dom.get( "welcome-name" ).value = this.profile.suggested;
			Dom.text( Dom.get( "welcome-domain" ) , "@" + this.profile.domain );
			Dom.onSubmit( Dom.get( "welcome-form" ) , this.onClaim.bind( this ) );
			return;
		}
		this.me = await SocialApi.get( "/api/v1/accounts/verify_credentials" );
		this.screens.forEach( ( name ) => Dom.show( this.view( name ) , true ) );
		Dom.show( this.view( "federated" ) , this.profile.federates );
		Nav.fallback = "home";
		Fresh.holdWhile( () => Dom.all( ".composer, .profile-settings" ).some( ( form ) => form.isDirty && form.isDirty() ) );
		await this.countUnread();
		this.listen();
		if ( me.auth === "session" && !me.viewing ) {
			ArchivePage.init();
			await this.connectedApps();
		}
		await Moderation.init( me );
	},

	async onClaim( event ) {
		event.preventDefault();
		const input = Dom.get( "welcome-name" );
		Dom.clearFieldError( input );
		try {
			await Api.post( "/api/social/profile" , { username: input.value.trim() } );
		} catch ( error ) {
			Dom.fieldError( input , error.message );
			return;
		}
		window.location.replace( "/" );
	},

	// A public profile or post, for someone who is not signed in. Answers
	// whether there was one to show.
	async publicPage() {
		const path = Nav.clean( decodeURIComponent( window.location.pathname ) );
		const name = this.viewFor( path );
		if ( name !== "profile" && name !== "post" ) return false;
		const holder = Dom.get( "public-page" );
		try {
			const server = await SocialApi.get( "/api/v2/instance" );
			this.profile.domain = server.domain;
			this.canVisitorsSearch = server.configuration.search.signed_out_posts;
			if ( name === "profile" ) await People.profile( holder , path.slice( 2 ) );
			else await this.thread( holder , path.split( "/" )[ 2 ] );
		} catch ( error ) {
			holder.replaceChildren();
			return false;
		}
		Dom.show( holder , true );
		return true;
	},

	title( text ) {
		const title = I18n.get( "nav.page_title" );
		if ( title !== "" ) document.title = title.replace( "{screen}" , () => text ).replace( "{app}" , () => I18n.get( "app.title" ) );
	},

	empty( key ) { return Dom.el( "p" , { class: "text-body-secondary text-center py-4 mb-0" , text: SocialApi.text( "empty_" + key ) } ); },

	loading() {
		return Dom.el( "div" , { class: "app-loading" , attrs: { role: "status" } , children: [
			Dom.el( "span" , { class: "spinner-border" , attrs: { "aria-hidden": "true" } } ),
			Dom.el( "span" , { class: "visually-hidden" , text: I18n.get( "ui.loading" ) } ),
		] } );
	},

	// Shows a screen that has just been opened. Each time it is read afresh:
	// what was there may be old.
	async show( name ) {
		this.place = null;
		if ( !this.me.id || ( !this.screens.includes( name ) && name !== "federated" ) ) return;
		const holder = this.view( name ).querySelector( ".social-holder" );
		holder.replaceChildren( this.loading() );
		const path = Nav.clean( decodeURIComponent( window.location.pathname ) );
		const last = path.split( "/" ).pop();
		const marker = {};
		this.showing = marker;
		try {
			switch ( name ) {
				case "home": await this.feed( holder , "/api/v1/timelines/home" , {} , { compose: true , stream: "user" } ); break;
				case "local": await this.feed( holder , "/api/v1/timelines/public" , { local: true } , { compose: true , stream: "public:local" } ); break;
				case "federated": await this.feed( holder , "/api/v1/timelines/public" , {} , { stream: "public" } ); break;
				case "bookmarks": await this.feed( holder , "/api/v1/bookmarks" ); break;
				case "favourites": await this.feed( holder , "/api/v1/favourites" ); break;
				case "tag": await this.tag( holder , last ); break;
				case "list": await this.list( holder , last ); break;
				case "lists": await this.lists( holder ); break;
				case "filters": await this.filters( holder ); break;
				case "profile-settings": await People.settings( holder ); break;
				case "notifications": await this.notifications( holder ); break;
				case "direct": await this.direct( holder ); break;
				case "search": this.search( holder ); break;
				case "people": await this.people( holder ); break;
				case "profile": await People.profile( holder , path.slice( 2 ) ); break;
				case "post": await this.thread( holder , last ); break;
			}
		} catch ( error ) {
			if ( this.showing !== marker ) return;
			holder.replaceChildren( Dom.el( "p" , { class: "text-body-secondary text-center py-4" , text: error.status === 404 ? SocialApi.text( "not_found" ) : error.message } ) );
		}
	},

	// ---- Timelines ----

	async feed( holder , path , params , options ) {
		const settings = options || {};
		const list = Dom.el( "div" , { class: "vstack gap-3" } );
		const news = Dom.el( "button" , { class: "btn btn-primary timeline-news" , attrs: { type: "button" } } );
		news.hidden = true;
		const parts = [ news , list ];
		if ( settings.compose ) parts.unshift( Composer.make( { done: ( status ) => this.first( list , status ) } ) );
		if ( settings.before ) parts.unshift( settings.before );
		holder.replaceChildren( ...parts );
		const load = ( maxId ) => SocialApi.get( path , Object.assign( { max_id: maxId } , params ) );
		if ( settings.stream ) {
			const place = { stream: settings.stream , waiting: 0 , list: list , news: news };
			this.place = place;
			news.addEventListener( "click" , async () => {
				place.waiting = 0;
				news.hidden = true;
				await this.timeline( list , load );
				window.scrollTo( 0 , 0 );
			} );
			this.listen();
		}
		await this.timeline( list , load );
	},

	// Fills holder with posts, and reads on when its end comes into sight.
	async timeline( holder , load ) {
		holder.replaceChildren( this.loading() );
		let page = await load();
		holder.replaceChildren();
		if ( page.length === 0 ) {
			holder.append( this.empty( "posts" ) );
			return;
		}
		const isReader = this.me.id !== "";
		const add = () => page.forEach( ( status ) => {
			const card = Posts.kept( status , { reader: isReader } );
			if ( status.is_pinned_here ) card.querySelector( ".card-body" ).prepend( Dom.el( "p" , { class: "post-boost" , children: [ SocialApi.icon( "pin-angle" ) , Dom.el( "span" , { text: SocialApi.text( "pinned" ) } ) ] } ) );
			holder.append( card );
		} );
		add();
		const more = Dom.el( "button" , { class: "btn btn-outline-secondary align-self-center" , text: SocialApi.text( "load_more" ) , attrs: { type: "button" , "data-scroll": "free" } } );
		let watcher = null;
		const next = async () => {
			const last = page.filter( ( each ) => !each.is_pinned_here ).pop();
			const older = last ? await SocialApi.attempt( () => load( last.id ) ) : [];
			if ( older === undefined ) return;
			page = older;
			add();
			if ( page.length > 0 ) {
				holder.append( more );
				return;
			}
			if ( watcher ) watcher.disconnect();
			more.remove();
			holder.append( Dom.el( "p" , { class: "text-body-secondary text-center small" , text: SocialApi.text( "the_end" ) } ) );
		};
		Dom.onPress( more , next );
		holder.append( more );
		watcher = new IntersectionObserver( ( seen ) => {
			if ( !more.isConnected ) watcher.disconnect();
			else if ( seen.some( ( each ) => each.isIntersecting ) && more.getAttribute( "aria-busy" ) !== "true" ) more.click();
		} , { rootMargin: "600px" } );
		watcher.observe( more );
	},

	// One's own new post goes on top at once.
	first( list , status ) {
		if ( !status || status.scheduled_at ) return;
		if ( list.querySelector( '[data-entry="' + status.id + '"]' ) ) return;
		if ( !list.querySelector( ".post" ) ) list.replaceChildren();
		list.prepend( Posts.kept( status ) );
	},

	async tag( holder , name ) {
		this.title( "#" + name );
		const tag = await SocialApi.get( "/api/v1/tags/" + encodeURIComponent( name ) );
		const follow = Dom.el( "div" , { class: "d-flex align-items-center gap-3" } );
		const draw = ( own ) => follow.replaceChildren(
			Dom.el( "h2" , { class: "h4 mb-0" , text: "#" + name } ),
			SocialApi.button( own.following ? "unfollow" : "follow" , { class: own.following ? "btn-outline-secondary" : "btn-primary" , run: () => SocialApi.attempt( async () => draw( await SocialApi.post( "/api/v1/tags/" + encodeURIComponent( name ) + ( own.following ? "/unfollow" : "/follow" ) ) ) ) } ),
		);
		draw( tag );
		await this.feed( holder , "/api/v1/timelines/tag/" + encodeURIComponent( name ) , {} , { before: follow } );
	},

	async thread( holder , id ) {
		const status = await SocialApi.get( "/api/v1/statuses/" + id );
		if ( status.reblog ) {
			Nav.go( SocialApi.postPath( status.reblog ) );
			return;
		}
		const around = await SocialApi.get( "/api/v1/statuses/" + id + "/context" );
		const isReader = this.me.id !== "";
		const own = Posts.kept( status , { focused: true , reader: isReader } );
		const below = Dom.el( "div" , { class: "vstack gap-3 thread-answers" , children: around.descendants.map( ( each ) => Posts.kept( each , { reader: isReader } ) ) } );
		const parts = around.ancestors.map( ( each ) => Posts.kept( each , { reader: isReader } ) );
		parts.push( own );
		if ( isReader ) parts.push( Composer.make( { replyTo: status , done: ( made ) => { if ( made ) below.append( Posts.kept( made ) ); } } ) );
		parts.push( below );
		holder.replaceChildren( ...parts );
		this.title( SocialApi.text( "post_by" , { name: Posts.name( status.account ) } ) );
		if ( around.ancestors.length > 0 ) Dom.reveal( own , "start" );
	},

	// Someone who was muted or blocked goes from what is on the page.
	forget( account ) {
		Dom.all( ".view-active .post" ).forEach( ( card ) => {
			const link = card.querySelector( ".post-name" );
			if ( link && link.getAttribute( "href" ) === SocialApi.accountPath( account ) ) card.remove();
		} );
	},

	// ---- What the caller was told ----

	async countUnread() {
		const answer = await SocialApi.get( "/api/v1/notifications/unread_count" );
		this.setUnread( answer.count );
	},

	setUnread( count ) {
		this.unread = count;
		const badge = Dom.get( "unread-count" );
		Dom.text( badge , count > 99 ? "99+" : count );
		Dom.show( badge , count > 0 );
	},

	kinds: { mention: "reply" , reblog: "repeat" , favourite: "star" , follow: "person-plus" , follow_request: "person-plus" , poll: "bar-chart" , update: "pencil" , status: "bell" , "admin.report": "flag" },

	told( notification ) {
		const account = notification.account;
		const line = Dom.el( "p" , { class: "told-line" , children: [
			SocialApi.icon( this.kinds[ notification.type ] || "bell" ),
			Dom.el( "a" , { text: SocialApi.text( "told_" + notification.type.replace( "." , "_" ) , { name: Posts.name( account ) } ) , attrs: { href: SocialApi.accountPath( account ) } } ),
			Dom.el( "span" , { class: "post-time" , children: [ Dom.when( notification.created_at ) ] } ),
		] } );
		const holder = Dom.el( "div" , { class: "told" , attrs: { "data-told": notification.id } , children: [ line ] } );
		if ( notification.type === "follow_request" ) holder.append( Dom.el( "div" , { class: "row-actions ps-4" , children: this.answers( account , () => holder.remove() ) } ) );
		if ( notification.status ) holder.append( Posts.kept( notification.status ) );
		return holder;
	},

	async notifications( holder ) {
		const list = Dom.el( "div" , { class: "vstack gap-3" } );
		const clear = SocialApi.button( "clear_notifications" , { run: async () => {
			if ( !( await Dom.confirm( SocialApi.text( "clear_confirm" ) ) ) ) return;
			await SocialApi.attempt( async () => {
				await SocialApi.post( "/api/v1/notifications/clear" );
				list.replaceChildren( this.empty( "notifications" ) );
			} );
		} } );
		let page = await SocialApi.get( "/api/v1/notifications" , { limit: 30 } );
		holder.replaceChildren( Dom.el( "div" , { class: "row-actions" , attrs: { "data-write": "" } , children: [ clear ] } ) , list );
		if ( page.length === 0 ) {
			list.append( this.empty( "notifications" ) );
			return;
		}
		list.append( ...page.map( ( each ) => this.told( each ) ) );
		this.place = { told: list };
		const more = SocialApi.button( "load_more" , { run: () => SocialApi.attempt( async () => {
			page = await SocialApi.get( "/api/v1/notifications" , { limit: 30 , max_id: page[ page.length - 1 ].id } );
			list.append( ...page.map( ( each ) => this.told( each ) ) );
			if ( page.length < 30 ) more.remove();
		} ) } );
		if ( page.length === 30 ) holder.append( more );
		await this.read( page[ 0 ].id );
	},

	async read( id ) {
		this.setUnread( 0 );
		if ( !document.documentElement.hasAttribute( "data-view-only" ) ) await SocialApi.post( "/api/v1/markers" , { notifications: { last_read_id: id } } );
	},

	async direct( holder ) {
		const found = await SocialApi.get( "/api/v1/conversations" , { limit: 40 } );
		if ( found.length === 0 ) {
			holder.replaceChildren( this.empty( "direct" ) );
			return;
		}
		holder.replaceChildren( ...found.map( ( each ) => {
			const names = each.accounts.map( ( account ) => Posts.name( account ) ).join( ", " ) || Posts.name( this.me );
			const words = Dom.el( "div" , { class: "text-truncate text-body-secondary" } );
			words.textContent = SocialApi.html( each.last_status.content ).textContent;
			return Dom.el( "a" , { class: "card conversation" , attrs: { href: SocialApi.postPath( each.last_status ) } , on: { click: () => { if ( each.unread ) SocialApi.post( "/api/v1/conversations/" + each.id + "/read" ).catch( () => {} ); } } , children: [
				Dom.el( "div" , { class: "card-body person" , children: [
					Posts.avatar( each.accounts[ 0 ] || this.me ),
					Dom.el( "div" , { class: "post-who" , children: [ Dom.el( "span" , { class: "post-name" , text: names } ) , words ] } ),
					Dom.el( "div" , { class: "ms-auto text-end" , children: [ Dom.when( each.last_status.created_at ) , each.unread ? Dom.badge( SocialApi.text( "unread" ) , "primary" ) : Dom.el( "span" ) ] } ),
				] } ),
			] } );
		} ) );
	},

	// ---- Finding and following ----

	search( holder ) {
		const query = new URLSearchParams( window.location.search ).get( "q" ) || "";
		const input = Dom.el( "input" , { class: "form-control" , attrs: { type: "search" , "aria-label": SocialApi.text( "search_label" ) , placeholder: SocialApi.text( this.profile.federates ? "search_placeholder_federated" : "search_placeholder" ) } } );
		const found = Dom.el( "div" , { class: "vstack gap-3" } );
		let asked = 0;
		const run = async ( resolve ) => {
			const text = input.value.trim();
			asked += 1;
			const own = asked;
			if ( text === "" ) {
				found.replaceChildren();
				return;
			}
			const answer = await SocialApi.attempt( () => SocialApi.get( "/api/v2/search" , { q: text , resolve: resolve } ) );
			if ( !answer || own !== asked ) return;
			const parts = [];
			if ( answer.accounts.length > 0 ) {
				const people = Dom.el( "div" , { class: "card-body vstack gap-3" } );
				await People.list( people , answer.accounts );
				parts.push( Dom.el( "div" , { class: "card" , children: [ people ] } ) );
			}
			if ( answer.hashtags.length > 0 ) parts.push( Dom.el( "div" , { class: "d-flex flex-wrap gap-2" , children: answer.hashtags.map( ( tag ) => Dom.el( "a" , { class: "btn btn-sm btn-outline-secondary" , text: "#" + tag.name , attrs: { href: "/tags/" + encodeURIComponent( tag.name ) } } ) ) } ) );
			parts.push( ...answer.statuses.map( ( each ) => Posts.kept( each ) ) );
			if ( own === asked ) found.replaceChildren( ...( parts.length > 0 ? parts : [ this.empty( "search" ) ] ) );
		};
		// Another server is asked only when the search is sent, not at each letter.
		const form = Dom.el( "form" , { class: "d-flex gap-2" , attrs: { role: "search" } , children: [ input , Dom.el( "button" , { class: "btn btn-primary" , text: SocialApi.text( "search_button" ) , attrs: { type: "submit" } } ) ] } );
		Dom.onSubmit( form , async ( event ) => {
			event.preventDefault();
			await run( true );
		} );
		Dom.typed( input , () => run( false ) );
		input.value = query;
		holder.replaceChildren( form , found );
		input.focus();
		if ( query ) run( false );
	},

	answers( account , done ) {
		const answer = ( name ) => () => SocialApi.attempt( async () => {
			await SocialApi.post( "/api/v1/follow_requests/" + account.id + "/" + name );
			done();
		} );
		return [
			SocialApi.button( "accept" , { class: "btn-primary" , run: answer( "authorize" ) } ),
			SocialApi.button( "refuse" , { run: answer( "reject" ) } ),
		];
	},

	async people( holder ) {
		const card = ( key , rows ) => Dom.el( "section" , { class: "card" , children: [ Dom.el( "div" , { class: "card-body vstack gap-3" , children: [ Dom.el( "h3" , { class: "card-title mb-0" , text: SocialApi.text( key ) } ) , rows ] } ) ] } );
		const [ requests , everyone , blocked , muted , domains ] = await Promise.all( [
			SocialApi.get( "/api/v1/follow_requests" , { limit: 80 } ),
			SocialApi.get( "/api/v1/directory" , { local: true , limit: 80 , order: "active" } ),
			SocialApi.get( "/api/v1/blocks" , { limit: 80 } ),
			SocialApi.get( "/api/v1/mutes" , { limit: 80 } ),
			SocialApi.get( "/api/v1/domain_blocks" ),
		] );
		const again = () => this.show( "people" );
		const parts = [];
		const add = async ( key , accounts , buttonsOf ) => {
			const rows = Dom.el( "div" , { class: "vstack gap-3" } );
			await People.list( rows , accounts , buttonsOf );
			parts.push( card( key , rows ) );
		};
		const undo = ( key , name ) => ( account ) => [ SocialApi.button( key , { run: () => SocialApi.attempt( async () => {
			await People.act( account , name );
			again();
		} ) } ) ];
		if ( requests.length > 0 ) await add( "requests_heading" , requests , ( account ) => this.answers( account , again ) );
		await add( "people_heading" , everyone.filter( ( account ) => account.id !== this.me.id ) );
		if ( muted.length > 0 ) await add( "muted_heading" , muted , undo( "unmute" , "unmute" ) );
		if ( blocked.length > 0 ) await add( "blocked_heading" , blocked , undo( "unblock" , "unblock" ) );
		if ( domains.length > 0 ) {
			parts.push( card( "domains_heading" , Dom.el( "div" , { class: "vstack gap-2" , children: domains.map( ( domain ) => Dom.el( "div" , { class: "person" , children: [
				Dom.el( "span" , { text: domain } ),
				Dom.el( "div" , { class: "ms-auto" , children: [ SocialApi.button( "unblock" , { run: () => People.domain( domain , false , again ) } ) ] } ),
			] } ) ) } ) ) );
		}
		holder.replaceChildren( ...parts );
	},

	// ---- Lists and filters ----

	listForm( list ) {
		return Dom.form( {
			title: SocialApi.text( list ? "list_edit" : "list_new" ),
			fields: [
				{ name: "title" , label: SocialApi.text( "list_title" ) , value: list ? list.title : "" , required: true , maxLength: 100 },
				{ name: "replies_policy" , label: SocialApi.text( "list_replies" ) , type: "select" , value: list ? list.replies_policy : "list" , options: [ "none" , "list" , "followed" ].map( ( value ) => ( { value: value , label: SocialApi.text( "list_replies_" + value ) } ) ) },
				{ name: "exclusive" , label: SocialApi.text( "list_exclusive" ) , type: "checkbox" , value: list ? list.exclusive : false },
			],
			save: ( values ) => list ? SocialApi.put( "/api/v1/lists/" + list.id , values ) : SocialApi.post( "/api/v1/lists" , values ),
		} );
	},

	async lists( holder ) {
		const lists = await SocialApi.get( "/api/v1/lists" );
		const make = SocialApi.button( "list_new" , { class: "btn-primary" , run: async () => {
			const made = await this.listForm();
			if ( made ) Nav.go( "/lists/" + made.id );
		} } );
		holder.replaceChildren(
			Dom.el( "div" , { class: "row-actions" , attrs: { "data-write": "" } , children: [ make ] } ),
			lists.length === 0 ? this.empty( "lists" ) : Dom.el( "div" , { class: "list-group" , children: lists.map( ( list ) => Dom.el( "a" , { class: "list-group-item list-group-item-action" , text: list.title , attrs: { href: "/lists/" + list.id } } ) ) } ),
		);
	},

	async list( holder , id ) {
		const list = await SocialApi.get( "/api/v1/lists/" + id );
		this.title( list.title );
		const members = Dom.el( "div" , { class: "vstack gap-3" } );
		const draw = async () => {
			const [ on , followed ] = await Promise.all( [
				SocialApi.get( "/api/v1/lists/" + id + "/accounts" , { limit: 0 } ),
				SocialApi.get( "/api/v1/accounts/" + this.me.id + "/following" , { limit: 80 } ),
			] );
			const change = ( key , method ) => ( account ) => SocialApi.button( key , { run: () => SocialApi.attempt( async () => {
				await SocialApi.send( method , "/api/v1/lists/" + id + "/accounts" , { account_ids: [ account.id ] } );
				await draw();
			} ) } );
			const off = followed.filter( ( account ) => !on.some( ( each ) => each.id === account.id ) );
			const [ remove , add ] = [ change( "remove" , "DELETE" ) , change( "add" , "POST" ) ];
			await People.list( members , on.concat( off ) , ( account ) => [ on.includes( account ) ? remove( account ) : add( account ) ] );
		};
		await draw();
		const head = Dom.el( "section" , { class: "card" , attrs: { "data-write": "" } , children: [ Dom.el( "div" , { class: "card-body vstack gap-3" , children: [
			Dom.el( "div" , { class: "person" , children: [
				Dom.el( "h2" , { class: "h4 mb-0" , text: list.title } ),
				Dom.el( "div" , { class: "row-actions ms-auto" , children: [
					SocialApi.button( "edit" , { run: async () => { if ( await this.listForm( list ) ) this.show( "list" ); } } ),
					SocialApi.button( "delete" , { class: "btn-outline-danger" , run: async () => {
						if ( !( await Dom.confirm( SocialApi.text( "list_delete_confirm" , { title: list.title } ) ) ) ) return;
						await SocialApi.attempt( async () => {
							await SocialApi.remove( "/api/v1/lists/" + id );
							Nav.go( "/lists" );
						} );
					} } ),
				] } ),
			] } ),
			Dom.el( "details" , { children: [ Dom.el( "summary" , { class: "mb-3" , text: SocialApi.text( "list_members" ) } ) , members ] } ),
		] } ) ] } );
		await this.feed( holder , "/api/v1/timelines/list/" + id , {} , { before: head } );
	},

	filterForm( filter ) {
		const own = filter || { title: "" , context: [ "home" , "public" , "notifications" , "thread" ] , filter_action: "warn" , keywords: [] };
		return Dom.form( {
			title: SocialApi.text( filter ? "filter_edit" : "filter_new" ),
			fields: [
				{ name: "title" , label: SocialApi.text( "filter_title" ) , value: own.title , required: true , maxLength: 100 },
				{ name: "words" , label: SocialApi.text( "filter_words" ) , value: own.keywords.map( ( each ) => each.keyword ).join( ", " ) , required: true , help: SocialApi.text( "filter_words_help" ) },
				{ name: "context" , label: SocialApi.text( "filter_where" ) , type: "checks" , value: own.context , options: [ "home" , "public" , "notifications" , "thread" , "account" ].map( ( value ) => ( { value: value , label: SocialApi.text( "filter_in_" + value ) } ) ) },
				{ name: "filter_action" , label: SocialApi.text( "filter_action" ) , type: "select" , value: own.filter_action , options: [ "warn" , "hide" ].map( ( value ) => ( { value: value , label: SocialApi.text( "filter_" + value ) } ) ) },
			],
			save: ( values ) => {
				const words = values.words.split( "," ).map( ( word ) => word.trim() ).filter( Boolean );
				const kept = own.keywords.filter( ( each ) => words.includes( each.keyword ) );
				const changes = own.keywords.filter( ( each ) => !kept.includes( each ) ).map( ( each ) => ( { id: each.id , _destroy: true } ) );
				words.filter( ( word ) => !kept.some( ( each ) => each.keyword === word ) ).forEach( ( word ) => changes.push( { keyword: word , whole_word: true } ) );
				const sent = { title: values.title , context: values.context , filter_action: values.filter_action , keywords_attributes: changes };
				return filter ? SocialApi.put( "/api/v2/filters/" + filter.id , sent ) : SocialApi.post( "/api/v2/filters" , sent );
			},
		} );
	},

	async filters( holder ) {
		const filters = await SocialApi.get( "/api/v2/filters" );
		const again = () => this.show( "filters" );
		const rows = filters.map( ( filter ) => Dom.el( "div" , { class: "person" , children: [
			Dom.el( "div" , { class: "post-who" , children: [ Dom.el( "span" , { class: "post-name" , text: filter.title } ) , Dom.el( "span" , { class: "post-acct" , text: filter.keywords.map( ( each ) => each.keyword ).join( ", " ) } ) ] } ),
			Dom.el( "div" , { class: "row-actions ms-auto" , children: [
				SocialApi.button( "edit" , { run: async () => { if ( await this.filterForm( filter ) ) again(); } } ),
				SocialApi.button( "delete" , { class: "btn-outline-danger" , run: () => SocialApi.attempt( async () => {
					await SocialApi.remove( "/api/v2/filters/" + filter.id );
					again();
				} ) } ),
			] } ),
		] } ) );
		holder.replaceChildren(
			Dom.el( "p" , { class: "text-body-secondary mb-0" , text: SocialApi.text( "filters_about" ) } ),
			Dom.el( "div" , { class: "row-actions" , attrs: { "data-write": "" } , children: [ SocialApi.button( "filter_new" , { class: "btn-primary" , run: async () => { if ( await this.filterForm() ) again(); } } ) ] } ),
			rows.length === 0 ? this.empty( "filters" ) : Dom.el( "section" , { class: "card" , children: [ Dom.el( "div" , { class: "card-body vstack gap-3" , children: rows } ) ] } ),
		);
	},

	// ---- Hearing of changes ----

	// One stream for the caller, and one more while a public timeline shows.
	listen() {
		const wanted = [ "user" ];
		if ( this.place && this.place.stream && this.place.stream !== "user" ) wanted.push( this.place.stream );
		this.streams = this.streams || {};
		Object.keys( this.streams ).filter( ( name ) => !wanted.includes( name ) ).forEach( ( name ) => {
			this.streams[ name ].close();
			delete this.streams[ name ];
		} );
		wanted.filter( ( name ) => !this.streams[ name ] ).forEach( ( name ) => {
			const source = new EventSource( "/api/v1/streaming/" + name.replace( ":" , "/" ) );
			this.streams[ name ] = source;
			const on = ( kind , run ) => source.addEventListener( kind , ( event ) => run( JSON.parse( event.data ) ) );
			on( "update" , ( status ) => this.arrived( name , status ) );
			on( "status.update" , ( status ) => Posts.changed( status ) );
			source.addEventListener( "delete" , ( event ) => Posts.gone( event.data ) );
			on( "notification" , ( told ) => this.heard( told ) );
		} );
	},

	arrived( stream , status ) {
		const place = this.place;
		if ( !place || place.stream !== stream || !place.list.isConnected ) return;
		if ( place.list.querySelector( '[data-entry="' + status.id + '"]' ) || status.account.id === this.me.id ) return;
		place.waiting += 1;
		place.news.textContent = SocialApi.count( "new_posts" , place.waiting );
		place.news.hidden = false;
	},

	heard( told ) {
		if ( this.place && this.place.told && this.place.told.isConnected && !document.hidden ) {
			const list = this.place.told;
			if ( !list.querySelector( ".told" ) ) list.replaceChildren();
			list.prepend( this.told( told ) );
			SocialApi.attempt( () => this.read( told.id ) );
			return;
		}
		this.setUnread( this.unread + 1 );
	},

	// ---- The card on Account ----

	async connectedApps() {
		const holder = Dom.get( "connected-apps" );
		const { address , apps } = await SocialApi.get( "/api/social/apps" );
		Dom.show( Dom.get( "connected-apps-panel" ) , true );
		Dom.text( Dom.get( "connected-apps-server" ) , address ? SocialApi.text( "apps_server" , { address } ) : SocialApi.text( "apps_nowhere" ) );
		if ( apps.length === 0 ) {
			holder.replaceChildren( this.empty( "apps" ) );
			return;
		}
		holder.replaceChildren( ...apps.map( ( app ) => Dom.el( "div" , { class: "person" , children: [
			Dom.el( "div" , { class: "post-who" , children: [
				Dom.el( "span" , { class: "post-name" , text: app.name } ),
				Dom.el( "span" , { class: "post-acct" , children: [ Dom.el( "span" , { text: SocialApi.text( "app_used" ) + " " } ) , Dom.when( app.last_used_at || app.created_at ) ] } ),
			] } ),
			Dom.el( "div" , { class: "ms-auto" , children: [ SocialApi.button( "app_sign_out" , { class: "btn-outline-danger" , run: () => SocialApi.attempt( async () => {
				await Api.post( "/api/social/apps/" + encodeURIComponent( app.id ) + "/disconnect" );
				await this.connectedApps();
			} ) } ) ] } ),
		] } ) ) );
	},
};
