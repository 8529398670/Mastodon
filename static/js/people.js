// Someone's account: as a row, in a menu, and as their own screen.
const People = {
	row( account , buttons ) {
		return Dom.el( "div" , { class: "person" , attrs: { "data-person": account.id } , children: [
			Posts.avatar( account ),
			Dom.el( "div" , { class: "post-who" , children: [
				Dom.el( "a" , { class: "post-name" , text: Posts.name( account ) , attrs: { href: SocialApi.accountPath( account ) } } ),
				Dom.el( "span" , { class: "post-acct" , text: "@" + account.acct } ),
			] } ),
			Dom.el( "div" , { class: "row-actions ms-auto" , children: ( buttons || [] ).filter( Boolean ) } ),
		] } );
	},

	act( account , name , body ) {
		return SocialApi.post( "/api/v1/accounts/" + account.id + "/" + name , body );
	},

	// What can be done to someone else, for a menu.
	menu( account , options ) {
		const settings = options || {};
		const known = settings.relationship || {};
		const who = "@" + account.acct;
		const does = ( key , name , asks , body ) => SocialApi.button( key , {
			class: asks ? "btn-outline-danger" : "btn-outline-secondary",
			run: async () => {
				if ( asks && !( await Dom.confirm( SocialApi.text( asks , { name: who } ) ) ) ) return;
				await SocialApi.attempt( async () => {
					await this.act( account , name , body );
					Dom.toast( SocialApi.text( key + "_done" , { name: who } ) , "ok" );
					if ( settings.done ) settings.done();
					else if ( name === "mute" || name === "block" ) Social.forget( account );
				} );
			},
		} );
		const items = [
			known.muting ? does( "unmute" , "unmute" ) : does( "mute" , "mute" ),
			known.blocking ? does( "unblock" , "unblock" ) : does( "block" , "block" , "block_confirm" ),
			SocialApi.button( "report" , { class: "btn-outline-danger" , run: () => this.report( account , settings.status ) } ),
		];
		if ( known.following ) {
			items.unshift( SocialApi.button( known.showing_reblogs ? "hide_boosts" : "show_boosts" , { run: () => SocialApi.attempt( async () => {
				await this.act( account , "follow" , { reblogs: !known.showing_reblogs } );
				settings.done();
			} ) } ) );
		}
		if ( known.followed_by ) items.unshift( does( "remove_follower" , "remove_from_followers" , "remove_follower_confirm" ) );
		if ( account.acct.includes( "@" ) ) {
			const domain = account.acct.split( "@" )[ 1 ];
			items.push( SocialApi.button( known.domain_blocking ? "unblock_domain" : "block_domain" , { class: "btn-outline-danger" , run: () => this.domain( domain , !known.domain_blocking , settings.done ) } ) );
		}
		if ( Social.profile.is_moderator ) items.push( ...Moderation.menu( account ) );
		return items;
	},

	async domain( domain , block , done ) {
		if ( block && !( await Dom.confirm( SocialApi.text( "block_domain_confirm" , { domain: domain } ) ) ) ) return;
		await SocialApi.attempt( async () => {
			await SocialApi.send( block ? "POST" : "DELETE" , "/api/v1/domain_blocks" , { domain: domain } );
			Dom.toast( SocialApi.text( block ? "block_domain_done" : "unblock_domain_done" , { domain: domain } ) , "ok" );
			if ( done ) done();
		} );
	},

	report( account , status ) {
		return Dom.form( {
			title: SocialApi.text( "report_heading" , { name: "@" + account.acct } ),
			submit: SocialApi.text( "report" ),
			fields: [
				{ name: "category" , label: SocialApi.text( "report_why" ) , type: "select" , options: [ "spam" , "violation" , "other" ].map( ( value ) => ( { value: value , label: SocialApi.text( "report_" + value ) } ) ) },
				{ name: "comment" , label: SocialApi.text( "report_comment" ) , maxLength: 1000 },
			],
			save: async ( values ) => {
				await SocialApi.post( "/api/v1/reports" , Object.assign( { account_id: account.id , status_ids: status ? [ status.id ] : [] } , values ) );
				Dom.toast( SocialApi.text( "report_done" ) , "ok" );
			},
		} );
	},

	followButton( account , relationship , done ) {
		const key = relationship.following ? "unfollow" : relationship.requested ? "cancel_request" : relationship.followed_by ? "follow_back" : "follow";
		const on = relationship.following || relationship.requested;
		return SocialApi.button( key , {
			class: on ? "btn-outline-secondary" : "btn-primary",
			run: () => SocialApi.attempt( async () => done( await this.act( account , on ? "unfollow" : "follow" ) ) ),
		} );
	},

	// A list of people with a follow button each.
	async list( holder , accounts , buttonsOf ) {
		if ( accounts.length === 0 ) {
			holder.replaceChildren( Social.empty( "nobody" ) );
			return;
		}
		const known = Social.me.id ? await SocialApi.get( "/api/v1/accounts/relationships" , { id: accounts.map( ( account ) => account.id ) } ) : [];
		const draw = ( account , relationship ) => {
			const buttons = buttonsOf ? buttonsOf( account ) : [];
			if ( !buttonsOf && Social.me.id && account.id !== Social.me.id ) {
				buttons.push( this.followButton( account , relationship || {} , ( after ) => {
					const row = holder.querySelector( '[data-person="' + account.id + '"]' );
					if ( row ) row.replaceWith( draw( account , after ) );
				} ) );
			}
			return this.row( account , buttons );
		};
		holder.replaceChildren( ...accounts.map( ( account ) => draw( account , known.find( ( each ) => each.id === account.id ) ) ) );
	},

	// Someone's own screen.
	async profile( holder , acct , tab ) {
		const account = await SocialApi.get( "/api/v1/accounts/lookup" , { acct: acct } );
		const isOwn = account.id === Social.me.id;
		const draw = async () => {
			const relationship = isOwn || !Social.me.id ? {} : ( await SocialApi.get( "/api/v1/accounts/relationships" , { id: [ account.id ] } ) )[ 0 ];
			head.replaceChildren( this.head( account , relationship , isOwn , draw ) );
		};
		const head = Dom.el( "div" );
		const body = Dom.el( "div" , { class: "vstack gap-3" } );
		const tabs = [ "posts" , "replies" , "media" , "following" , "followers" ];
		const bar = Dom.el( "div" , { class: "nav nav-pills post-tabs" , attrs: { role: "tablist" } } );
		const open = ( name ) => {
			Dom.all( "button" , bar ).forEach( ( button ) => {
				const on = button.dataset.tab === name;
				button.classList.toggle( "active" , on );
				button.setAttribute( "aria-selected" , String( on ) );
			} );
			const base = "/api/v1/accounts/" + account.id;
			if ( name === "following" || name === "followers" ) {
				const people = Dom.el( "div" , { class: "card-body vstack gap-3" } );
				body.replaceChildren( Dom.el( "div" , { class: "card" , children: [ people ] } ) );
				return SocialApi.attempt( async () => this.list( people , await SocialApi.get( base + "/" + name , { limit: 80 } ) ) );
			}
			const wants = { posts: { exclude_replies: true } , replies: {} , media: { only_media: true } }[ name ];
			const load = async ( maxId ) => {
				const page = await SocialApi.get( base + "/statuses" , Object.assign( { max_id: maxId } , wants ) );
				if ( maxId || name !== "posts" ) return page;
				const pinned = await SocialApi.get( base + "/statuses" , { pinned: true } );
				pinned.forEach( ( each ) => { each.is_pinned_here = true; } );
				return pinned.concat( page.filter( ( each ) => !pinned.some( ( pin ) => pin.id === each.id ) ) );
			};
			return Social.timeline( body , load );
		};
		tabs.forEach( ( name ) => bar.append( Dom.el( "button" , { class: "nav-link" , text: SocialApi.text( "tab_" + name ) , attrs: { type: "button" , role: "tab" , "data-tab": name } , on: { click: () => open( name ) } } ) ) );
		const finder = Social.canVisitorsSearch && account.indexable ? this.finder( account , body , ( isSearching ) => {
			if ( isSearching ) Dom.all( "button" , bar ).forEach( ( button ) => {
				button.classList.remove( "active" );
				button.setAttribute( "aria-selected" , "false" );
			} );
			else SocialApi.attempt( () => open( "posts" ) );
		} ) : null;
		holder.replaceChildren( ...[ head , finder , bar , body ].filter( Boolean ) );
		Social.title( Posts.name( account ) );
		await draw();
		await open( tab || "posts" );
	},

	// Searches one person's posts, for someone who is not signed in. Only when
	// it is sent, not at each letter: visitors have few searches a minute.
	finder( account , body , onChange ) {
		const input = Dom.el( "input" , { class: "form-control" , attrs: { type: "search" , minlength: 2 , maxlength: 100 , "aria-label": SocialApi.text( "search_posts_label" ) , placeholder: SocialApi.text( "search_posts_label" ) } } );
		const form = Dom.el( "form" , { class: "d-flex gap-2" , attrs: { role: "search" } , children: [ input , Dom.el( "button" , { class: "btn btn-primary" , text: SocialApi.text( "search_button" ) , attrs: { type: "submit" } } ) ] } );
		const say = ( key ) => body.replaceChildren( Dom.el( "p" , { class: "text-body-secondary text-center py-4 mb-0" , attrs: { role: "status" } , text: SocialApi.text( key ) } ) );
		Dom.onSubmit( form , async ( event ) => {
			event.preventDefault();
			const text = input.value.trim();
			if ( text === "" ) {
				onChange( false );
				return;
			}
			onChange( true );
			try {
				const found = ( await SocialApi.get( "/api/v2/search" , { q: text , type: "statuses" , account_id: account.id , limit: 20 } ) ).statuses;
				if ( found.length === 0 ) say( "empty_search" );
				else body.replaceChildren( ...found.map( ( each ) => Posts.kept( each , { reader: false } ) ) );
			} catch ( error ) {
				if ( error.status === 429 ) say( "search_too_many" );
				else body.replaceChildren( Dom.el( "p" , { class: "text-danger text-center py-4 mb-0" , attrs: { role: "alert" } , text: error.message } ) );
			}
		} );
		return form;
	},

	head( account , relationship , isOwn , redraw ) {
		const note = Dom.el( "div" , { class: "post-words" } );
		note.append( SocialApi.html( account.note ) );
		const fields = ( account.fields || [] ).map( ( field ) => {
			const value = Dom.el( "dd" , { class: "mb-0" } );
			value.append( SocialApi.html( field.value ) );
			return Dom.el( "div" , { children: [ Dom.el( "dt" , { text: field.name } ) , value ] } );
		} );
		const buttons = [];
		if ( isOwn ) {
			buttons.push( Dom.el( "a" , { class: "btn btn-sm btn-outline-secondary" , text: SocialApi.text( "edit_profile" ) , attrs: { href: "/profile-settings" } } ) );
		} else if ( Social.me.id ) {
			buttons.push( this.followButton( account , relationship , redraw ) );
			buttons.push( Dom.rowMenu( Posts.name( account ) , this.menu( account , { relationship: relationship , done: redraw } ) ) );
		}
		const notes = [];
		if ( relationship.followed_by ) notes.push( Dom.badge( SocialApi.text( "follows_you" ) ) );
		if ( relationship.muting ) notes.push( Dom.badge( SocialApi.text( "muted" ) , "warning" ) );
		if ( relationship.blocking ) notes.push( Dom.badge( SocialApi.text( "blocked" ) , "danger" ) );
		if ( account.bot ) notes.push( Dom.badge( SocialApi.text( "bot" ) ) );
		if ( account.locked ) notes.push( Dom.badge( SocialApi.text( "locked" ) ) );
		return Dom.el( "section" , { class: "card profile" , children: [
			Dom.el( "img" , { class: "profile-header" , attrs: { src: account.header , alt: "" } } ),
			Dom.el( "div" , { class: "card-body vstack gap-3" , children: [
				Dom.el( "div" , { class: "profile-top" , children: [
					Posts.avatar( account , "lg" ),
					Dom.el( "div" , { class: "row-actions ms-auto" , attrs: { "data-write": "" } , children: buttons } ),
				] } ),
				Dom.el( "div" , { children: [
					Dom.el( "h2" , { class: "h4 mb-0" , text: Posts.name( account ) } ),
					Dom.el( "p" , { class: "text-body-secondary mb-1" , text: "@" + ( account.acct.includes( "@" ) ? account.acct : account.acct + "@" + Social.profile.domain ) } ),
					Dom.el( "div" , { class: "d-flex flex-wrap gap-2" , children: notes } ),
				] } ),
				note,
				fields.length > 0 ? Dom.el( "dl" , { class: "profile-fields mb-0" , children: fields } ) : Dom.el( "span" ),
				Dom.el( "p" , { class: "text-body-secondary mb-0" , text: [
					SocialApi.count( "posts" , account.statuses_count ),
					SocialApi.count( "following" , account.following_count ),
					SocialApi.count( "followers" , account.followers_count ),
				].join( " · " ) } ),
			] } ),
		] } );
	},

	// The Profile settings screen: everything about one's own account that
	// other people see, and how one's new posts start out.
	async settings( holder ) {
		const me = Social.me = await SocialApi.get( "/api/v1/accounts/verify_credentials" );
		const own = me.source;
		const extra = [ 0 , 1 , 2 , 3 ].flatMap( ( index ) => {
			const field = own.fields[ index ] || { name: "" , value: "" };
			return [
				{ name: "label" + index , label: SocialApi.text( "profile_field_label" , { number: index + 1 } ) , value: field.name , maxLength: 255 },
				{ name: "content" + index , label: SocialApi.text( "profile_field_content" , { number: index + 1 } ) , value: field.value , maxLength: 255 },
			];
		} );
		const groups = [
			[ "profile_group_about" , [
				{ name: "display_name" , label: SocialApi.text( "profile_name" ) , value: me.display_name , maxLength: 30 },
				{ name: "note" , label: SocialApi.text( "profile_note" ) , value: own.note , maxLength: 500 },
				{ name: "avatar" , label: SocialApi.text( "profile_avatar" ) , type: "file" },
				{ name: "header" , label: SocialApi.text( "profile_header" ) , type: "file" },
				{ name: "color" , label: SocialApi.text( "profile_color" ) , type: "color" , value: own.color , help: SocialApi.text( "profile_color_help" ),
					reset: { label: SocialApi.text( "profile_color_reset" ) , value: "#90959c" } },
			] ],
			[ "profile_group_posting" , [
				{ name: "privacy" , label: SocialApi.text( "profile_privacy" ) , type: "select" , value: own.privacy , options: [ "public" , "unlisted" , "private" ].map( ( value ) => ( { value: value , label: SocialApi.text( "visibility_" + value ) } ) ) },
				{ name: "b91_button" , label: SocialApi.text( "profile_b91" ) , type: "checkbox" , value: own.b91_button , help: SocialApi.text( "profile_b91_help" ) },
			] ],
			[ "profile_group_privacy" , [
				{ name: "locked" , label: SocialApi.text( "profile_locked" ) , type: "checkbox" , value: me.locked , help: SocialApi.text( "profile_locked_help" ) },
				{ name: "discoverable" , label: SocialApi.text( "profile_discoverable" ) , type: "checkbox" , value: me.discoverable },
				{ name: "indexable" , label: SocialApi.text( "profile_indexable" ) , type: "checkbox" , value: me.indexable , help: SocialApi.text( "profile_indexable_help" ) },
				{ name: "bot" , label: SocialApi.text( "profile_bot" ) , type: "checkbox" , value: me.bot },
			] ],
			[ "profile_group_extra" , extra ],
		];
		const built = [];
		const cards = groups.map( ( [ heading , fields ] ) => {
			const made = fields.map( ( field ) => Dom.formField( field , "profile-settings-" + field.name ) );
			built.push( ...made );
			return Dom.el( "section" , { class: "card" , children: [ Dom.el( "div" , { class: "card-body vstack gap-3" , children: [
				Dom.el( "h3" , { class: "card-title mb-0" , text: SocialApi.text( heading ) } ),
				...made.map( ( item ) => item.element ),
			] } ) ] } );
		} );
		const read = () => Object.fromEntries( built.map( ( item ) => [ item.name , item.read() ] ) );
		const form = Dom.el( "form" , { class: "vstack gap-3 profile-settings" , attrs: { autocomplete: "off" , "data-write": "" } , children: [
			...cards,
			Dom.el( "div" , { children: [ Dom.el( "button" , { class: "btn btn-primary" , text: SocialApi.text( "save" ) , attrs: { type: "submit" } } ) ] } ),
		] } );
		const before = JSON.stringify( read() );
		form.isDirty = () => JSON.stringify( read() ) !== before;
		Dom.onSubmit( form , async ( event ) => {
			event.preventDefault();
			const values = read();
			const sent = new FormData();
			[ "display_name" , "note" , "locked" , "discoverable" , "indexable" , "bot" ].forEach( ( name ) => sent.append( name , values[ name ] ) );
			sent.append( "source[privacy]" , values.privacy );
			sent.append( "source[b91_button]" , values.b91_button );
			sent.append( "source[color]" , values.color );
			[ 0 , 1 , 2 , 3 ].forEach( ( index ) => {
				sent.append( "fields_attributes[" + index + "][name]" , values[ "label" + index ] );
				sent.append( "fields_attributes[" + index + "][value]" , values[ "content" + index ] );
			} );
			[ "avatar" , "header" ].forEach( ( name ) => {
				const file = form.querySelector( "#profile-settings-" + name ).files[ 0 ];
				if ( file ) sent.append( name , file );
			} );
			await SocialApi.attempt( async () => {
				Social.me = await SocialApi.changeProfile( sent );
				Dom.toast( SocialApi.text( "profile_saved" ) , "ok" );
				if ( form.isConnected ) await this.settings( holder );
			} );
		} );
		holder.replaceChildren( form );
	},
};
