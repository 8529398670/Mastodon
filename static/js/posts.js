// A post, as every screen shows it, with everything that can be done to it.
const Posts = {
	icons: { public: "globe" , unlisted: "moon" , private: "lock" , direct: "at" },

	// options.reader is false for someone who is not signed in.
	// options.focused is the post its own page is about.
	card( status , options ) {
		const settings = Object.assign( { reader: true } , options );
		const shown = status.reblog || status;
		const card = Dom.el( "article" , {
			class: "card post" + ( settings.focused ? " post-focused" : "" ),
			attrs: { "data-post": shown.id , "data-entry": status.id , "aria-label": SocialApi.text( "post_by" , { name: this.name( shown.account ) } ) },
		} );
		const body = Dom.el( "div" , { class: "card-body" } );
		card.append( body );
		if ( status.reblog ) {
			body.append( Dom.el( "p" , { class: "post-boost" , children: [
				SocialApi.icon( "repeat" ),
				Dom.el( "a" , { text: SocialApi.text( "boosted_by" , { name: this.name( status.account ) } ) , attrs: { href: SocialApi.accountPath( status.account ) } } ),
			] } ) );
		}
		body.append( this.head( shown ) );
		const inner = [ this.words( shown ) , this.media( shown ) , this.poll( shown , settings.reader ) ].filter( Boolean );
		body.append( ...this.behind( shown , inner ) );
		body.append( settings.reader ? this.actions( shown , status , settings ) : this.visitorActions( shown ) );
		this.onRightClick( card );
		return card;
	},

	name( account ) { return account.display_name || account.username; },

	avatar( account , size ) {
		return Dom.el( "img" , { class: "avatar" + ( size ? " avatar-" + size : "" ) , attrs: { src: account.avatar , alt: "" , loading: "lazy" } } );
	},

	head( status ) {
		const account = status.account;
		const path = SocialApi.accountPath( account );
		const time = Dom.when( status.created_at );
		const facts = [ Dom.el( "a" , { class: "post-time" , attrs: { href: SocialApi.postPath( status ) } , children: [ time ] } ) ];
		if ( status.edited_at ) {
			facts.push( Dom.el( "button" , {
				class: "btn btn-link btn-sm post-edited",
				text: SocialApi.text( "edited" ),
				attrs: { type: "button" },
				on: { click: () => this.history( status ) },
			} ) );
		}
		const visibility = SocialApi.text( "visibility_" + status.visibility );
		facts.push( Dom.el( "span" , { attrs: { title: visibility } , children: [
			SocialApi.icon( this.icons[ status.visibility ] || "globe" ),
			Dom.el( "span" , { class: "visually-hidden" , text: visibility } ),
		] } ) );
		return Dom.el( "header" , { class: "post-head" , children: [
			Dom.el( "a" , { attrs: { href: path , tabindex: "-1" , "aria-hidden": "true" } , children: [ this.avatar( account ) ] } ),
			Dom.el( "div" , { class: "post-who" , children: [
				Dom.el( "a" , { class: "post-name" , text: this.name( account ) , attrs: { href: path } } ),
				Dom.el( "span" , { class: "post-acct" , text: "@" + account.acct } ),
			] } ),
			Dom.el( "div" , { class: "post-facts" , children: facts } ),
		] } );
	},

	words( status ) {
		if ( !status.content ) return null;
		const words = Dom.el( "div" , { class: "post-words" , attrs: status.language ? { lang: status.language } : {} } );
		words.append( SocialApi.html( status.content , status.mentions ) );
		return words;
	},

	// A content warning or a filter covers the post until it is opened.
	behind( status , inner ) {
		const hit = ( status.filtered || [] ).find( ( each ) => each.filter.filter_action === "warn" );
		const warning = hit ? SocialApi.text( "filtered" , { title: hit.filter.title } ) : status.spoiler_text;
		if ( !warning ) return inner;
		const holder = Dom.el( "div" , { class: "post-covered" , children: inner } );
		holder.hidden = true;
		const button = Dom.el( "button" , {
			class: "btn btn-sm btn-outline-secondary",
			text: SocialApi.text( "show_more" ),
			attrs: { type: "button" , "aria-expanded": "false" },
			on: { click: () => {
				holder.hidden = !holder.hidden;
				button.textContent = SocialApi.text( holder.hidden ? "show_more" : "show_less" );
				button.setAttribute( "aria-expanded" , String( !holder.hidden ) );
			} },
		} );
		return [ Dom.el( "p" , { class: "post-warning" , children: [ Dom.el( "span" , { text: warning } ) , button ] } ) , holder ];
	},

	media( status ) {
		const files = status.media_attachments || [];
		if ( files.length === 0 ) return null;
		const grid = Dom.el( "div" , { class: "post-media post-media-" + Math.min( files.length , 4 ) , children: files.map( ( file ) => this.file( file ) ) } );
		if ( !status.sensitive || status.spoiler_text ) return grid;
		grid.hidden = true;
		const cover = Dom.el( "button" , {
			class: "btn btn-outline-secondary post-sensitive",
			attrs: { type: "button" },
			children: [ SocialApi.icon( "eye-slash" ) , Dom.el( "span" , { text: " " + SocialApi.text( "sensitive" ) } ) ],
			on: { click: () => {
				grid.hidden = false;
				cover.remove();
			} },
		} );
		return Dom.el( "div" , { children: [ cover , grid ] } );
	},

	file( file ) {
		const label = file.description || "";
		if ( file.type === "video" || file.type === "gifv" ) {
			return Dom.el( "video" , { attrs: Object.assign( { src: file.url , controls: "" , preload: "metadata" , playsinline: "" } , label ? { "aria-label": label } : {} ) } );
		}
		if ( file.type === "audio" ) {
			return Dom.el( "audio" , { attrs: Object.assign( { src: file.url , controls: "" , preload: "metadata" } , label ? { "aria-label": label } : {} ) } );
		}
		if ( file.type === "unknown" ) {
			return Dom.el( "a" , { text: SocialApi.text( "open_file" ) , attrs: { href: file.remote_url || file.url , target: "_blank" , rel: "noopener noreferrer" } } );
		}
		const picture = Dom.el( "img" , { attrs: { src: file.preview_url || file.url , alt: label , loading: "lazy" } } );
		return Dom.el( "a" , { attrs: { href: file.url , target: "_blank" , rel: "noopener" , title: label } , children: [ picture ] } );
	},

	poll( status , isReader ) {
		const poll = status.poll;
		if ( !poll ) return null;
		const isOpen = isReader && !poll.expired && !poll.voted && status.account.id !== Social.me.id;
		const holder = Dom.el( "div" , { class: "post-poll" } );
		const total = poll.voters_count || poll.votes_count || 0;
		const foot = [ SocialApi.count( "votes" , poll.votes_count ) ];
		if ( poll.expired ) foot.push( SocialApi.text( "poll_closed" ) );
		else if ( poll.expires_at ) foot.push( SocialApi.text( "poll_ends" , { when: Dom.ago( new Date( poll.expires_at ) ) } ) );
		const line = Dom.el( "p" , { class: "text-body-secondary small mb-0" , text: foot.join( " · " ) } );
		if ( isOpen ) {
			const name = "poll-" + poll.id + "-" + Math.random().toString( 36 ).slice( 2 );
			const boxes = poll.options.map( ( option , index ) => {
				const input = Dom.el( "input" , { class: "form-check-input" , attrs: { type: poll.multiple ? "checkbox" : "radio" , name: name , id: name + index , value: index } } );
				return Dom.el( "div" , { class: "form-check" , children: [ input , Dom.el( "label" , { class: "form-check-label" , text: option.title , attrs: { for: name + index } } ) ] } );
			} );
			const vote = SocialApi.button( "vote" , { class: "btn-primary" , run: () => SocialApi.attempt( async () => {
				const choices = Dom.all( "input:checked" , holder ).map( ( input ) => input.value );
				if ( choices.length === 0 ) return;
				const after = await SocialApi.post( "/api/v1/polls/" + poll.id + "/votes" , { choices: choices } );
				this.changed( Object.assign( {} , status , { poll: after } ) );
			} ) } );
			holder.append( ...boxes , vote , line );
			return holder;
		}
		poll.options.forEach( ( option , index ) => {
			const votes = option.votes_count;
			const share = votes == null || total === 0 ? 0 : Math.round( ( votes / total ) * 100 );
			const mine = ( poll.own_votes || [] ).includes( index );
			const bar = Dom.el( "progress" , { class: "post-poll-bar" , attrs: { max: "100" , value: String( share ) , "aria-label": option.title } } );
			holder.append( Dom.el( "div" , { class: "post-poll-option" , children: [
				Dom.el( "span" , { text: option.title + ( mine ? " ✓" : "" ) } ),
				Dom.el( "span" , { text: votes == null ? "" : share + "%" } ),
				bar,
			] } ) );
		} );
		holder.append( line );
		return holder;
	},

	action( icon , key , options ) {
		const label = SocialApi.text( key );
		const button = Dom.el( "button" , {
			class: "btn btn-link btn-sm post-action" + ( options.on ? " post-action-on" : "" ),
			attrs: Object.assign( { type: "button" , title: label , "aria-label": label } , options.on === undefined ? {} : { "aria-pressed": String( options.on ) } ),
			children: [ SocialApi.icon( icon ) , Dom.el( "span" , { text: options.count ? String( options.count ) : "" } ) ],
			on: { click: options.run },
		} );
		if ( options.disabled ) button.disabled = true;
		return button;
	},

	actions( status , entry , settings ) {
		const act = ( name ) => () => SocialApi.attempt( async () => {
			const after = await SocialApi.post( "/api/v1/statuses/" + status.id + "/" + name );
			this.changed( after.reblog || after );
		} );
		const mayBoost = status.visibility === "public" || status.visibility === "unlisted" || ( status.visibility === "private" && status.account.id === Social.me.id );
		return Dom.el( "div" , { class: "post-actions" , attrs: { role: "group" , "aria-label": SocialApi.text( "actions" ) , "data-write": "" } , children: [
			this.action( "reply" , "reply" , { count: status.replies_count , run: () => this.reply( status , settings ) } ),
			this.action( "repeat" , status.reblogged ? "unboost" : "boost" , { on: Boolean( status.reblogged ) , count: status.reblogs_count , disabled: !mayBoost , run: act( status.reblogged ? "unreblog" : "reblog" ) } ),
			this.action( status.favourited ? "star-fill" : "star" , status.favourited ? "unfavourite" : "favourite" , { on: Boolean( status.favourited ) , count: status.favourites_count , run: act( status.favourited ? "unfavourite" : "favourite" ) } ),
			this.action( status.bookmarked ? "bookmark-fill" : "bookmark" , status.bookmarked ? "unbookmark" : "bookmark" , { on: Boolean( status.bookmarked ) , run: act( status.bookmarked ? "unbookmark" : "bookmark" ) } ),
			this.menu( status , act ),
		] } );
	},

	// Someone who is not signed in can only copy.
	visitorActions( status ) {
		return Dom.el( "div" , { class: "post-actions post-actions-few" , attrs: { role: "group" , "aria-label": SocialApi.text( "actions" ) } , children: [
			Dom.rowMenu( this.name( status.account ) , this.copies( status ) ),
		] } );
	},

	// A right click anywhere on a post opens its menu there. The browser's own
	// menu still comes with Shift, over selected text, and at a long touch.
	onRightClick( card ) {
		let press = null;
		card.addEventListener( "pointerdown" , ( event ) => {
			// Asked now: on a Mac the right click itself selects a word.
			press = { type: event.pointerType , hasSelection: !window.getSelection().isCollapsed };
		} , true );
		card.addEventListener( "contextmenu" , ( event ) => {
			const before = press || { type: event.pointerType , hasSelection: false };
			press = null;
			const holder = card.querySelector( ".post-actions .dropdown" );
			if ( event.shiftKey || before.type === "touch" || before.hasSelection ) return;
			// The menu's own items, and a menu that is hidden from a viewer.
			if ( !holder || holder.offsetParent === null || event.target.closest( ".dropdown-menu" ) ) return;
			event.preventDefault();
			window.getSelection().removeAllRanges();
			holder.openAt( event.clientX , event.clientY );
		} );
	},

	copies( status ) {
		const items = [ SocialApi.button( "copy_link" , { run: () => this.copyLink( status ) } ) ];
		if ( status.content ) {
			items.unshift(
				SocialApi.button( "copy" , { run: () => this.copyWords( this.plain( status ) ) } ),
				SocialApi.button( "copy_formatted" , { run: () => this.copyWords( this.plain( status ) , this.formatted( status ) ) } ),
			);
		}
		return items;
	},

	async copyWords( text , html ) {
		if ( await Dom.copyText( text , html ) ) Dom.toast( I18n.get( "ui.copied" ) , "ok" );
		else App.showError( SocialApi.text( "copy_failed" ) );
	},

	// The words of a post as plain text, its line breaks kept.
	plain( status ) {
		const read = ( node ) => {
			if ( node.nodeType === Node.TEXT_NODE ) return node.nodeValue;
			if ( node.nodeName === "BR" ) return "\n";
			const inner = Array.from( node.childNodes ).map( read ).join( "" );
			if ( node.nodeName === "LI" ) return "\n" + inner + "\n";
			return [ "P" , "PRE" , "BLOCKQUOTE" , "UL" , "OL" ].includes( node.nodeName ) ? "\n\n" + inner + "\n\n" : inner;
		};
		return read( SocialApi.html( status.content ) ).replace( /\n{3,}/g , "\n\n" ).trim();
	},

	// The words of a post as HTML that reads the same anywhere: whole
	// addresses, and nothing only this page's styles understand.
	formatted( status ) {
		const holder = Dom.el( "div" );
		holder.append( SocialApi.html( status.content ) );
		Dom.all( "*" , holder ).forEach( ( node ) => {
			const href = node.href;
			Array.from( node.attributes ).forEach( ( each ) => node.removeAttribute( each.name ) );
			if ( href ) node.setAttribute( "href" , href );
		} );
		return holder.innerHTML;
	},

	menu( status , act ) {
		const isOwn = status.account.id === Social.me.id;
		const who = this.name( status.account );
		const items = this.copies( status );
		if ( isOwn ) {
			items.push(
				SocialApi.button( "edit" , { run: () => this.edit( status ) } ),
				SocialApi.button( status.pinned ? "unpin" : "pin" , { run: act( status.pinned ? "unpin" : "pin" ) } ),
				SocialApi.button( "delete" , { class: "btn-outline-danger" , run: () => this.remove( status ) } ),
			);
		}
		items.push( SocialApi.button( status.muted ? "unmute_thread" : "mute_thread" , { run: act( status.muted ? "unmute" : "mute" ) } ) );
		if ( !isOwn ) {
			items.push( ...People.menu( status.account , { status: status } ) );
			if ( Social.profile.is_moderator ) {
				items.push( SocialApi.button( "moderate_remove" , { class: "btn-outline-danger" , run: () => Moderation.removePost( status ) } ) );
			}
		}
		return Dom.rowMenu( who , items );
	},

	async copyLink( status ) {
		try {
			await navigator.clipboard.writeText( status.url );
			Dom.toast( I18n.get( "ui.copied" ) , "ok" );
		} catch ( error ) {
			App.showError( status.url );
		}
	},

	reply( status , settings ) {
		if ( settings.focused ) {
			const box = document.querySelector( ".view-active .composer textarea" );
			if ( box ) {
				box.focus();
				return;
			}
		}
		Nav.go( SocialApi.postPath( status ) );
	},

	async remove( status ) {
		if ( !( await Dom.confirm( SocialApi.text( "delete_confirm" ) ) ) ) return;
		await SocialApi.attempt( async () => {
			await SocialApi.remove( "/api/v1/statuses/" + status.id );
			this.gone( status.id );
			Dom.toast( SocialApi.text( "deleted" ) , "ok" );
		} );
	},

	async edit( status ) {
		const card = document.querySelector( '.view-active [data-post="' + status.id + '"]' );
		if ( !card ) return;
		const source = await SocialApi.attempt( () => SocialApi.get( "/api/v1/statuses/" + status.id + "/source" ) );
		if ( !source ) return;
		const box = Composer.make( {
			editing: Object.assign( {} , status , { text: source.text , spoiler_text: source.spoiler_text } ),
			done: ( after ) => {
				box.replaceWith( card );
				if ( after ) this.changed( after );
			},
		} );
		card.replaceWith( box );
		box.querySelector( "textarea" ).focus();
	},

	async history( status ) {
		const versions = await SocialApi.attempt( () => SocialApi.get( "/api/v1/statuses/" + status.id + "/history" ) );
		if ( !versions ) return;
		const holder = Dom.get( "history-list" );
		holder.replaceChildren( ...versions.slice().reverse().map( ( version ) => {
			const words = Dom.el( "div" , { class: "post-words" } );
			words.append( SocialApi.html( version.content , status.mentions ) );
			return Dom.el( "section" , { class: "border-bottom pb-3" , children: [
				Dom.el( "p" , { class: "text-body-secondary small mb-1" , children: [ Dom.when( version.created_at ) ] } ),
				Dom.el( "p" , { class: "fw-semibold mb-1" , text: version.spoiler_text } ),
				words,
			] } );
		} ) );
		bootstrap.Modal.getOrCreateInstance( Dom.get( "history-modal" ) ).show();
	},

	// The same post may be on the page more than once: as itself and boosted.
	changed( status ) {
		Dom.all( '.post[data-post="' + status.id + '"]' ).forEach( ( card ) => {
			const boost = card.dataset.entry !== status.id ? card.postBoost : null;
			const entry = boost ? Object.assign( {} , boost , { reblog: status } ) : status;
			card.replaceWith( this.kept( entry , { focused: card.classList.contains( "post-focused" ) } ) );
		} );
	},

	// A card that remembers the boost it came by, so it can be drawn again.
	kept( status , options ) {
		const card = this.card( status , options );
		if ( status.reblog ) card.postBoost = status;
		return card;
	},

	gone( id ) {
		Dom.all( '.post[data-post="' + id + '"], .post[data-entry="' + id + '"]' ).forEach( ( card ) => card.remove() );
	},
};
