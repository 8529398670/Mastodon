// The Search screen: people, hashtags and every post the reader may find, in
// the order they choose, and the same posts as a file.
const Finder = {
	pageSize: 40,
	// The most the server gives at once.
	exportSize: 200,

	sorts: [ "newest" , "oldest" , "favourites" , "reblogs" , "replies" ],

	field( key , input ) {
		const id = "finder-" + key;
		input.id = id;
		return Dom.el( "div" , { children: [ Dom.el( "label" , { class: "form-label" , text: SocialApi.text( "search_" + key ) , attrs: { for: id } } ) , input ] } );
	},

	select( key , values ) {
		return Dom.el( "select" , { class: "form-select" , children: values.map( ( value ) => Dom.el( "option" , { text: SocialApi.text( "search_" + key + "_" + value ) , attrs: { value: value } } ) ) } );
	},

	// The start of a day where the reader is, some days later.
	day( text , later ) {
		const [ year , month , day ] = text.split( "-" ).map( Number );
		const date = new Date( year , month - 1 , day + later );
		return Number.isNaN( date.getTime() ) ? "" : date.toISOString();
	},

	make() {
		const placeholder = SocialApi.text( Social.profile.federates ? "search_placeholder_federated" : "search_placeholder" );
		const inputs = {
			q: Dom.el( "input" , { class: "form-control" , attrs: { type: "search" , "aria-label": SocialApi.text( "search_label" ) , placeholder: placeholder } } ),
			sort: this.select( "sort" , this.sorts ),
			show: this.select( "show" , [ "all" , "media" ] ),
			from: Dom.el( "input" , { class: "form-control" , attrs: { type: "text" , autocapitalize: "none" , autocomplete: "off" , spellcheck: "false" , placeholder: SocialApi.text( "search_from_placeholder" ) } } ),
			since: Dom.el( "input" , { class: "form-control" , attrs: { type: "date" } } ),
			until: Dom.el( "input" , { class: "form-control" , attrs: { type: "date" } } ),
		};
		const usual = { q: "" , sort: "newest" , show: "all" , from: "" , since: "" , until: "" };
		const found = Dom.el( "div" , { class: "vstack gap-3" } );
		const count = Dom.el( "span" , { attrs: { role: "status" } } );
		const files = Dom.el( "div" , { class: "row-actions" , attrs: { role: "group" , "aria-label": SocialApi.text( "search_export" ) } } );
		const foot = Dom.el( "div" , { class: "finder-foot" , children: [ count , files ] } );
		foot.hidden = true;
		let asked = 0;

		const values = () => Object.fromEntries( Object.entries( inputs ).map( ( [ name , input ] ) => [ name , input.value.trim() ] ) );
		const isNarrowed = ( now ) => [ "show" , "from" , "since" , "until" ].some( ( name ) => now[ name ] !== usual[ name ] );
		const paramsOf = ( now ) => ( {
			q: now.q,
			sort: now.sort,
			from: now.from,
			only_media: now.show === "media" ? "true" : "",
			since: now.since ? this.day( now.since , 0 ) : "",
			until: now.until ? this.day( now.until , 1 ) : "",
		} );
		const remember = ( now ) => {
			const query = new URLSearchParams( Object.entries( now ).filter( ( [ name , value ] ) => value !== usual[ name ] ) ).toString();
			window.history.replaceState( window.history.state , "" , window.location.pathname + ( query ? "?" + query : "" ) );
		};

		const run = async ( resolve ) => {
			const now = values();
			asked += 1;
			const own = asked;
			remember( now );
			if ( now.q === "" && !isNarrowed( now ) ) {
				found.replaceChildren();
				foot.hidden = true;
				return;
			}
			const params = paramsOf( now );
			// Narrowed by what only a post has, a search is for posts alone.
			const first = await SocialApi.attempt( () => SocialApi.get( "/api/v2/search" , { ...params , resolve: resolve , limit: this.pageSize , type: isNarrowed( now ) ? "statuses" : "" } ) );
			if ( !first || own !== asked ) return;
			const parts = [];
			if ( first.accounts.length > 0 ) {
				const people = Dom.el( "div" , { class: "card-body vstack gap-3" } );
				await People.list( people , first.accounts.slice( 0 , 20 ) );
				if ( own !== asked ) return;
				parts.push( Dom.el( "div" , { class: "card" , children: [ people ] } ) );
			}
			if ( first.hashtags.length > 0 ) parts.push( Dom.el( "div" , { class: "d-flex flex-wrap gap-2" , children: first.hashtags.slice( 0 , 20 ).map( ( tag ) => Dom.el( "a" , { class: "btn btn-sm btn-outline-secondary" , text: "#" + tag.name , attrs: { href: "/tags/" + encodeURIComponent( tag.name ) } } ) ) } ) );
			const total = first.statuses_total;
			Dom.text( count , SocialApi.count( "posts" , total ) );
			files.replaceChildren( ...[ "csv" , "json" , "txt" ].map( ( kind ) => SocialApi.button( "search_export_" + kind , { run: () => SocialApi.attempt( () => this.save( kind , params ) ) } ) ) );
			foot.hidden = total === 0;
			if ( first.statuses.length === 0 ) {
				found.replaceChildren( ...( parts.length > 0 ? parts : [ Social.empty( "search" ) ] ) );
				return;
			}
			const list = Dom.el( "div" , { class: "vstack gap-3" } );
			found.replaceChildren( ...parts , list );
			const read = this.reader( params , this.pageSize , first );
			await Social.timeline( list , read );
		};

		// Another server is asked only when the search is sent, not at each letter.
		const form = Dom.el( "form" , { class: "vstack gap-3" , attrs: { role: "search" } , children: [
			Dom.el( "div" , { class: "d-flex gap-2" , children: [ inputs.q , Dom.el( "button" , { class: "btn btn-primary" , text: SocialApi.text( "search_button" ) , attrs: { type: "submit" } } ) ] } ),
			Dom.el( "div" , { class: "finder-options" , children: [ "sort" , "show" , "from" , "since" , "until" ].map( ( key ) => this.field( key , inputs[ key ] ) ) } ),
			Dom.el( "p" , { class: "form-text mt-0 mb-0" , text: SocialApi.text( "search_help" ) } ),
		] } );
		Dom.onSubmit( form , async ( event ) => {
			event.preventDefault();
			await run( true );
		} );
		Dom.typed( inputs.q , () => run( false ) );
		Dom.typed( inputs.from , () => run( false ) );
		[ "sort" , "show" , "since" , "until" ].forEach( ( name ) => inputs[ name ].addEventListener( "change" , () => run( false ) ) );

		const start = () => {
			const query = new URLSearchParams( window.location.search );
			Object.entries( inputs ).forEach( ( [ name , input ] ) => {
				input.value = query.get( name ) || usual[ name ];
				if ( input.tagName === "SELECT" && input.selectedIndex < 0 ) input.value = usual[ name ];
			} );
			inputs.q.focus();
			run( false );
		};
		return { parts: [ form , foot , found ] , start: start };
	},

	// Answers a function that reads the next posts each time, and none at the
	// end. A post written meanwhile moves the rest along: none comes twice.
	reader( params , size , first ) {
		const seen = new Set();
		let offset = 0;
		let total = 1;
		let answer = first;
		return async () => {
			while ( offset < total ) {
				const page = answer || await SocialApi.get( "/api/v2/search" , { ...params , type: "statuses" , limit: size , offset: offset } );
				answer = null;
				offset += size;
				total = page.statuses_total;
				const fresh = page.statuses.filter( ( each ) => !seen.has( each.id ) );
				fresh.forEach( ( each ) => seen.add( each.id ) );
				if ( fresh.length > 0 ) return fresh;
			}
			return [];
		};
	},

	// ---- The posts as a file ----

	async save( kind , params ) {
		const read = this.reader( params , this.exportSize );
		const rows = [];
		for ( let page = await read(); page.length > 0; page = await read() ) rows.push( ...page.map( ( each ) => this.row( each ) ) );
		const text = { csv: this.csv , json: ( all ) => JSON.stringify( all , null , "\t" ) + "\n" , txt: this.txt }[ kind ].call( this , rows );
		const now = new Date();
		const today = [ now.getFullYear() , now.getMonth() + 1 , now.getDate() ].map( ( part ) => String( part ).padStart( 2 , "0" ) ).join( "-" );
		Dom.download( "posts-" + today + "." + kind , text );
		Dom.toast( SocialApi.text( "search_exported" , { count: SocialApi.count( "posts" , rows.length ) } ) , "ok" );
	},

	row( status ) {
		return {
			created_at: status.created_at,
			author: status.account.acct,
			name: Posts.name( status.account ),
			text: Posts.plain( status ),
			content_warning: status.spoiler_text,
			visibility: status.visibility,
			favourites: status.favourites_count,
			boosts: status.reblogs_count,
			replies: status.replies_count,
			media: status.media_attachments.map( ( file ) => file.url || file.remote_url ),
			url: status.url,
		};
	},

	csv( rows ) {
		const cell = ( value ) => {
			let text = Array.isArray( value ) ? value.join( " " ) : String( value );
			// A spreadsheet would run text that starts like this as a formula.
			if ( typeof value !== "number" && /^[=+\-@\t\r]/.test( text ) ) text = "'" + text;
			return '"' + text.replaceAll( '"' , '""' ) + '"';
		};
		const names = Object.keys( rows[ 0 ] || {} );
		// The mark in front tells Excel that this is UTF-8.
		return "\ufeff" + [ names , ...rows.map( ( row ) => names.map( ( name ) => row[ name ] ) ) ].map( ( line ) => line.map( cell ).join( "," ) + "\r\n" ).join( "" );
	},

	txt( rows ) {
		return rows.map( ( row ) => [
			new Date( row.created_at ).toLocaleString() + "  " + row.name + " (@" + row.author + ")",
			row.url,
			row.content_warning,
			row.text,
			...row.media,
		].filter( Boolean ).join( "\n" ) + "\n" ).join( "\n----------------------------------------\n\n" );
	},
};
