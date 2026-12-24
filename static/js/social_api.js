// Calls to the social API, which is the one Mastodon apps use, and a few
// helpers every social screen shares.
const SocialApi = {
	// body is an object, or a FormData for a file.
	async send( method , path , body ) {
		const headers = { "X-CSRF-Token": Api.csrfToken || "" };
		const isForm = body instanceof FormData;
		// The browser writes a form's Content-Type itself: it holds the boundary.
		if ( !isForm ) headers[ "Content-Type" ] = "application/json";
		return Api.request( path , { method: method , headers: headers , raw: isForm ? body : body ? JSON.stringify( body ) : undefined } );
	},

	get( path , params ) {
		const query = new URLSearchParams();
		Object.entries( params || {} ).forEach( ( [ name , value ] ) => {
			if ( value === undefined || value === null || value === "" ) return;
			[].concat( value ).forEach( ( each ) => query.append( Array.isArray( value ) ? name + "[]" : name , each ) );
		} );
		const text = query.toString();
		return Api.request( path + ( text ? "?" + text : "" ) );
	},

	post( path , body ) { return this.send( "POST" , path , body || {} ); },
	put( path , body ) { return this.send( "PUT" , path , body || {} ); },
	remove( path , body ) { return this.send( "DELETE" , path , body ); },

	upload( file ) {
		const form = new FormData();
		form.append( "file" , file );
		return this.send( "POST" , "/api/v2/media" , form );
	},

	changeProfile( form ) { return this.send( "PATCH" , "/api/v1/accounts/update_credentials" , form ); },

	// social.<key> of language.yaml, with {names} filled in.
	text( key , values ) {
		let text = I18n.get( "social." + key );
		Object.entries( values || {} ).forEach( ( [ name , value ] ) => {
			text = text.replace( "{" + name + "}" , () => String( value ) );
		} );
		return text;
	},

	// "1 post" or "3 posts": the words are one key each.
	count( key , number ) {
		return this.text( key + ( number === 1 ? "_one" : "_many" ) , { count: Number( number ).toLocaleString() } );
	},

	icon( name ) {
		return Dom.el( "i" , { class: "bi bi-" + name , attrs: { "aria-hidden": "true" } } );
	},

	button( key , options ) {
		return Dom.el( "button" , {
			class: "btn btn-sm " + ( options.class || "btn-outline-secondary" ),
			text: this.text( key ),
			attrs: { type: "button" },
			on: { click: options.run },
		} );
	},

	// Shows what went wrong and carries on.
	async attempt( work ) {
		try {
			return await work();
		} catch ( error ) {
			App.showError( error.message );
			return undefined;
		}
	},

	accountPath( account ) { return "/@" + account.acct; },
	postPath( status ) { return "/@" + status.account.acct + "/" + status.id; },

	// HTML from the server, cleaned again here, with its links made to open in
	// this page where they can.
	html( text , mentions ) {
		const part = DOMPurify.sanitize( text || "" , {
			ALLOWED_TAGS: [ "p" , "br" , "a" , "span" , "strong" , "em" , "b" , "i" , "u" , "s" , "del" , "pre" , "code" , "blockquote" , "ul" , "ol" , "li" ],
			ALLOWED_ATTR: [ "href" , "class" ],
			RETURN_DOM_FRAGMENT: true,
		} );
		Dom.all( "a" , part ).forEach( ( link ) => {
			const href = link.getAttribute( "href" ) || "";
			const known = ( mentions || [] ).find( ( each ) => each.url === href );
			const isTag = link.classList.contains( "hashtag" ) || link.textContent.startsWith( "#" );
			if ( known ) {
				link.setAttribute( "href" , "/@" + known.acct );
			} else if ( isTag && link.textContent.startsWith( "#" ) ) {
				link.setAttribute( "href" , "/tags/" + encodeURIComponent( link.textContent.slice( 1 ) ) );
			} else {
				link.target = "_blank";
				link.rel = "noopener noreferrer nofollow";
			}
		} );
		return part;
	},
};
