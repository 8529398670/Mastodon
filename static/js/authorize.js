// Where a phone app sends someone to sign in: /oauth/authorize. It asks once,
// then hands the app a code. Someone who is signed out signs in first, in any
// way this server has, and comes back here: what the app asked is kept in this
// tab for a few minutes.
const Authorize = {
	key: "authorize",
	keptMs: 15 * 60 * 1000,

	isHere() { return Nav.clean( window.location.pathname ) === "/oauth/authorize"; },

	keep() {
		try {
			window.sessionStorage.setItem( this.key , JSON.stringify( { at: Date.now() , query: window.location.search } ) );
		} catch ( error ) { /* storage blocked: the app has to be asked again */ }
	},

	take() {
		try {
			const kept = JSON.parse( window.sessionStorage.getItem( this.key ) || "null" );
			window.sessionStorage.removeItem( this.key );
			return kept && Date.now() - kept.at < this.keptMs ? kept.query : "";
		} catch ( error ) {
			return "";
		}
	},

	// True when this page is about an app, and nothing else is to be shown.
	async init( me ) {
		if ( !this.isHere() ) {
			// Just signed in, on the way back.
			if ( !me.authenticated || Nav.clean( window.location.pathname ) !== "/" ) return false;
			const query = this.take();
			if ( !query ) return false;
			window.location.replace( "/oauth/authorize" + query );
			return true;
		}
		if ( !me.authenticated ) {
			this.signIn();
			return true;
		}
		Dom.show( Dom.get( "authorize" ) , true );
		if ( me.scope === "c" ) {
			this.stop( I18n.get( "authorize.control" ) );
			return true;
		}
		try {
			await this.ask( me );
		} catch ( error ) {
			// Signed in here to another instance than this address is for.
			if ( error.message === "other_instance" ) {
				Dom.show( Dom.get( "authorize" ) , false );
				this.signIn();
			} else this.stop( error.message );
		}
		return true;
	},

	signIn() {
		this.keep();
		this.showSignIn( "authorize.sign_in_body" );
	},

	// The signed-out page, with a place to paste a login link. Also for /share.
	showSignIn( body ) {
		App.renderSignedOut();
		Dom.text( Dom.get( "authorize-sign-in-body" ) , I18n.get( body ) );
		Dom.show( Dom.get( "authorize-sign-in" ) , true );
		Dom.get( "authorize-link-form" ).addEventListener( "submit" , ( event ) => {
			event.preventDefault();
			const match = /\/login\/([^\s/?#]+)/.exec( Dom.get( "authorize-link" ).value );
			if ( match ) window.location.assign( "/login/" + match[ 1 ] );
			else Dom.fieldError( Dom.get( "authorize-link" ) , I18n.get( "authorize.bad_link" ) );
		} );
	},

	stop( text ) {
		Dom.text( Dom.get( "authorize-problem" ) , text );
		Dom.show( Dom.get( "authorize-problem" ) , true );
		Dom.show( Dom.get( "authorize-ask" ) , false );
	},

	async ask( me ) {
		const query = new URLSearchParams( window.location.search );
		const names = [ "response_type" , "client_id" , "redirect_uri" , "scope" , "code_challenge" , "code_challenge_method" ];
		const asked = {};
		names.forEach( ( name ) => { if ( query.get( name ) ) asked[ name ] = query.get( name ); } );
		const app = await SocialApi.get( "/api/social/authorize" , asked );
		if ( app.handle === "" ) {
			// They come back to this page once they have a name.
			this.keep();
			window.location.replace( "/welcome" );
			return;
		}
		Dom.text( Dom.get( "authorize-title" ) , I18n.get( "authorize.heading" ).replace( "{app}" , () => app.name ) );
		Dom.text( Dom.get( "authorize-who" ) , I18n.get( "authorize.as" ).replace( "{name}" , () => "@" + app.handle ) );
		Dom.text( Dom.get( "authorize-goes" ) , app.goes_to ? I18n.get( "authorize.goes_to" ).replace( "{address}" , () => app.goes_to ) : "" );
		const does = [ "read" , "write" , "follow" , "push" , "profile" ].filter( ( kind ) => app.scopes.some( ( scope ) => scope.split( ":" )[ 0 ] === kind ) );
		Dom.get( "authorize-scopes" ).replaceChildren( ...does.map( ( kind ) => Dom.el( "li" , { text: I18n.get( "authorize.scope_" + kind ) } ) ) );
		Dom.show( Dom.get( "authorize-ask" ) , true );
		const answer = async ( allow ) => {
			try {
				const given = await Api.post( "/api/social/authorize" , Object.assign( { allow: allow , state: query.get( "state" ) || "" } , asked ) );
				if ( given.redirect ) {
					// A phone may not open an app by itself: the button is for then.
					Dom.text( Dom.get( "authorize-return-text" ) , I18n.get( allow ? "authorize.return_allowed" : "authorize.return_denied" ).replace( "{app}" , () => app.name ) );
					Dom.text( Dom.get( "authorize-return-link" ) , I18n.get( "authorize.return_link" ).replace( "{app}" , () => app.name ) );
					Dom.get( "authorize-return-link" ).setAttribute( "href" , given.redirect );
					Dom.show( Dom.get( "authorize-ask" ) , false );
					Dom.show( Dom.get( "authorize-return" ) , true );
					window.location.href = given.redirect;
					return;
				}
				Dom.show( Dom.get( "authorize-ask" ) , false );
				if ( given.code ) {
					Dom.text( Dom.get( "authorize-code" ) , given.code );
					Dom.show( Dom.get( "authorize-code-box" ) , true );
				}
			} catch ( error ) {
				this.stop( error.message );
			}
		};
		Dom.onPress( Dom.get( "authorize-allow" ) , () => answer( true ) );
		Dom.onPress( Dom.get( "authorize-deny" ) , () => answer( false ) );
		Dom.get( "authorize-code-copy" ).addEventListener( "click" , () => Dom.copy( Dom.get( "authorize-code" ) ) );
	},
};
