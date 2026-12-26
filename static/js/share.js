// Sharing to this server: /share?text=... (or title, text and url), the address
// Mastodon has for it and the one browser extensions open. It shows the post
// form with the text in it; nothing is posted until the button is pressed.
// Someone who has to sign in or choose an instance or a name first comes back
// to it: what was shared is kept in this tab for a few minutes.
const Share = {
	key: "share",
	keptMs: 15 * 60 * 1000,

	isHere() { return Nav.clean( window.location.pathname ) === "/share"; },

	text() {
		const query = new URLSearchParams( window.location.search );
		return [ "title" , "text" , "url" ].map( ( name ) => ( query.get( name ) || "" ).trim() ).filter( Boolean ).join( "\n\n" );
	},

	keep() {
		if ( !this.isHere() ) return;
		try {
			window.sessionStorage.setItem( this.key , JSON.stringify( { at: Date.now() , query: window.location.search } ) );
		} catch ( error ) { /* storage blocked: it has to be shared again */ }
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

	// True when they have to sign in first, and nothing else is to be shown.
	init( me ) {
		if ( this.isHere() ) {
			if ( me.authenticated && me.scope !== "c" ) return false;
			this.keep();
			if ( me.authenticated ) return false;
			Authorize.showSignIn( "share.sign_in_body" );
			return true;
		}
		// Just signed in, on the way back.
		if ( me.authenticated && me.scope !== "c" && Nav.clean( window.location.pathname ) === "/" ) {
			const query = this.take();
			if ( query ) window.history.replaceState( null , "" , "/share" + query );
		}
		return false;
	},

	show( holder ) {
		holder.replaceChildren( Composer.make( {
			text: this.text(),
			// Room for a whole post of 500 characters on a phone.
			rows: 14,
			// In place of this address, so Back does not offer the same post again.
			done: ( status ) => {
				window.history.replaceState( null , "" , SocialApi.postPath( status ) );
				Nav.render();
			},
		} ) );
	},
};
