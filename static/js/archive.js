// Import and export: taking your posts away as a file, and bringing in the
// ones from a Mastodon archive. The archive is unpacked here, in the browser,
// and sent in pieces, so it may be larger than any one request can be.

// Reads the files in an archive, a zip or a tar.gz, without holding it whole.
const Unpack = {
	// Calls each( name , blob ) for every file that wants( name ) says yes to.
	async files( file , wants , each ) {
		const start = new Uint8Array( await file.slice( 0 , 4 ).arrayBuffer() );
		if ( start[ 0 ] === 0x50 && start[ 1 ] === 0x4b ) return this.zip( file , wants , each );
		if ( start[ 0 ] === 0x1f && start[ 1 ] === 0x8b ) return this.tar( file , wants , each );
		throw new Error( ArchivePage.text( "not_archive" ) );
	},

	broken() { return new Error( ArchivePage.text( "broken" ) ); },

	async view( blob ) { return new DataView( await blob.arrayBuffer() ); },

	async zip( file , wants , each ) {
		// The list of files is at the end, and a note after it may be 64 KiB.
		const tailAt = Math.max( 0 , file.size - 65557 );
		const tail = await this.view( file.slice( tailAt ) );
		let end = tail.byteLength - 22;
		while ( end >= 0 && tail.getUint32( end , true ) !== 0x06054b50 ) end -= 1;
		if ( end < 0 ) throw this.broken();
		let count = tail.getUint16( end + 10 , true );
		let size = tail.getUint32( end + 12 , true );
		let at = tail.getUint32( end + 16 , true );
		if ( count === 0xffff || size === 0xffffffff || at === 0xffffffff ) {
			// Larger than the first zips could be: the numbers are in a record of
			// their own.
			if ( end < 20 || tail.getUint32( end - 20 , true ) !== 0x07064b50 ) throw this.broken();
			const where = Number( tail.getBigUint64( end - 12 , true ) );
			const record = await this.view( file.slice( where , where + 56 ) );
			if ( record.byteLength < 56 || record.getUint32( 0 , true ) !== 0x06064b50 ) throw this.broken();
			count = Number( record.getBigUint64( 32 , true ) );
			size = Number( record.getBigUint64( 40 , true ) );
			at = Number( record.getBigUint64( 48 , true ) );
		}
		const list = await this.view( file.slice( at , at + size ) );
		let place = 0;
		for ( let index = 0; index < count; index += 1 ) {
			if ( place + 46 > list.byteLength || list.getUint32( place , true ) !== 0x02014b50 ) throw this.broken();
			const entry = this.zipEntry( list , place );
			place = entry.next;
			if ( entry.name.endsWith( "/" ) || !wants( entry.name ) ) continue;
			const head = await this.view( file.slice( entry.at , entry.at + 30 ) );
			if ( head.byteLength < 30 || head.getUint32( 0 , true ) !== 0x04034b50 ) throw this.broken();
			const from = entry.at + 30 + head.getUint16( 26 , true ) + head.getUint16( 28 , true );
			const packed = file.slice( from , from + entry.packed );
			if ( entry.method !== 0 && entry.method !== 8 ) throw this.broken();
			const blob = entry.method === 0 ? packed : await this.inflate( packed );
			await each( entry.name , blob );
		}
	},

	zipEntry( list , place ) {
		const nameLength = list.getUint16( place + 28 , true );
		const extraLength = list.getUint16( place + 30 , true );
		const noteLength = list.getUint16( place + 32 , true );
		const entry = {
			method: list.getUint16( place + 10 , true ),
			packed: list.getUint32( place + 20 , true ),
			at: list.getUint32( place + 42 , true ),
			name: new TextDecoder().decode( new Uint8Array( list.buffer , place + 46 , nameLength ) ),
			next: place + 46 + nameLength + extraLength + noteLength,
		};
		// Numbers too large for their field are in the extra part, in order.
		const isLong = list.getUint32( place + 24 , true ) === 0xffffffff;
		let extra = place + 46 + nameLength;
		const extraEnd = extra + extraLength;
		while ( extra + 4 <= extraEnd ) {
			const length = list.getUint16( extra + 2 , true );
			if ( list.getUint16( extra , true ) === 1 ) {
				let own = extra + 4 + ( isLong ? 8 : 0 );
				if ( entry.packed === 0xffffffff ) {
					entry.packed = Number( list.getBigUint64( own , true ) );
					own += 8;
				}
				if ( entry.at === 0xffffffff ) entry.at = Number( list.getBigUint64( own , true ) );
			}
			extra += 4 + length;
		}
		return entry;
	},

	inflate( blob ) {
		return new Response( blob.stream().pipeThrough( new DecompressionStream( "deflate-raw" ) ) ).blob();
	},

	async tar( file , wants , each ) {
		const reader = file.stream().pipeThrough( new DecompressionStream( "gzip" ) ).getReader();
		let held = new Uint8Array( 0 );
		// The next count bytes in pieces, or fewer at the end. Dropped if not kept.
		const take = async ( count , keep ) => {
			const pieces = [];
			let left = count;
			while ( left > 0 ) {
				if ( held.length === 0 ) {
					const next = await reader.read();
					if ( next.done ) break;
					held = next.value;
					continue;
				}
				const piece = held.subarray( 0 , left );
				held = held.subarray( piece.length );
				left -= piece.length;
				if ( keep ) pieces.push( piece );
			}
			if ( left > 0 && left < count ) throw this.broken();
			return left > 0 ? null : new Blob( pieces );
		};
		const text = ( bytes ) => new TextDecoder().decode( bytes ).split( "\0" )[ 0 ];
		try {
			let longName = "";
			for ( ;; ) {
				const block = await take( 512 , true );
				if ( !block ) return;
				const head = new Uint8Array( await block.arrayBuffer() );
				// Two empty blocks end it.
				if ( head[ 0 ] === 0 ) return;
				const size = this.tarNumber( head.subarray( 124 , 136 ) );
				const kind = String.fromCharCode( head[ 156 ] || 48 );
				const folder = text( head.subarray( 257 , 262 ) ) === "ustar" && head[ 262 ] === 0 ? text( head.subarray( 345 , 500 ) ) : "";
				const name = longName || ( folder ? folder + "/" : "" ) + text( head.subarray( 0 , 100 ) );
				const isName = kind === "L" || kind === "x";
				const isWanted = kind === "0" && wants( name );
				const body = size === 0 ? new Blob() : await take( size , isName || isWanted );
				if ( !body ) throw this.broken();
				if ( size % 512 ) await take( 512 - size % 512 , false );
				if ( isName ) {
					longName = this.tarName( kind , await body.text() ) || longName;
					continue;
				}
				longName = "";
				if ( isWanted ) await each( name , body );
			}
		} finally {
			reader.cancel().catch( () => {} );
		}
	},

	tarNumber( bytes ) {
		// Octal, or for a very large file the number itself.
		if ( bytes[ 0 ] & 0x80 ) return bytes.subarray( 1 ).reduce( ( sum , byte ) => sum * 256 + byte , 0 );
		return parseInt( new TextDecoder().decode( bytes ).replace( /\0.*$/ , "" ).trim() || "0" , 8 );
	},

	tarName( kind , body ) {
		if ( kind === "L" ) return body.split( "\0" )[ 0 ];
		const found = /(?:^|\n)\d+ path=([^\n]*)\n/.exec( body );
		return found ? found[ 1 ] : "";
	},
};

const ArchivePage = {
	batch: 100,
	// Below server.body_limit_bytes, whose default is 1 MiB.
	batchChars: 300000,
	busy: false,
	stopped: false,
	found: null,

	text( key , values ) {
		let text = I18n.get( "archive." + key );
		Object.entries( values || {} ).forEach( ( [ name , value ] ) => {
			text = text.replace( "{" + name + "}" , () => ( typeof value === "number" ? value.toLocaleString() : value ) );
		} );
		return text;
	},

	init() {
		Dom.show( document.querySelector( '.view[data-view="archive"]' ) , true );
		Dom.get( "archive-file" ).addEventListener( "change" , ( event ) => this.look( event.target.files[ 0 ] ) );
		Dom.get( "archive-start" ).addEventListener( "click" , () => this.run() );
		Dom.get( "archive-stop" ).addEventListener( "click" , () => { this.stopped = true; } );
		Fresh.holdWhile( () => this.busy );
		window.addEventListener( "beforeunload" , ( event ) => {
			if ( this.busy ) event.preventDefault();
		} );
	},

	say( text , done , most ) {
		Dom.text( Dom.get( "archive-progress-text" ) , text );
		const bar = Dom.get( "archive-progress" );
		if ( most ) {
			bar.max = most;
			bar.value = done;
		} else bar.removeAttribute( "value" );
	},

	// Runs one long piece of work with the progress shown.
	async work( run ) {
		if ( this.busy ) return;
		this.busy = true;
		this.stopped = false;
		Dom.show( Dom.get( "error-banner" ) , false );
		Dom.show( Dom.get( "archive-result" ) , false );
		Dom.show( Dom.get( "archive-progress-box" ) , true );
		Dom.get( "archive-file" ).disabled = true;
		Dom.get( "archive-start" ).disabled = true;
		try {
			await run();
		} catch ( error ) {
			// A damaged file fails inside the browser's own unpacking, in its words.
			const isDamaged = error instanceof TypeError || error instanceof DOMException;
			if ( isDamaged ) console.error( error );
			if ( error !== this ) App.showError( isDamaged ? this.text( "broken" ) : error.message );
		} finally {
			this.busy = false;
			Dom.show( Dom.get( "archive-progress-box" ) , false );
			Dom.get( "archive-file" ).disabled = false;
			Dom.get( "archive-start" ).disabled = false;
		}
	},

	// Thrown to end the work without an error to show.
	stopHere() { if ( this.stopped ) throw this; },

	// Asks again when the server is busy or the network drops.
	async send( ask ) {
		for ( let turn = 0; ; turn += 1 ) {
			this.stopHere();
			try {
				return await ask();
			} catch ( error ) {
				const mayPass = error.status === 429 || error.status === undefined || error.status >= 502;
				if ( !mayPass || turn >= 8 ) throw error;
				await new Promise( ( done ) => { window.setTimeout( done , 2000 * ( turn + 1 ) ); } );
			}
		}
	},

	// ---- What is in the archive ----

	async look( file ) {
		this.found = null;
		Dom.show( Dom.get( "archive-found" ) , false );
		if ( !file ) return;
		await this.work( async () => {
			this.say( this.text( "reading" ) );
			let outbox = null;
			await Unpack.files( file , ( name ) => /(^|\/)outbox\.json$/.test( name ) , async ( name , blob ) => {
				outbox = outbox || await blob.text();
			} );
			if ( !outbox ) throw new Error( this.text( "no_posts" ) );
			let items;
			try {
				items = JSON.parse( outbox ).orderedItems;
			} catch ( error ) {
				throw Unpack.broken();
			}
			if ( !Array.isArray( items ) ) throw new Error( this.text( "no_posts" ) );
			await this.sort( file , items );
		} );
	},

	async sort( file , items ) {
		const found = { file: file , posts: [] , here: 0 , boosts: 0 , polls: 0 , from: "" };
		const all = [];
		items.forEach( ( item ) => {
			if ( !item ) return;
			if ( item.type === "Announce" ) found.boosts += 1;
			const note = item.type === "Create" ? item.object : null;
			if ( !note || typeof note !== "object" ) return;
			if ( note.type === "Question" ) found.polls += 1;
			else if ( note.id ) all.push( this.post( note ) );
			found.from = found.from || String( item.actor || "" );
		} );
		for ( let at = 0; at < all.length; at += 1000 ) {
			const some = all.slice( at , at + 1000 );
			const reply = await this.send( () => Api.post( "/api/social/import/new" , { ids: some.map( ( post ) => post.id ) } ) );
			const fresh = new Set( reply.ids );
			found.posts.push( ...some.filter( ( post ) => fresh.has( post.id ) ) );
			this.say( this.text( "checking" ) , at + some.length , all.length );
		}
		found.here = all.length - found.posts.length;
		found.posts.sort( ( a , b ) => Date.parse( a.created_at ) - Date.parse( b.created_at ) );
		this.found = found;
		this.showFound();
	},

	showFound() {
		const { posts , here , boosts , polls , from } = this.found;
		const files = posts.reduce( ( sum , post ) => sum + post.files.length , 0 );
		const lines = [ this.text( "found_new" , { posts: posts.length , files: files } ) ];
		if ( here ) lines.push( this.text( "found_here" , { count: here } ) );
		if ( boosts ) lines.push( this.text( "found_boosts" , { count: boosts } ) );
		if ( polls ) lines.push( this.text( "found_polls" , { count: polls } ) );
		Dom.text( Dom.get( "archive-from" ) , from );
		Dom.get( "archive-lines" ).replaceChildren( ...lines.map( ( line ) => Dom.el( "li" , { text: line } ) ) );
		Dom.show( Dom.get( "archive-start" ) , posts.length > 0 );
		Dom.show( Dom.get( "archive-found" ) , true );
	},

	idOf( address ) {
		const parts = String( address ).replace( /\/activity$/ , "" ).split( "/" );
		return parts[ parts.length - 1 ];
	},

	// Where a file is in the archive. Some servers put a folder of their own in
	// front, in one of the two places and not the other.
	pathOf( address ) {
		let path = String( address || "" );
		try {
			path = decodeURIComponent( new URL( path , window.location.origin ).pathname );
		} catch ( error ) { /* as it is */ }
		const at = path.indexOf( "media_attachments/" );
		return at < 0 ? path.replace( /^(\.?\/)+/ , "" ) : path.slice( at );
	},

	visibilityOf( note ) {
		const isOpen = ( list ) => [].concat( list || [] ).some( ( each ) => /(^as:|#)Public$/.test( each ) || each === "Public" );
		if ( isOpen( note.to ) ) return "public";
		if ( isOpen( note.cc ) ) return "unlisted";
		return [].concat( note.to || [] ).some( ( each ) => /\/followers$/.test( each ) ) ? "private" : "direct";
	},

	post( note ) {
		return {
			id: this.idOf( note.id ),
			created_at: String( note.published || "" ),
			edited_at: note.updated || null,
			content: note.content || "",
			spoiler_text: note.summary || "",
			sensitive: Boolean( note.sensitive ),
			visibility: this.visibilityOf( note ),
			language: Object.keys( note.contentMap || {} )[ 0 ] || null,
			in_reply_to_id: typeof note.inReplyTo === "string" ? this.idOf( note.inReplyTo ) : null,
			files: [].concat( note.attachment || [] ).map( ( file ) => ( {
				path: this.pathOf( file.url ),
				description: file.name || "",
				focus: Array.isArray( file.focalPoint ) ? file.focalPoint.join( "," ) : "",
				id: "",
				problem: this.text( "file_missing" ),
			} ) ),
		};
	},

	// ---- Bringing it in ----

	async run() {
		const found = this.found;
		if ( !found ) return;
		await this.work( async () => {
			const result = { added: 0 , left: [] };
			try {
				await this.uploadAll( found );
				await this.sendAll( found , result );
			} finally {
				this.showResult( result );
				// What is left is counted again the next time.
				this.found = null;
				Dom.get( "archive-file" ).value = "";
				Dom.show( Dom.get( "archive-found" ) , false );
			}
		} );
	},

	async uploadAll( found ) {
		const wanted = new Map();
		found.posts.forEach( ( post ) => post.files.forEach( ( file ) => {
			wanted.set( file.path , ( wanted.get( file.path ) || [] ).concat( file ) );
		} ) );
		if ( wanted.size === 0 ) return;
		let done = 0;
		this.say( this.text( "uploading" , { done: 0 , total: wanted.size } ) , 0 , wanted.size );
		await Unpack.files( found.file , ( name ) => wanted.has( this.pathOf( "/" + name ) ) , async ( name , blob ) => {
			for ( const file of wanted.get( this.pathOf( "/" + name ) ) ) await this.upload( file , blob );
			done += 1;
			this.say( this.text( "uploading" , { done: done , total: wanted.size } ) , done , wanted.size );
		} );
	},

	async upload( file , blob ) {
		const form = new FormData();
		form.append( "file" , blob , "file" );
		form.append( "description" , Array.from( file.description ).slice( 0 , 1500 ).join( "" ) );
		if ( file.focus ) form.append( "focus" , file.focus );
		try {
			file.id = ( await this.send( () => SocialApi.send( "POST" , "/api/v2/media" , form ) ) ).id;
		} catch ( error ) {
			// One the server will not take leaves its post out, and no other.
			if ( error.status !== 422 && error.status !== 413 ) throw error;
			file.problem = error.message;
		}
	},

	async sendAll( found , result ) {
		let some = [];
		let chars = 0;
		let done = 0;
		const flush = async () => {
			if ( some.length === 0 ) return;
			const posts = some;
			some = [];
			chars = 0;
			const reply = await this.send( () => Api.post( "/api/social/import" , { posts: posts } ) );
			result.added += reply.added;
			result.left.push( ...reply.left_out );
			this.say( this.text( "sending" , { done: done , total: found.posts.length } ) , done , found.posts.length );
		};
		for ( const post of found.posts ) {
			done += 1;
			const missing = post.files.find( ( file ) => !file.id );
			if ( missing ) {
				result.left.push( { id: post.id , reason: missing.problem } );
				continue;
			}
			const { files , ...own } = post;
			own.media_ids = files.map( ( file ) => file.id );
			// Bytes, since a letter can take several.
			const size = new TextEncoder().encode( JSON.stringify( own ) ).length;
			if ( some.length >= this.batch || chars + size > this.batchChars ) await flush();
			some.push( own );
			chars += size;
		}
		await flush();
	},

	showResult( result ) {
		Dom.text( Dom.get( "archive-result-text" ) , this.text( this.stopped ? "result_stopped" : "result" , { count: result.added } ) );
		const left = Dom.get( "archive-left" );
		Dom.show( left , result.left.length > 0 );
		Dom.text( Dom.get( "archive-left-heading" ) , this.text( "left_out" , { count: result.left.length } ) );
		Dom.get( "archive-left-list" ).replaceChildren( ...result.left.slice( 0 , 200 ).map( ( each ) => Dom.el( "li" , { text: each.id + ": " + each.reason } ) ) );
		Dom.show( Dom.get( "archive-result" ) , true );
	},
};
