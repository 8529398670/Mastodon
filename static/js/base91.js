// Text as base91, and that as base64, so nothing in it reads as a mention, a
// link or a hashtag. The same bytes and steps as Base91EncoderDecoder's
// mastodon-post, whose posts and tools this has to match.
const Base91 = {
	letters: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~'",

	encode( bytes ) {
		let out = "";
		let held = 0;
		let bits = 0;
		const pair = ( value ) => this.letters[ value % 91 ] + this.letters[ Math.floor( value / 91 ) ];
		for ( const byte of bytes ) {
			held |= byte << bits;
			bits += 8;
			if ( bits > 13 ) {
				const size = ( held & 8191 ) > 88 ? 13 : 14;
				out += pair( held & ( ( 1 << size ) - 1 ) );
				held >>= size;
				bits -= size;
			}
		}
		if ( bits > 0 ) out += bits > 7 || held > 90 ? pair( held ) : this.letters[ held ];
		return out;
	},

	post( text ) {
		return btoa( this.encode( new TextEncoder().encode( text ) ) );
	},
};
