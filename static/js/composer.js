// Writing a post, a reply, or a change to a post.
const Composer = {
	kinds: "image/jpeg,image/png,image/gif,image/webp,video/mp4,video/webm,audio/mpeg,audio/ogg",
	most: 4,

	// A link counts as 23 characters and someone on another server as their
	// name alone, as the server counts.
	length( text ) {
		const plain = text.replace( /https?:\/\/[^\s<>"]+/gi , "x".repeat( 23 ) ).replace( /(@[a-z0-9_]+)@[a-z0-9.-]+[a-z0-9]/gi , "$1" );
		return Array.from( plain ).length;
	},

	// options.replyTo: the post answered. options.editing: the post changed,
	// with its text. options.text: what a new post starts with.
	// options.rows: how tall the box starts, 3 lines unless said.
	// options.done( status ) runs after, with null for Cancel.
	make( options ) {
		const editing = options.editing;
		const replyTo = options.replyTo;
		const id = "compose-" + Math.random().toString( 36 ).slice( 2 );
		const state = { files: editing ? editing.media_attachments.slice() : [] , poll: false , waiting: 0 , b91: false };

		const text = Dom.el( "textarea" , { class: "form-control" , attrs: { id: id , rows: String( options.rows || 3 ) , placeholder: SocialApi.text( replyTo ? "reply_placeholder" : "compose_placeholder" ) } } );
		let start = editing ? editing.text : replyTo ? this.opening( replyTo ) : options.text || "";
		text.value = start;
		const warning = Dom.el( "input" , { class: "form-control" , attrs: { type: "text" , maxlength: "200" , "aria-label": SocialApi.text( "warning_label" ) , placeholder: SocialApi.text( "warning_label" ) } } );
		warning.value = editing ? editing.spoiler_text : replyTo ? replyTo.spoiler_text : "";
		warning.hidden = warning.value === "";
		const files = Dom.el( "div" , { class: "composer-files" } );
		const poll = this.pollFields();
		poll.element.hidden = true;
		const left = Dom.el( "span" , { class: "composer-left" , attrs: { "aria-live": "polite" } } );
		const visibility = this.visibility( replyTo );
		const picker = Dom.el( "input" , { attrs: { type: "file" , accept: this.kinds , multiple: "" , "aria-label": SocialApi.text( "add_files" ) } } );
		picker.hidden = true;

		const words = () => state.b91 ? Base91.post( text.value.trim() ) : text.value;
		const count = () => {
			const remains = Social.profile.max_characters - this.length( words() ) - Array.from( warning.value ).length;
			left.textContent = String( remains );
			left.classList.toggle( "text-danger" , remains < 0 );
		};
		const draw = () => {
			files.replaceChildren( ...state.files.map( ( file ) => this.file( file , state , draw ) ) );
			if ( state.waiting > 0 ) files.append( Dom.el( "span" , { class: "spinner-border" , attrs: { role: "status" , "aria-label": I18n.get( "ui.loading" ) } } ) );
		};
		const take = async ( chosen ) => {
			for ( const file of Array.from( chosen ).slice( 0 , this.most - state.files.length ) ) {
				state.waiting += 1;
				draw();
				const kept = await SocialApi.attempt( () => SocialApi.upload( file ) );
				state.waiting -= 1;
				if ( kept ) state.files.push( kept );
				draw();
			}
		};
		text.addEventListener( "input" , count );
		warning.addEventListener( "input" , count );
		picker.addEventListener( "change" , async () => {
			await take( picker.files );
			picker.value = "";
		} );
		text.addEventListener( "paste" , ( event ) => {
			if ( event.clipboardData && event.clipboardData.files.length > 0 ) {
				event.preventDefault();
				take( event.clipboardData.files );
			}
		} );

		const tool = ( icon , key , run ) => Dom.el( "button" , {
			class: "btn btn-link btn-sm post-action",
			attrs: { type: "button" , title: SocialApi.text( key ) , "aria-label": SocialApi.text( key ) },
			children: [ SocialApi.icon( icon ) ],
			on: { click: run },
		} );
		const tools = [
			tool( "image" , "add_files" , () => picker.click() ),
			tool( "exclamation-triangle" , "add_warning" , () => {
				warning.hidden = !warning.hidden;
				if ( warning.hidden ) warning.value = "";
				else warning.focus();
				count();
			} ),
		];
		if ( !editing ) tools.push( tool( "bar-chart" , "add_poll" , () => { poll.element.hidden = !poll.element.hidden; } ) );
		// Not on a reply: encoding would hide the names it is addressed to.
		if ( !editing && !replyTo && Social.me.source && Social.me.source.b91_button ) {
			const b91 = tool( "" , "b91_label" , () => {
				state.b91 = !state.b91;
				b91.setAttribute( "aria-pressed" , String( state.b91 ) );
				b91.classList.toggle( "post-action-on" , state.b91 );
				count();
			} );
			b91.setAttribute( "aria-pressed" , "false" );
			b91.replaceChildren( Dom.el( "span" , { class: "b91-mark" , text: "B91" , attrs: { "aria-hidden": "true" } } ) );
			tools.push( b91 );
		}
		if ( !editing ) tools.push( visibility );

		const ends = [ left ];
		if ( options.done && editing ) ends.push( SocialApi.button( "cancel" , { run: () => options.done( null ) } ) );
		ends.push( Dom.el( "button" , { class: "btn btn-primary" , text: SocialApi.text( editing ? "save" : replyTo ? "reply" : "publish" ) , attrs: { type: "submit" } } ) );

		const form = Dom.el( "form" , { class: "card composer" , attrs: { "data-write": "" , autocomplete: "off" } , children: [ Dom.el( "div" , { class: "card-body vstack gap-2" , children: [
			warning,
			Dom.el( "label" , { class: "visually-hidden" , text: SocialApi.text( "compose_label" ) , attrs: { for: id } } ),
			text , files , poll.element , picker,
			Dom.el( "div" , { class: "composer-foot" , children: [ Dom.el( "div" , { class: "composer-tools" , children: tools } ) , Dom.el( "div" , { class: "composer-send" , children: ends } ) ] } ),
		] } ) ] } );
		Dom.onSubmit( form , async ( event ) => {
			event.preventDefault();
			if ( state.waiting > 0 ) return;
			const sent = {
				status: words(),
				spoiler_text: warning.value.trim(),
				sensitive: warning.value.trim() !== "" || Boolean( editing && editing.sensitive ),
				media_ids: state.files.map( ( file ) => file.id ),
			};
			if ( editing ) {
				sent.media_attributes = state.files.map( ( file ) => ( { id: file.id , description: file.description || "" } ) );
				if ( editing.poll ) sent.poll = { options: editing.poll.options.map( ( option ) => option.title ) , multiple: editing.poll.multiple , expires_in: Math.max( 300 , Math.round( ( new Date( editing.poll.expires_at ) - Date.now() ) / 1000 ) ) };
			} else {
				sent.visibility = visibility.value;
				if ( replyTo ) sent.in_reply_to_id = replyTo.id;
				if ( !poll.element.hidden ) sent.poll = poll.read();
			}
			await SocialApi.attempt( async () => {
				const made = editing
					? await SocialApi.put( "/api/v1/statuses/" + editing.id , sent )
					: await SocialApi.post( "/api/v1/statuses" , sent );
				if ( !editing ) {
					start = replyTo ? this.opening( replyTo ) : "";
					text.value = start;
					warning.value = "";
					warning.hidden = true;
					state.files = [];
					poll.reset();
					poll.element.hidden = true;
					draw();
					count();
				}
				if ( options.done ) options.done( made );
			} );
		} );
		form.isDirty = () => text.value !== start || ( !editing && state.files.length > 0 );
		draw();
		count();
		return form;
	},

	// A reply starts with everyone who is in the conversation.
	opening( status ) {
		const others = [ status.account ].concat( status.mentions ).map( ( each ) => each.acct );
		const names = Array.from( new Set( others ) ).filter( ( acct ) => acct !== Social.profile.username );
		return names.map( ( acct ) => "@" + acct + " " ).join( "" );
	},

	visibility( replyTo ) {
		const order = [ "public" , "unlisted" , "private" , "direct" ];
		const select = Dom.el( "select" , {
			class: "form-select form-select-sm",
			attrs: { "aria-label": SocialApi.text( "visibility_label" ) },
			children: order.map( ( name ) => Dom.el( "option" , { text: SocialApi.text( "visibility_" + name ) , attrs: { value: name } } ) ),
		} );
		const usual = ( Social.me.source && Social.me.source.privacy ) || "public";
		// A reply is never more open than what it answers.
		select.value = replyTo ? order[ Math.max( order.indexOf( usual ) , order.indexOf( replyTo.visibility ) ) ] : usual;
		return select;
	},

	file( file , state , draw ) {
		const describe = async () => {
			const answer = await Dom.form( {
				title: SocialApi.text( "describe_heading" ),
				fields: [ { name: "description" , label: SocialApi.text( "describe_label" ) , value: file.description || "" , maxLength: 1500 , help: SocialApi.text( "describe_help" ) } ],
				save: ( values ) => SocialApi.put( "/api/v1/media/" + file.id , { description: values.description } ).then( () => values ),
			} );
			if ( answer ) file.description = answer.description;
			draw();
		};
		const seen = file.type === "image"
			? Dom.el( "img" , { attrs: { src: file.preview_url || file.url , alt: file.description || "" } } )
			: Dom.el( "span" , { class: "composer-file-kind" , children: [ SocialApi.icon( file.type === "audio" ? "music-note" : "film" ) ] } );
		return Dom.el( "div" , { class: "composer-file" , children: [
			seen,
			Dom.el( "div" , { class: "row-actions" , children: [
				SocialApi.button( file.description ? "described" : "describe" , { run: describe } ),
				SocialApi.button( "remove" , { run: () => {
					state.files = state.files.filter( ( each ) => each !== file );
					draw();
				} } ),
			] } ),
			file.type === "video" ? Dom.el( "p" , { class: "form-text mb-0" , text: SocialApi.text( "video_note" ) } ) : Dom.el( "span" ),
		] } );
	},

	pollFields() {
		const choices = [ 0 , 1 , 2 , 3 ].map( ( index ) => Dom.el( "input" , { class: "form-control form-control-sm" , attrs: { type: "text" , maxlength: "50" , placeholder: SocialApi.text( "poll_choice" , { number: index + 1 } ) , "aria-label": SocialApi.text( "poll_choice" , { number: index + 1 } ) } } ) );
		const several = Dom.el( "input" , { class: "form-check-input" , attrs: { type: "checkbox" , id: "poll-several-" + Math.random().toString( 36 ).slice( 2 ) } } );
		const length = Dom.el( "select" , {
			class: "form-select form-select-sm",
			attrs: { "aria-label": SocialApi.text( "poll_length" ) },
			children: [ [ 3600 , "poll_hour" ] , [ 86400 , "poll_day" ] , [ 259200 , "poll_three_days" ] , [ 604800 , "poll_week" ] ].map( ( [ value , key ] ) => Dom.el( "option" , { text: SocialApi.text( key ) , attrs: { value: String( value ) } } ) ),
		} );
		length.value = "86400";
		return {
			element: Dom.el( "fieldset" , { class: "vstack gap-2" , children: [
				Dom.el( "legend" , { class: "visually-hidden" , text: SocialApi.text( "add_poll" ) } ),
				...choices,
				Dom.el( "div" , { class: "d-flex flex-wrap align-items-center gap-3" , children: [
					Dom.el( "div" , { class: "form-check mb-0" , children: [ several , Dom.el( "label" , { class: "form-check-label" , text: SocialApi.text( "poll_several" ) , attrs: { for: several.id } } ) ] } ),
					Dom.el( "div" , { children: [ length ] } ),
				] } ),
			] } ),
			read: () => ( { options: choices.map( ( each ) => each.value.trim() ).filter( Boolean ) , multiple: several.checked , expires_in: Number( length.value ) } ),
			reset: () => {
				choices.forEach( ( each ) => { each.value = ""; } );
				several.checked = false;
			},
		};
	},
};
