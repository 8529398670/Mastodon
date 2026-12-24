// The Federation screen: whether this server talks to others, the name they
// know it by, and which of them it talks to. For the owner alone.
const Federation = {
	modes: [ "off" , "allowlist" , "open" ],
	state: null,

	async init( me ) {
		if ( !me.is_owner ) return;
		Dom.show( document.querySelector( '.view[data-view="federation"]' ) , true );
		Dom.get( "federation-modes" ).append( ...this.modes.map( ( mode ) => Dom.el( "div" , { class: "form-check" , children: [
			Dom.el( "input" , { class: "form-check-input" , attrs: { type: "radio" , name: "mode" , id: "federation-mode-" + mode , value: mode } } ),
			Dom.el( "label" , { class: "form-check-label" , attrs: { for: "federation-mode-" + mode } , children: [
				Dom.el( "span" , { class: "d-block" , text: this.text( "mode_" + mode ) } ),
				Dom.el( "span" , { class: "d-block small text-body-secondary" , text: this.text( "mode_" + mode + "_help" ) } ),
			] } ),
		] } ) ) );
		Dom.onSubmit( Dom.get( "federation-form" ) , async ( event ) => {
			event.preventDefault();
			await this.save();
		} );
		Dom.get( "federation-modes" ).addEventListener( "change" , () => this.showDomain() );
		Dom.get( "federation-instance" ).addEventListener( "change" , ( event ) => {
			this.refresh( event.target.value ).catch( ( error ) => App.showError( Dom.worded( error ) ) );
		} );
		Dom.onPress( Dom.get( "federation-add" ) , () => this.edit() );
		window.addEventListener( "nav" , ( event ) => {
			if ( event.detail.screen === "federation" ) this.refresh().catch( ( error ) => App.showError( Dom.worded( error ) ) );
		} );
	},

	text( key , values ) {
		return Object.entries( values || {} ).reduce( ( text , [ name , value ] ) => text.replaceAll( "{" + name + "}" , () => value ) , I18n.get( "federation." + key ) );
	},

	async send( path , body ) {
		this.state = await Api.post( "/api/owner/federation" + path , Object.assign( { instance: this.state.instance } , body ) );
		this.draw();
	},

	async refresh( instance ) {
		this.state = await SocialApi.get( "/api/owner/federation" , instance ? { instance } : {} );
		this.draw();
	},

	chosen() {
		return this.modes.find( ( mode ) => Dom.get( "federation-mode-" + mode ).checked ) || "off";
	},

	showDomain() {
		Dom.show( Dom.get( "federation-domain-row" ) , this.state.locked || this.chosen() !== "off" );
	},

	draw() {
		const { mode , domain , locked , has_home: hasHome , servers , instance , instances } = this.state;
		Dom.get( "federation-instance" ).replaceChildren( ...instances.map( ( row ) => Dom.el( "option" , { attrs: { value: row.iid } , text: row.address ? row.name + " (" + row.address + ")" : row.name } ) ) );
		Dom.get( "federation-instance" ).value = instance;
		Dom.show( Dom.get( "federation-instance-row" ) , instances.length > 1 );
		Dom.show( Dom.get( "federation-no-home" ) , !hasHome );
		Dom.get( "federation-save" ).disabled = !hasHome;
		Dom.get( "federation-add" ).disabled = !hasHome;
		Dom.get( "federation-mode-" + mode ).checked = true;
		const input = Dom.get( "federation-domain" );
		input.value = domain;
		input.readOnly = locked;
		Dom.text( Dom.get( "federation-domain-help" ) , this.text( locked ? "domain_locked_help" : "domain_help" ) );
		this.showDomain();
		Dom.text( Dom.get( "federation-servers-about" ) , this.text( "servers_about_" + mode ) );
		Dom.swap( Dom.get( "federation-servers" ) , ...( servers.length > 0
			? servers.map( ( server ) => this.row( server ) )
			: [ Dom.el( "p" , { class: "text-body-secondary mb-0" , text: this.text( "servers_empty" ) } ) ] ) );
	},

	async save() {
		const input = Dom.get( "federation-domain" );
		Dom.clearFieldError( input );
		const mode = this.chosen();
		const body = { mode };
		if ( mode !== "off" && !this.state.locked ) {
			const domain = input.value.trim().toLowerCase();
			if ( domain === "" ) return Dom.fieldError( input , I18n.get( "errors.bad_domain" ) );
			if ( !( await Dom.confirm( this.text( "confirm_domain" , { domain } ) ) ) ) return;
			Object.assign( body , { domain , confirm_domain: domain } );
		}
		if ( mode === "open" && this.state.mode !== "open" && !( await Dom.confirm( this.text( "confirm_open" ) ) ) ) return;
		try {
			await this.send( "/mode" , body );
			Dom.toast( this.text( mode === "off" ? "saved_off" : "saved_on" ) , "ok" );
		} catch ( error ) {
			if ( body.domain ) Dom.fieldError( input , Dom.worded( error ) );
			else App.showError( Dom.worded( error ) );
		}
	},

	edit( server ) {
		const rules = [ "allowed" , "blocked" , "none" ].map( ( value ) => ( { value , label: this.text( "rule_" + value ) } ) );
		const note = { name: "note" , label: this.text( "note_label" ) , help: this.text( "note_help" ) , maxLength: 500 , value: server ? server.note : "" };
		return Dom.form( {
			title: server ? server.domain : this.text( "add_heading" ),
			fields: server ? [ note ] : [
				{ name: "domain" , label: this.text( "server_label" ) , placeholder: this.text( "domain_placeholder" ) , required: true , maxLength: 253 },
				{ name: "rule" , type: "select" , label: this.text( "rule_label" ) , options: rules.slice( 0 , 2 ) , value: this.state.mode === "open" ? "blocked" : "allowed" },
				note,
			],
			save: ( values ) => this.send( "/servers" , server ? { domain: server.domain , rule: server.rule , note: values.note } : values ),
		} );
	},

	async rule( server , rule ) {
		if ( rule === "blocked" && !( await Dom.confirm( this.text( "block_confirm" , { domain: server.domain } ) ) ) ) return;
		await this.send( "/servers" , { domain: server.domain , rule } );
	},

	button( key , run , danger ) {
		return Dom.el( "button" , {
			class: "btn btn-sm " + ( danger ? "btn-outline-danger" : "btn-outline-secondary" ),
			text: this.text( key ),
			on: { click: async () => {
				try {
					await run();
				} catch ( error ) {
					App.showError( Dom.worded( error ) );
				}
			} },
		} );
	},

	row( server ) {
		const tone = { allowed: "success" , blocked: "danger" , none: "secondary" }[ server.rule ];
		const line = ( key , at ) => Dom.el( "span" , { children: [ Dom.el( "span" , { text: this.text( key ) + " " } ) , at ? Dom.when( at ) : Dom.el( "span" , { text: this.text( "never" ) } ) ] } );
		const facts = server.rule === "blocked" ? [] : [ line( "heard" , server.last_heard_at ) , line( "reached" , server.last_reached_at ) ];
		if ( server.failing_since ) facts.push( Dom.el( "span" , { class: "text-danger" , children: [ line( "failing" , server.failing_since ) ] } ) );
		if ( server.waiting > 0 ) facts.push( Dom.el( "span" , { text: this.text( "waiting" , { count: String( server.waiting ) } ) } ) );
		const buttons = [
			server.rule !== "allowed" ? this.button( "allow_button" , () => this.rule( server , "allowed" ) ) : null,
			server.rule !== "blocked" ? this.button( "block_button" , () => this.rule( server , "blocked" ) , true ) : null,
			server.rule !== "none" ? this.button( "clear_button" , () => this.rule( server , "none" ) ) : null,
			this.button( "note_button" , () => this.edit( server ) ),
			this.button( "forget_button" , () => this.send( "/servers/forget" , { domain: server.domain } ) ),
		].filter( Boolean );
		return Dom.el( "div" , { class: "vstack gap-1 border-bottom pb-3" , attrs: { "data-key": "server-" + server.domain } , children: [
			Dom.el( "div" , { class: "d-flex flex-wrap align-items-center gap-2" , children: [
				Dom.el( "span" , { class: "fw-semibold text-break" , text: server.domain } ),
				Dom.badge( this.text( "rule_" + server.rule ) , tone ),
				Dom.el( "div" , { class: "ms-auto" , children: [ Dom.rowActions( server.domain , buttons ) ] } ),
			] } ),
			facts.length > 0 ? Dom.el( "div" , { class: "small text-body-secondary d-flex flex-wrap column-gap-3" , children: facts } ) : null,
			server.last_error ? Dom.el( "p" , { class: "small text-danger mb-0 text-break" , text: this.text( "error" , { error: server.last_error } ) } ) : null,
			server.note ? Dom.el( "p" , { class: "mb-0 text-break" , text: server.note } ) : null,
		].filter( Boolean ) } );
	},
};
