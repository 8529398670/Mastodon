use proc_macro2::TokenStream;
use quote::{ format_ident , quote };
use syn::parse::{ Parse , ParseStream };
use syn::{ Error , FnArg , GenericArgument , ItemFn , LitStr , PathArguments , Result , ReturnType , Type };

use crate::{ Args , doc_text };

struct RouteArgs {
	address: LitStr,
	rest: Args,
}

impl Parse for RouteArgs {
	fn parse( input: ParseStream ) -> Result<RouteArgs> {
		let address = input.parse()?;
		if !input.is_empty() {
			input.parse::<syn::Token![ , ]>()?;
		}
		Ok( RouteArgs { address , rest: Args::parse_terminated( input )? } )
	}
}

pub fn expand( args: TokenStream , item: TokenStream ) -> Result<TokenStream> {
	let RouteArgs { address , rest } = syn::parse2( args )?;
	let function: ItemFn = syn::parse2( item )?;
	let text = address.value();
	let ( method , path ) = text
		.split_once( ' ' )
		.filter( |( method , path )| {
			method.chars().all( |c| c.is_ascii_uppercase() ) && path.starts_with( '/' )
		} )
		.ok_or_else( || Error::new( address.span() , "expected \"METHOD /path\"" ) )?;

	let mut fields = Vec::new();
	let mut guards = quote!( &[] );
	let mut call = None;
	let mut is_wire = false;
	for arg in &rest {
		let name = &arg.name;
		match name.to_string().as_str() {
			"summary" | "tag" => {
				let value = arg.value()?;
				fields.push( quote!( #name: #value ) );
			}
			"status" | "errors" => {
				let value = arg.value()?;
				let value = if name == "errors" { quote!( &#value ) } else { quote!( #value ) };
				fields.push( quote!( #name: #value ) );
			}
			"access" | "role" => {
				let value = constant( arg.value()? )?;
				let kind = if name == "access" { "Access" } else { "Role" };
				let kind = format_ident!( "{kind}" );
				let value = quote!( crate::apidoc::#kind::#value );
				fields.push( if name == "role" {
					quote!( role: Some( #value ) )
				} else {
					quote!( access: #value )
				} );
			}
			"wire" | "scope" => {
				let value = arg.value()?;
				is_wire |= name == "wire";
				fields.push( quote!( #name: Some( #value ) ) );
			}
			"feature" | "mcp" | "mcp_title" | "mcp_description" | "mcp_note" | "mcp_http" | "bulk_path"
			| "body_type" | "reply_type" | "reply_description" | "raw_body" => {
				let value = arg.value()?;
				fields.push( quote!( #name: Some( #value ) ) );
			}
			"bulk" | "stream_body" | "no_csrf" | "no_switch" | "read_only" | "destructive" | "admin_only" => {
				if let Some( value ) = &arg.value {
					return Err( Error::new_spanned( value , "this one is a word on its own" ) );
				}
				fields.push( quote!( #name: true ) );
			}
			"guards" => {
				let value = arg.value()?;
				guards = quote!( &#value );
			}
			"call" => call = Some( arg.value()?.clone() ),
			other => return Err( Error::new( name.span() , format!( "no route argument \"{other}\"" ) ) ),
		}
	}

	let description = doc_text( &function.attrs );
	let name = &function.sig.ident;
	let takes = function.sig.inputs.iter().skip( 1 ).collect::<Vec<_>>();
	if function.sig.inputs.is_empty() || takes.len() > 1 {
		return Err( Error::new_spanned(
			&function.sig,
			"a route takes the request context and at most one input",
		) );
	}
	let input: TokenStream = match takes.first() {
		// Another protocol's document says what it takes, not this one.
		_ if is_wire => quote!( () ),
		Some( FnArg::Typed( typed ) ) => {
			let kind = &typed.ty;
			quote!( #kind )
		}
		_ => quote!( () ),
	};
	let handler = if takes.is_empty() {
		quote!( |c: &crate::http::Ctx , _: ()| #name( c ) )
	} else {
		quote!( #name )
	};
	let reply = reply_type( &function.sig.output )?;
	let writes_itself = matches!( &reply , Type::Path( path )
		if path.path.segments.last().is_some_and( |last| last.ident == "Response" ) );
	let ( reply_schema , run ) = if is_wire {
		let handler = if takes.is_empty() { quote!( |c , _| #name( c ) ) } else { quote!( #name ) };
		( quote!( None ) , quote!( { let _ = strict; crate::http::wire::serve( c , values , #handler ) } ) )
	} else if writes_itself {
		( quote!( None ) , quote!( crate::http::serve_raw::<#input>( c , values , strict , #handler ) ) )
	} else {
		(
			quote!( Some( |b| <#reply as crate::apidoc::ApiType>::schema( b ) ) ),
			quote!( crate::http::serve::<#input , #reply>( c , values , strict , #handler ) ),
		)
	};
	let call = match call {
		Some( call ) => {
			quote!( Some( |c , values , strict| crate::http::serve::<#input , _>( c , values , strict , #call ) ) )
		}
		None => quote!( None ),
	};

	Ok( quote! {
		#function

		::inventory::submit! {
			crate::http::Route {
				doc: crate::apidoc::RouteDoc {
					op: crate::apidoc::Op {
						method: #method,
						path: #path,
						description: #description,
						#( #fields , )*
						..crate::apidoc::Op::NEW
					},
					input: || crate::apidoc::Input::of::<#input>(),
					fields: |b| <#input as crate::apidoc::ApiType>::fields( b ),
					reply: #reply_schema,
				},
				run: |c , values , strict| #run,
				call: #call,
				guards: #guards,
			}
		}
	} )
}

/// `ADMIN` or `SESSION_ONLY`, as the variant it names.
fn constant( value: &syn::Expr ) -> Result<syn::Ident> {
	let syn::Expr::Path( path ) = value else {
		return Err( Error::new_spanned( value , "expected a word such as ADMIN" ) );
	};
	let ident =
		path.path.get_ident().ok_or_else( || Error::new_spanned( value , "expected one word" ) )?;
	let variant: String = ident
		.to_string()
		.split( '_' )
		.map( |word| {
			let ( first , rest ) = word.split_at( 1 );
			first.to_uppercase() + &rest.to_lowercase()
		} )
		.collect();
	Ok( syn::Ident::new( &variant , ident.span() ) )
}

/// The `T` of the function's `Result<T>`.
fn reply_type( output: &ReturnType ) -> Result<Type> {
	if let ReturnType::Type( _ , kind ) = output
		&& let Type::Path( path ) = &**kind
		&& let Some( last ) = path.path.segments.last()
		&& last.ident == "Result"
		&& let PathArguments::AngleBracketed( inner ) = &last.arguments
		&& let Some( GenericArgument::Type( kind ) ) = inner.args.first()
	{
		return Ok( kind.clone() );
	}
	Err( Error::new_spanned( output , "a route answers Result<its reply>" ) )
}
