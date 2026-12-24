//! `#[route(...)]` and `#[schema]`: a route and its request and reply types,
//! declared once, next to the code they describe.

mod route;
mod schema;

use proc_macro::TokenStream;

/// Declares the function below it as a route (HTTP-1).
///
/// ```ignore
/// /// Change your own display name.
/// #[route("POST /api/account/rename", summary = "Rename your account", tag = "Account",
///         mcp = "rename_account", errors = [409])]
/// fn rename(c: &Ctx, input: RenameIn) -> Result<RenameOut> { ... }
/// ```
///
/// The doc comment is the route's description. The second argument is all the
/// route takes: leave it out for a route that takes nothing. A function that
/// answers `Result<Response>` writes its own reply.
///
/// `wire = "mastodon"` is for a route whose shapes another protocol fixes: its
/// handler takes `Params`, and it is left out of this app's own reference.
///
/// `access` is `SIGNED` (the default), `PUBLIC`, `SESSION_ONLY` or `KEY_ONLY`;
/// `role` is `ADMIN`, `INSTANCE_ADMIN` or `OWNER`. The other arguments are the
/// fields of `apidoc::Op`.
#[proc_macro_attribute]
pub fn route( args: TokenStream , item: TokenStream ) -> TokenStream {
	route::expand( args.into() , item.into() ).unwrap_or_else( |err| err.to_compile_error() ).into()
}

/// Makes a struct or enum a type the API takes or answers with.
///
/// It derives `Debug`, `Clone`, `Serialize` and `Deserialize`, and describes
/// the type to the API reference. A field's doc comment is its description;
/// `#[field(...)]` says the rest:
///
/// - `path`, `query`: the field comes from the URL. `path = "x"` names it there.
/// - `omit`: may be left out; left out of a reply when empty.
/// - `nullable`: may also be `null`. An `Option` that is not `omit` always may.
/// - `default = x`: what it is when left out.
/// - `min_length`, `max_length`, `minimum`, `maximum`, `min_items`,
///   `max_items`, `pattern`, `format`, `one_of = [..]`, `example`.
/// - `error = "..."`: the 400 when it is missing or breaks a limit.
/// - `feature = "x"`: it exists only with that part of the template.
/// - `rename = "x"`: its JSON name.
/// - `flatten`: the fields of this struct belong to the outer one.
///
/// On the type: `#[schema(name = "User")]` gives it a place of its own in the
/// reference, `doc = "..."` describes it, and `one_of` makes an enum of
/// one-field variants "one of these types". Any other enum is a set of words,
/// in snake_case.
#[proc_macro_attribute]
pub fn schema( args: TokenStream , item: TokenStream ) -> TokenStream {
	schema::expand( args.into() , item.into() ).unwrap_or_else( |err| err.to_compile_error() ).into()
}

/// The text of an item's doc comment: one paragraph per blank-line break.
fn doc_text( attrs: &[ syn::Attribute ] ) -> String {
	let mut lines = Vec::new();
	for attr in attrs.iter().filter( |attr| attr.path().is_ident( "doc" ) ) {
		if let syn::Meta::NameValue( pair ) = &attr.meta
			&& let syn::Expr::Lit( syn::ExprLit { lit: syn::Lit::Str( text ) , .. } ) = &pair.value
		{
			lines.push( text.value().trim().to_string() );
		}
	}
	lines
		.split( String::is_empty )
		.filter( |paragraph| !paragraph.is_empty() )
		.map( |paragraph| paragraph.join( " " ) )
		.collect::<Vec<_>>()
		.join( "\n\n" )
}

/// The words of `name` or `name = value`, separated by commas.
struct Arg {
	name: syn::Ident,
	value: Option<syn::Expr>,
}

impl syn::parse::Parse for Arg {
	fn parse( input: syn::parse::ParseStream ) -> syn::Result<Arg> {
		let name = syn::ext::IdentExt::parse_any( input )?;
		let value = if input.peek( syn::Token![ = ] ) {
			input.parse::<syn::Token![ = ]>()?;
			Some( input.parse()? )
		} else {
			None
		};
		Ok( Arg { name , value } )
	}
}

impl Arg {
	fn value( &self ) -> syn::Result<&syn::Expr> {
		self.value.as_ref().ok_or_else( || {
			syn::Error::new( self.name.span() , format!( "{} needs a value" , self.name ) )
		} )
	}

	fn text( &self ) -> syn::Result<String> {
		match self.value()? {
			syn::Expr::Lit( syn::ExprLit { lit: syn::Lit::Str( text ) , .. } ) => Ok( text.value() ),
			other => Err( syn::Error::new_spanned( other , "expected a string" ) ),
		}
	}
}

type Args = syn::punctuated::Punctuated<Arg , syn::Token![ , ]>;
