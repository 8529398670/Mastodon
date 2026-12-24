use proc_macro2::TokenStream;
use quote::quote;
use syn::parse::Parser;
use syn::{ Attribute , Data , DeriveInput , Error , Fields , Result , Type };

use crate::{ Args , doc_text };

pub fn expand( args: TokenStream , item: TokenStream ) -> Result<TokenStream> {
	let args = Args::parse_terminated.parse2( args )?;
	let mut item: DeriveInput = syn::parse2( item )?;
	let ( mut named , mut doc , mut one_of ) = ( None , None , false );
	for arg in &args {
		match arg.name.to_string().as_str() {
			"name" => named = Some( arg.text()? ),
			"doc" => doc = Some( arg.value()?.clone() ),
			"one_of" => one_of = true,
			other => {
				return Err( Error::new( arg.name.span() , format!( "no schema argument \"{other}\"" ) ) );
			}
		}
	}
	let name = item.ident.clone();
	let ( body , fields , derives , extra ) = match &mut item.data {
		Data::Struct( data ) => {
			let fields = struct_fields( &mut data.fields )?;
			( quote!( crate::apidoc::object( Self::fields( b ) ) ) , fields , quote!() , quote!() )
		}
		Data::Enum( data ) if one_of => {
			let mut kinds = Vec::new();
			for variant in &data.variants {
				let Fields::Unnamed( fields ) = &variant.fields else {
					return Err( Error::new_spanned( variant , "expected a variant with one type" ) );
				};
				let kind = &fields.unnamed[ 0 ].ty;
				kinds.push( quote!( <#kind as crate::apidoc::ApiType>::schema( b ) ) );
			}
			(
				quote!( crate::apidoc::one_of( vec![ #( #kinds ) , * ] ) ),
				quote!( Vec::new() ),
				quote!( #[serde( untagged )] ),
				quote!(),
			)
		}
		Data::Enum( data ) => {
			let mut words = Vec::new();
			let mut variants = Vec::new();
			for variant in &mut data.variants {
				let options = take_options( &mut variant.attrs )?;
				let word = match options.iter().find( |arg| arg.name == "rename" ) {
					Some( arg ) => arg.text()?,
					None => snake_case( &variant.ident.to_string() ),
				};
				variant.attrs.push( syn::parse_quote!( #[serde( rename = #word )] ) );
				variants.push( variant.ident.clone() );
				words.push( word );
			}
			(
				quote!( crate::apidoc::words( &[ #( #words ) , * ] ) ),
				quote!( Vec::new() ),
				quote!( #[derive( Copy , PartialEq , Eq , Hash )] ),
				quote! {
					#[allow( dead_code )]
					impl #name {
						pub const ALL: &[ #name ] = &[ #( #name::#variants ) , * ];

						pub fn as_str( self ) -> &'static str {
							match self { #( #name::#variants => #words ) , * }
						}

						pub fn parse( text: &str ) -> Option<#name> {
							match text { #( #words => Some( #name::#variants ) , )* _ => None }
						}
					}

					impl ::std::fmt::Display for #name {
						fn fmt( &self , f: &mut ::std::fmt::Formatter<'_> ) -> ::std::fmt::Result {
							f.write_str( self.as_str() )
						}
					}
				},
			)
		}
		Data::Union( _ ) => return Err( Error::new_spanned( &item , "a union has no JSON" ) ),
	};
	let described = doc.map( |doc| quote!( let schema = crate::apidoc::describe( schema , #doc ); ) );
	let whole = quote!( { let schema = #body; #described schema } );
	let schema = match named {
		Some( named ) => quote!( b.named( #named , |b| #whole ) ),
		None => whole,
	};
	let ( generics , type_generics , bounds ) = item.generics.split_for_impl();
	Ok( quote! {
		#[derive( Debug , Clone , ::serde::Serialize , ::serde::Deserialize )]
		#derives
		#item

		impl #generics crate::apidoc::ApiType for #name #type_generics #bounds {
			fn schema( b: &mut crate::apidoc::Builder ) -> ::serde_json::Value {
				let _ = &b;
				#schema
			}

			fn fields( b: &mut crate::apidoc::Builder ) -> Vec<crate::apidoc::Field> {
				let _ = &b;
				#fields
			}
		}

		#extra
	} )
}

/// The code that lists a struct's fields. Serde's own attributes are added to
/// the fields on the way.
fn struct_fields( fields: &mut Fields ) -> Result<TokenStream> {
	let mut lines = Vec::new();
	for field in fields.iter_mut() {
		let options = take_options( &mut field.attrs )?;
		let kind = field.ty.clone();
		if options.iter().any( |arg| arg.name == "flatten" ) {
			field.attrs.push( syn::parse_quote!( #[serde( flatten )] ) );
			lines.push( quote!( fields.extend( <#kind as crate::apidoc::ApiType>::fields( b ) ); ) );
			continue;
		}
		let ident = field
			.ident
			.as_ref()
			.ok_or_else( || Error::new_spanned( &kind , "a schema's fields have names" ) )?;
		let mut name = ident.to_string().trim_start_matches( "r#" ).to_string();
		let option = option_of( &kind );
		let ( mut omit , mut nullable ) = ( false , false );
		let mut place = quote!( crate::apidoc::Place::Body );
		let ( mut wire , mut in_query ) = ( None , false );
		let mut limits = Vec::new();
		let mut error = quote!( None );
		let mut has_default = false;
		for arg in &options {
			let keyword = arg.name.to_string();
			match keyword.as_str() {
				"path" | "query" => {
					in_query = keyword == "query";
					place = if in_query {
						quote!( crate::apidoc::Place::Query )
					} else {
						quote!( crate::apidoc::Place::Path )
					};
					wire = arg.value.as_ref().map( |_| arg.text() ).transpose()?;
				}
				"omit" => omit = true,
				"nullable" => nullable = true,
				"rename" => name = arg.text()?,
				"error" => {
					let value = arg.value()?;
					error = quote!( Some( #value ) );
				}
				"feature" => {
					let value = arg.value()?;
					limits.push( quote!( ( "x-feature" , ::serde_json::json!( #value ) ) ) );
				}
				"one_of" => {
					let value = arg.value()?;
					limits.push( quote!( ( "enum" , ::serde_json::json!( #value ) ) ) );
				}
				"min_length" | "max_length" | "minimum" | "maximum" | "min_items" | "max_items"
				| "pattern" | "format" | "default" | "example" => {
					has_default |= keyword == "default";
					let value = arg.value()?;
					let key = camel_case( &keyword );
					limits.push( quote!( ( #key , ::serde_json::json!( #value ) ) ) );
				}
				other => {
					return Err( Error::new(
						arg.name.span(),
						format!( "no field argument \"{other}\"" ),
					) );
				}
			}
		}
		let optional = omit || in_query || has_default;
		let nullable = nullable || ( option.is_some() && !omit && !in_query );
		field.attrs.push( syn::parse_quote!( #[serde( rename = #name )] ) );
		if optional {
			field.attrs.push( syn::parse_quote!( #[serde( default )] ) );
		}
		if omit {
			field.attrs.push( if option.is_some() {
				syn::parse_quote!( #[serde( skip_serializing_if = "Option::is_none" )] )
			} else {
				syn::parse_quote!( #[serde( skip_serializing_if = "crate::apidoc::is_empty" )] )
			} );
		}
		let inner = option.unwrap_or( &kind );
		let wire = wire.unwrap_or_else( || name.clone() );
		let description = doc_text( &field.attrs );
		let required = !optional;
		lines.push( quote! {
			fields.push( crate::apidoc::Field {
				name: #name,
				wire: #wire,
				place: #place,
				required: #required,
				error: #error,
				schema: crate::apidoc::field_schema(
					<#inner as crate::apidoc::ApiType>::schema( b ),
					#description,
					&[ #( #limits ) , * ],
					#nullable,
				),
			} );
		} );
	}
	Ok( quote!( { let mut fields = Vec::new(); #( #lines )* fields } ) )
}

/// Takes the `#[field(...)]` attributes off an item.
fn take_options( attrs: &mut Vec<Attribute> ) -> Result<Vec<crate::Arg>> {
	let mut options = Vec::new();
	for attr in attrs.iter().filter( |attr| attr.path().is_ident( "field" ) ) {
		options.extend( attr.parse_args_with( Args::parse_terminated )? );
	}
	attrs.retain( |attr| !attr.path().is_ident( "field" ) );
	Ok( options )
}

/// The `T` of an `Option<T>`.
fn option_of( kind: &Type ) -> Option<&Type> {
	let Type::Path( path ) = kind else { return None };
	let last = path.path.segments.last().filter( |last| last.ident == "Option" )?;
	let syn::PathArguments::AngleBracketed( inner ) = &last.arguments else { return None };
	match inner.args.first() {
		Some( syn::GenericArgument::Type( kind ) ) => Some( kind ),
		_ => None,
	}
}

fn snake_case( name: &str ) -> String {
	let mut out = String::new();
	for ( index , c ) in name.chars().enumerate() {
		if c.is_uppercase() && index > 0 {
			out.push( '_' );
		}
		out.extend( c.to_lowercase() );
	}
	out
}

fn camel_case( name: &str ) -> String {
	let mut words = name.split( '_' );
	let first = words.next().unwrap_or_default().to_string();
	words.fold( first , |out , word| out + &word[ ..1 ].to_uppercase() + &word[ 1.. ] )
}
