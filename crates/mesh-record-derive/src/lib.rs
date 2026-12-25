//! `derive(RecordDecode)` for on-flash CBOR records.
//! The derive reads the `#[n(..)]` and `#[cbor(..)]` attributes of `minicbor::Encode` and emits a `minicbor::Decode`
//! impl built on `mesh_core::records::cbor`, so the encoder and the decoder read one field index list.

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::spanned::Spanned;
use syn::{
    Attribute, Data, DeriveInput, Error, Fields, GenericArgument, Ident, LitInt, LitStr, Member, Path, PathArguments,
    Result, Type, parenthesized, parse_macro_input,
};

/// Derive a compact `minicbor::Decode` and `cbor::Field` impl for a record type.
/// Structs are CBOR arrays indexed by `#[n(k)]`, enums are `[k, [fields]]`, and `#[cbor(index_only)]` enums are a bare
/// index.
/// `#[record(inline_never)]` keeps the decoder out of line.
#[proc_macro_derive(RecordDecode, attributes(n, cbor, record))]
pub fn derive_record_decode(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand(&input).unwrap_or_else(Error::into_compile_error).into()
}

/// Wire form of one field
enum Wire {
    /// The field type's own `cbor::Field` impl
    Plain,
    /// A CBOR byte string, from `with = "minicbor::bytes"`
    Bytes,
    /// A `with = "module"` codec whose `decode` reads the element
    With(Path),
}

/// Decode attributes of one field or variant
struct Spec {
    index: Option<u32>,
    wire: Wire,
    /// `skip_if` field, decoded as its `Default` when absent
    absent_default: bool,
}

/// Container attributes
struct Container {
    index_only: bool,
    inline_never: bool,
}

fn cbor_path() -> TokenStream2 {
    quote!(::mesh_core::records::cbor)
}

fn parse_index(input: syn::parse::ParseStream<'_>) -> Result<u32> {
    let content;
    parenthesized!(content in input);
    content.parse::<LitInt>()?.base10_parse()
}

fn parse_spec(attrs: &[Attribute]) -> Result<Spec> {
    let mut spec = Spec {
        index: None,
        wire: Wire::Plain,
        absent_default: false,
    };
    for attr in attrs {
        if attr.path().is_ident("n") || attr.path().is_ident("b") {
            spec.index = Some(attr.parse_args::<LitInt>()?.base10_parse()?);
        } else if attr.path().is_ident("cbor") {
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("n") || meta.path.is_ident("b") {
                    spec.index = Some(parse_index(meta.input)?);
                } else if meta.path.is_ident("with") {
                    let with: LitStr = meta.value()?.parse()?;
                    spec.wire = if with.value() == "minicbor::bytes" {
                        Wire::Bytes
                    } else {
                        Wire::With(with.parse()?)
                    };
                } else if meta.path.is_ident("skip_if") {
                    let _: LitStr = meta.value()?.parse()?;
                    spec.absent_default = true;
                } else {
                    return Err(
                        meta.error("RecordDecode does not support this cbor attribute, use `with = \"module\"`")
                    );
                }
                Ok(())
            })?;
        }
    }
    Ok(spec)
}

fn parse_container(attrs: &[Attribute]) -> Result<Container> {
    let mut container = Container {
        index_only: false,
        inline_never: false,
    };
    for attr in attrs {
        if attr.path().is_ident("cbor") {
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("index_only") {
                    container.index_only = true;
                    Ok(())
                } else {
                    Err(meta.error("RecordDecode does not support this cbor container attribute"))
                }
            })?;
        } else if attr.path().is_ident("record") {
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("inline_never") {
                    container.inline_never = true;
                    Ok(())
                } else {
                    Err(meta.error("unknown record attribute, expected `inline_never`"))
                }
            })?;
        }
    }
    Ok(container)
}

/// The `T` of an `Option<T>` field type
fn option_inner(ty: &Type) -> Option<&Type> {
    let Type::Path(path) = ty else { return None };
    let last = path.path.segments.last()?;
    if last.ident != "Option" {
        return None;
    }
    let PathArguments::AngleBracketed(args) = &last.arguments else {
        return None;
    };
    match args.args.first()? {
        GenericArgument::Type(inner) if args.args.len() == 1 => Some(inner),
        _ => None,
    }
}

/// Expression reading one element of `arr` as `ty`
fn read_expr(spec: &Spec, ty: &Type, arr: &Ident) -> Result<TokenStream2> {
    let cbor = cbor_path();
    if spec.absent_default {
        return match spec.wire {
            Wire::Plain => Ok(quote!(<#ty as #cbor::Field>::opt(&mut #arr)?.unwrap_or_default())),
            _ => Err(Error::new(
                ty.span(),
                "RecordDecode supports `skip_if` only on fields without `with`",
            )),
        };
    }
    match &spec.wire {
        Wire::With(module) => {
            if option_inner(ty).is_some() {
                return Err(Error::new(
                    ty.span(),
                    "RecordDecode supports `with = \"module\"` only on required fields",
                ));
            }
            Ok(quote!({
                #arr.req_present()?;
                #module::decode(#arr.decoder(), &mut ())?
            }))
        }
        Wire::Bytes => Ok(match option_inner(ty) {
            Some(inner) => quote!(<#inner as #cbor::Bytes>::opt(&mut #arr)?),
            None => quote!(<#ty as #cbor::Bytes>::req(&mut #arr)?),
        }),
        Wire::Plain => Ok(match option_inner(ty) {
            Some(inner) => quote!(<#inner as #cbor::Field>::opt(&mut #arr)?),
            None => quote!(<#ty as #cbor::Field>::req(&mut #arr)?),
        }),
    }
}

/// Field reads from `arr` into `__f{i}` locals, and the constructor arguments that consume them
fn field_reads(fields: &Fields, ctor: TokenStream2, arr: &Ident) -> Result<(TokenStream2, TokenStream2)> {
    let mut stmts = Vec::new();
    let mut inits = Vec::new();
    let mut expected = 0u32;
    for (pos, field) in fields.iter().enumerate() {
        let spec = parse_spec(&field.attrs)?;
        let Some(index) = spec.index else {
            return Err(Error::new(field.span(), "RecordDecode field needs `#[n(k)]`"));
        };
        if index < expected {
            return Err(Error::new(
                field.span(),
                "RecordDecode field indices must increase in declaration order",
            ));
        }
        // Retired indices are read and dropped
        for _ in expected..index {
            stmts.push(quote!(#arr.skip_field()?;));
        }
        expected = index + 1;
        let local = format_ident!("__f{}", pos);
        let ty = &field.ty;
        let read = read_expr(&spec, ty, arr)?;
        stmts.push(quote!(let #local: #ty = #read;));
        let member = field.ident.clone().map_or_else(|| Member::from(pos), Member::Named);
        inits.push(quote!(#member: #local));
    }
    Ok((quote!(#(#stmts)*), quote!(#ctor { #(#inits),* })))
}

fn expand(input: &DeriveInput) -> Result<TokenStream2> {
    if !input.generics.params.is_empty() {
        return Err(Error::new(
            input.generics.span(),
            "RecordDecode does not support generic records",
        ));
    }
    let container = parse_container(&input.attrs)?;
    let name = &input.ident;
    let cbor = cbor_path();
    let arr = format_ident!("__a");
    let (body, extra) = match &input.data {
        Data::Struct(data) => {
            if container.index_only {
                return Err(Error::new(name.span(), "`index_only` applies to enums"));
            }
            let (stmts, value) = field_reads(&data.fields, quote!(Self), &arr)?;
            let body = quote! {
                let mut #arr = #cbor::Array::open(__d)?;
                #stmts
                #arr.finish()?;
                Ok(#value)
            };
            (body, field_impl(name))
        }
        Data::Enum(data) if container.index_only => index_enum(name, data)?,
        Data::Enum(data) => (payload_enum(data)?, field_impl(name)),
        Data::Union(_) => return Err(Error::new(name.span(), "RecordDecode does not support unions")),
    };
    let inline = if container.inline_never {
        quote!(#[inline(never)])
    } else {
        quote!()
    };
    Ok(quote! {
        impl<'__b, __C> #cbor::minicbor::Decode<'__b, __C> for #name {
            #inline
            fn decode(
                __d: &mut #cbor::minicbor::Decoder<'__b>,
                _: &mut __C,
            ) -> ::core::result::Result<Self, #cbor::minicbor::decode::Error> {
                #body
            }
        }
        #extra
    })
}

/// `cbor::Field` impl reading a nested record through its `Decode` impl
fn field_impl(name: &Ident) -> TokenStream2 {
    let cbor = cbor_path();
    quote! {
        impl #cbor::Field for #name {
            fn decode_field(
                d: &mut #cbor::minicbor::Decoder<'_>,
            ) -> ::core::result::Result<Self, #cbor::minicbor::decode::Error> {
                #cbor::minicbor::Decode::decode(d, &mut ())
            }
        }
    }
}

/// `#[cbor(index_only)]` enum as a bare CBOR integer.
/// An unknown index fails a required field and reads as `None` in an optional field.
fn index_enum(name: &Ident, data: &syn::DataEnum) -> Result<(TokenStream2, TokenStream2)> {
    let cbor = cbor_path();
    let mut arms = Vec::new();
    for variant in &data.variants {
        if !variant.fields.is_empty() {
            return Err(Error::new(variant.span(), "`index_only` variants carry no fields"));
        }
        let Some(index) = parse_spec(&variant.attrs)?.index else {
            return Err(Error::new(variant.span(), "RecordDecode variant needs `#[n(k)]`"));
        };
        let ident = &variant.ident;
        let index = LitInt::new(&index.to_string(), variant.span());
        arms.push(quote!(#index => ::core::option::Option::Some(Self::#ident),));
    }
    let body = quote!(Self::from_index(__d.i64()?).ok_or_else(#cbor::err));
    let extra = quote! {
        impl #name {
            fn from_index(index: i64) -> ::core::option::Option<Self> {
                match index {
                    #(#arms)*
                    _ => ::core::option::Option::None,
                }
            }
        }
        impl #cbor::Field for #name {
            fn decode_field(
                d: &mut #cbor::minicbor::Decoder<'_>,
            ) -> ::core::result::Result<Self, #cbor::minicbor::decode::Error> {
                #cbor::minicbor::Decode::decode(d, &mut ())
            }
            fn opt(
                a: &mut #cbor::Array<'_, '_>,
            ) -> ::core::result::Result<::core::option::Option<Self>, #cbor::minicbor::decode::Error> {
                Ok(a.opt_index()?.and_then(Self::from_index))
            }
        }
    };
    Ok((body, extra))
}

/// Single-field variants sharing one payload decode, keyed by field type and wire form
struct Group {
    key: String,
    read: TokenStream2,
    tags: Vec<LitInt>,
    ctors: Vec<TokenStream2>,
}

/// Payload enum: `[k, [fields]]`, where single-field variants of one field type share a decode site
fn payload_enum(data: &syn::DataEnum) -> Result<TokenStream2> {
    let cbor = cbor_path();
    let wrapper = format_ident!("__w");
    let inner = format_ident!("__a");
    let mut groups: Vec<Group> = Vec::new();
    let mut arms = Vec::new();
    for variant in &data.variants {
        let Some(index) = parse_spec(&variant.attrs)?.index else {
            return Err(Error::new(variant.span(), "RecordDecode variant needs `#[n(k)]`"));
        };
        let tag = LitInt::new(&index.to_string(), variant.span());
        let ident = &variant.ident;
        if let Some((key, read, ctor)) = single_field(variant)? {
            match groups.iter_mut().find(|group| group.key == key) {
                Some(group) => {
                    group.tags.push(tag);
                    group.ctors.push(ctor);
                }
                None => groups.push(Group {
                    key,
                    read,
                    tags: vec![tag],
                    ctors: vec![ctor],
                }),
            }
            continue;
        }
        let (stmts, value) = field_reads(&variant.fields, quote!(Self::#ident), &inner)?;
        arms.push(quote! {
            #tag => {
                let mut #inner = #cbor::Array::open(#wrapper.decoder())?;
                #stmts
                #inner.finish()?;
                #value
            }
        });
    }
    let group_arms = groups.iter().map(|group| {
        let Group { read, tags, ctors, .. } = group;
        let (last, rest) = ctors.split_last().expect("a group has a variant");
        let rest_tags = &tags[..rest.len()];
        quote! {
            #(#tags)|* => {
                let __x = #cbor::single(#wrapper.decoder(), #read)?;
                match __tag {
                    #(#rest_tags => #rest,)*
                    _ => #last,
                }
            }
        }
    });
    Ok(quote! {
        let (__tag, mut #wrapper) = #cbor::open_enum(__d)?;
        let __value = match __tag {
            #(#group_arms)*
            #(#arms)*
            _ => return Err(#cbor::err()),
        };
        #wrapper.finish()?;
        Ok(__value)
    })
}

/// Group key, payload read function and constructor of a single-field variant.
/// Returns `None` unless the payload is one plain or byte-string field at index 0.
fn single_field(variant: &syn::Variant) -> Result<Option<(String, TokenStream2, TokenStream2)>> {
    let cbor = cbor_path();
    let mut fields = variant.fields.iter();
    let (Some(field), None) = (fields.next(), fields.next()) else {
        return Ok(None);
    };
    let spec = parse_spec(&field.attrs)?;
    if spec.index != Some(0) || spec.absent_default {
        return Ok(None);
    }
    let ty = &field.ty;
    let (kind, read) = match (&spec.wire, option_inner(ty)) {
        (Wire::Plain, None) => ("field", quote!(<#ty as #cbor::Field>::req)),
        (Wire::Plain, Some(inner)) => ("field", quote!(<#inner as #cbor::Field>::opt)),
        (Wire::Bytes, None) => ("bytes", quote!(<#ty as #cbor::Bytes>::req)),
        (Wire::Bytes, Some(inner)) => ("bytes", quote!(<#inner as #cbor::Bytes>::opt)),
        (Wire::With(_), _) => return Ok(None),
    };
    let ident = &variant.ident;
    let member = field.ident.clone().map_or_else(|| Member::from(0), Member::Named);
    let key = format!("{kind} {}", quote!(#ty));
    Ok(Some((key, read, quote!(Self::#ident { #member: __x }))))
}
