//! Shared CBOR array and primitive decoding helpers for on-flash records, called by `derive(RecordDecode)` output

use alloc::vec::Vec;

pub use minicbor;
use minicbor::data::Type;
use minicbor::decode::{self, Decoder};

/// Decode fault of a record.
/// Stored as one byte because `minicbor::decode::Error` is 40 bytes and each `?` in a decoder would copy it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The input ends inside the record
    EndOfInput,
    /// Wrong type, range, length, presence or enum index
    Invalid,
}

impl From<decode::Error> for Fault {
    #[inline(never)]
    fn from(err: decode::Error) -> Fault {
        if err.is_end_of_input() {
            Fault::EndOfInput
        } else {
            Fault::Invalid
        }
    }
}

impl From<Fault> for decode::Error {
    #[inline(never)]
    fn from(fault: Fault) -> decode::Error {
        match fault {
            Fault::EndOfInput => decode::Error::end_of_input(),
            Fault::Invalid => decode::Error::message(""),
        }
    }
}

/// Decode an unsigned CBOR integer
#[inline(never)]
pub fn decode_u64(d: &mut Decoder<'_>) -> Result<u64, Fault> {
    Ok(d.u64()?)
}

/// Decode a signed CBOR integer
#[inline(never)]
pub fn decode_i64(d: &mut Decoder<'_>) -> Result<i64, Fault> {
    Ok(d.i64()?)
}

/// Decode a CBOR boolean
#[inline(never)]
pub fn decode_bool(d: &mut Decoder<'_>) -> Result<bool, Fault> {
    Ok(d.bool()?)
}

/// Decode a CBOR byte string
#[inline(never)]
pub fn decode_bytes<'b>(d: &mut Decoder<'b>) -> Result<&'b [u8], Fault> {
    Ok(d.bytes()?)
}

/// Nesting depth accepted by [`skip`]
const SKIP_DEPTH: u8 = 8;

/// Skip one CBOR element or `Type::Break`.
/// `Decoder::skip` is 2.5 KB larger.
#[inline(never)]
pub fn skip(d: &mut Decoder<'_>) -> Result<(), Fault> {
    let mut pos = d.position();
    skip_item(d.input(), &mut pos, SKIP_DEPTH)?;
    d.set_position(pos);
    Ok(())
}

/// Advance `pos` past one element of `input`, returning `true` for a break
#[inline(never)]
fn skip_item(input: &[u8], pos: &mut usize, depth: u8) -> Result<bool, Fault> {
    let mut next = || -> Result<u8, Fault> {
        let byte = *input.get(*pos).ok_or(Fault::EndOfInput)?;
        *pos += 1;
        Ok(byte)
    };
    let head = next()?;
    let major = head >> 5;
    // Argument of the head, `None` for an indefinite length or a break
    let arg = match head & 0x1F {
        info @ 0..=23 => Some(u64::from(info)),
        info @ 24..=27 => {
            let mut arg = 0;
            for _ in 0..1u8 << (info - 24) {
                arg = arg << 8 | u64::from(next()?);
            }
            Some(arg)
        }
        31 if matches!(major, 2..=5 | 7) => None,
        _ => return Err(Fault::Invalid),
    };
    let mut items = match (major, arg) {
        (0 | 1, _) | (7, Some(_)) => return Ok(false),
        (7, None) => return Ok(true),
        (2 | 3, Some(len)) => {
            let rest = input.len() - *pos;
            *pos += usize::try_from(len)
                .ok()
                .filter(|len| *len <= rest)
                .ok_or(Fault::EndOfInput)?;
            return Ok(false);
        }
        (5, Some(pairs)) => Some(pairs.saturating_mul(2)),
        (6, _) => Some(1),
        (_, items) => items,
    };
    let depth = depth.checked_sub(1).ok_or(Fault::Invalid)?;
    while items != Some(0) {
        if skip_item(input, pos, depth)? {
            return if items.is_none() {
                Ok(false)
            } else {
                Err(Fault::Invalid)
            };
        }
        if let Some(items) = &mut items {
            *items -= 1;
        }
    }
    Ok(false)
}

/// Type of the next CBOR element
#[inline(never)]
pub fn datatype(d: &Decoder<'_>) -> Result<Type, Fault> {
    Ok(d.datatype()?)
}

/// Decode an unsigned CBOR integer and narrow it to `u8`
#[inline(never)]
pub fn decode_u8(d: &mut Decoder<'_>) -> Result<u8, Fault> {
    u8::try_from(decode_u64(d)?).map_err(|_| Fault::Invalid)
}

/// Decode an unsigned CBOR integer and narrow it to `u16`
#[inline(never)]
pub fn decode_u16(d: &mut Decoder<'_>) -> Result<u16, Fault> {
    u16::try_from(decode_u64(d)?).map_err(|_| Fault::Invalid)
}

/// Decode an unsigned CBOR integer and narrow it to `u32`
#[inline(never)]
pub fn decode_u32(d: &mut Decoder<'_>) -> Result<u32, Fault> {
    u32::try_from(decode_u64(d)?).map_err(|_| Fault::Invalid)
}

/// Decode a signed CBOR integer and narrow it to `i8`
#[inline(never)]
pub fn decode_i8(d: &mut Decoder<'_>) -> Result<i8, Fault> {
    i8::try_from(decode_i64(d)?).map_err(|_| Fault::Invalid)
}

/// Decode a signed CBOR integer and narrow it to `i16`
#[inline(never)]
pub fn decode_i16(d: &mut Decoder<'_>) -> Result<i16, Fault> {
    i16::try_from(decode_i64(d)?).map_err(|_| Fault::Invalid)
}

/// Decode a signed CBOR integer and narrow it to `i32`
#[inline(never)]
pub fn decode_i32(d: &mut Decoder<'_>) -> Result<i32, Fault> {
    i32::try_from(decode_i64(d)?).map_err(|_| Fault::Invalid)
}

/// Decode a CBOR byte string of exact length into `dst`
#[inline(never)]
pub fn decode_bytes_into(d: &mut Decoder<'_>, dst: &mut [u8]) -> Result<(), Fault> {
    let slice = decode_bytes(d)?;
    if slice.len() != dst.len() {
        return Err(Fault::Invalid);
    }
    dst.copy_from_slice(slice);
    Ok(())
}

/// Decode a CBOR array of `u8` values of exact length into `dst`
#[inline(never)]
pub fn decode_u8_array_into(d: &mut Decoder<'_>, dst: &mut [u8]) -> Result<(), Fault> {
    let mut inner = Array::open(d)?;
    for slot in dst.iter_mut() {
        *slot = inner.req_u8()?;
    }
    if inner.next_field()? {
        return Err(Fault::Invalid);
    }
    Ok(())
}

/// Decode a CBOR array of three `i16` values
#[inline(never)]
pub fn decode_i16x3(d: &mut Decoder<'_>) -> Result<[i16; 3], Fault> {
    let mut inner = Array::open(d)?;
    let out = [inner.req_i16()?, inner.req_i16()?, inner.req_i16()?];
    if inner.next_field()? {
        return Err(Fault::Invalid);
    }
    Ok(out)
}

/// Open a definite or indefinite `[variant_index, payload]` enum wrapper and return the variant index with the
/// wrapper positioned at the payload, which [`Array::finish`] closes after the payload is decoded.
#[inline(never)]
pub fn open_enum<'b, 'd>(d: &'d mut Decoder<'b>) -> Result<(i64, Array<'b, 'd>), Fault> {
    let mut wrapper = Array::open(d)?;
    wrapper.req_present()?;
    let tag = decode_i64(wrapper.d)?;
    wrapper.req_present()?;
    Ok((tag, wrapper))
}

/// Decode a single-field enum variant payload (`[value, ...]`) and skip any trailing fields
pub fn single<'b, 'd, T>(d: &'d mut Decoder<'b>, read: fn(&mut Array<'b, 'd>) -> Result<T, Fault>) -> Result<T, Fault> {
    let mut arr = Array::open(d)?;
    let value = read(&mut arr)?;
    arr.finish()?;
    Ok(value)
}

/// Decode a definite or indefinite CBOR array into a `Vec` without pre-sizing from the wire length
pub fn decode_vec<'b, T>(d: &mut Decoder<'b>, item: fn(&mut Decoder<'b>) -> Result<T, Fault>) -> Result<Vec<T>, Fault> {
    let mut arr = Array::open(d)?;
    let mut out = Vec::new();
    while arr.next_field()? {
        out.push(item(arr.decoder())?);
    }
    Ok(out)
}

/// Sequential reader over a definite or indefinite CBOR array representing a struct or enum variant
pub struct Array<'b, 'd> {
    d: &'d mut Decoder<'b>,
    /// Remaining items for a definite array, or `None` for an indefinite array until `Type::Break`
    rem: Option<u64>,
}

impl<'b, 'd> Array<'b, 'd> {
    /// Open a definite or indefinite CBOR array from `d`
    #[inline(never)]
    pub fn open(d: &'d mut Decoder<'b>) -> Result<Array<'b, 'd>, Fault> {
        let rem = d.array()?;
        Ok(Array { d, rem })
    }

    /// Expose the underlying decoder for a nested field after [`Array::next_field`] returned `true`
    pub fn decoder(&mut self) -> &mut Decoder<'b> {
        self.d
    }

    /// Advance to the next element, returning `false` at the end of the array.
    /// For an indefinite array, this consumes the closing `Type::Break` once and latches at the end.
    #[inline(never)]
    pub fn next_field(&mut self) -> Result<bool, Fault> {
        match &mut self.rem {
            Some(0) => Ok(false),
            Some(n) => {
                *n -= 1;
                Ok(true)
            }
            None => {
                if datatype(self.d)? == Type::Break {
                    skip(self.d)?;
                    self.rem = Some(0);
                    Ok(false)
                } else {
                    Ok(true)
                }
            }
        }
    }

    /// Advance to the next element, returning `false` if the array ended or the element is `null`
    #[inline(never)]
    pub fn next_non_null(&mut self) -> Result<bool, Fault> {
        if !self.next_field()? {
            return Ok(false);
        }
        if datatype(self.d)? == Type::Null {
            skip(self.d)?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Require that another element is present in the array
    #[inline(never)]
    pub fn req_present(&mut self) -> Result<(), Fault> {
        if self.next_field()? {
            Ok(())
        } else {
            Err(Fault::Invalid)
        }
    }

    /// Skip the element at a retired field index, if present
    #[inline(never)]
    pub fn skip_field(&mut self) -> Result<(), Fault> {
        if self.next_field()? {
            skip(self.d)?;
        }
        Ok(())
    }

    /// Skip any unread trailing elements and consume the closing `Type::Break` if indefinite
    #[inline(never)]
    pub fn finish(mut self) -> Result<(), Fault> {
        while self.next_field()? {
            skip(self.d)?;
        }
        Ok(())
    }

    /// Decode an optional `index_only` enum index
    #[inline(never)]
    pub fn opt_index(&mut self) -> Result<Option<i64>, Fault> {
        if !self.next_non_null()? {
            return Ok(None);
        }
        decode_i64(self.d).map(Some)
    }

    /// Decode a required `bool` field
    #[inline(never)]
    pub fn req_bool(&mut self) -> Result<bool, Fault> {
        self.req_present()?;
        decode_bool(self.d)
    }

    /// Decode a required `u8` field
    #[inline(never)]
    pub fn req_u8(&mut self) -> Result<u8, Fault> {
        self.req_present()?;
        decode_u8(self.d)
    }

    /// Decode a required `u16` field
    #[inline(never)]
    pub fn req_u16(&mut self) -> Result<u16, Fault> {
        self.req_present()?;
        decode_u16(self.d)
    }

    /// Decode a required `u32` field
    #[inline(never)]
    pub fn req_u32(&mut self) -> Result<u32, Fault> {
        self.req_present()?;
        decode_u32(self.d)
    }

    /// Decode a required `u64` field
    #[inline(never)]
    pub fn req_u64(&mut self) -> Result<u64, Fault> {
        self.req_present()?;
        decode_u64(self.d)
    }

    /// Decode a required `i8` field
    #[inline(never)]
    pub fn req_i8(&mut self) -> Result<i8, Fault> {
        self.req_present()?;
        decode_i8(self.d)
    }

    /// Decode a required `i16` field
    #[inline(never)]
    pub fn req_i16(&mut self) -> Result<i16, Fault> {
        self.req_present()?;
        decode_i16(self.d)
    }

    /// Decode a required `i32` field
    #[inline(never)]
    pub fn req_i32(&mut self) -> Result<i32, Fault> {
        self.req_present()?;
        decode_i32(self.d)
    }

    /// Decode a required CBOR byte string into an owned `Vec<u8>`
    #[inline(never)]
    pub fn req_bytes_vec(&mut self) -> Result<Vec<u8>, Fault> {
        self.req_present()?;
        Ok(decode_bytes(self.d)?.to_vec())
    }

    /// Decode a required fixed-length CBOR byte string into `dst`
    #[inline(never)]
    pub fn req_bytes_into(&mut self, dst: &mut [u8]) -> Result<(), Fault> {
        self.req_present()?;
        decode_bytes_into(self.d, dst)
    }

    /// Decode an optional `bool` field
    #[inline(never)]
    pub fn opt_bool(&mut self) -> Result<Option<bool>, Fault> {
        if !self.next_non_null()? {
            return Ok(None);
        }
        decode_bool(self.d).map(Some)
    }

    /// Decode an optional `u8` field
    #[inline(never)]
    pub fn opt_u8(&mut self) -> Result<Option<u8>, Fault> {
        if !self.next_non_null()? {
            return Ok(None);
        }
        decode_u8(self.d).map(Some)
    }

    /// Decode an optional `u16` field
    #[inline(never)]
    pub fn opt_u16(&mut self) -> Result<Option<u16>, Fault> {
        if !self.next_non_null()? {
            return Ok(None);
        }
        decode_u16(self.d).map(Some)
    }

    /// Decode an optional `u32` field
    #[inline(never)]
    pub fn opt_u32(&mut self) -> Result<Option<u32>, Fault> {
        if !self.next_non_null()? {
            return Ok(None);
        }
        decode_u32(self.d).map(Some)
    }

    /// Decode an optional `u64` field
    #[inline(never)]
    pub fn opt_u64(&mut self) -> Result<Option<u64>, Fault> {
        if !self.next_non_null()? {
            return Ok(None);
        }
        decode_u64(self.d).map(Some)
    }

    /// Decode an optional `i8` field
    #[inline(never)]
    pub fn opt_i8(&mut self) -> Result<Option<i8>, Fault> {
        if !self.next_non_null()? {
            return Ok(None);
        }
        decode_i8(self.d).map(Some)
    }

    /// Decode an optional `i16` field
    #[inline(never)]
    pub fn opt_i16(&mut self) -> Result<Option<i16>, Fault> {
        if !self.next_non_null()? {
            return Ok(None);
        }
        decode_i16(self.d).map(Some)
    }

    /// Decode an optional `i32` field
    #[inline(never)]
    pub fn opt_i32(&mut self) -> Result<Option<i32>, Fault> {
        if !self.next_non_null()? {
            return Ok(None);
        }
        decode_i32(self.d).map(Some)
    }

    /// Decode an optional CBOR byte string into an owned `Vec<u8>`
    #[inline(never)]
    pub fn opt_bytes_vec(&mut self) -> Result<Option<Vec<u8>>, Fault> {
        if !self.next_non_null()? {
            return Ok(None);
        }
        Ok(Some(decode_bytes(self.d)?.to_vec()))
    }

    /// Decode an optional fixed-length CBOR byte string into `dst`, returning whether it was present
    #[inline(never)]
    pub fn opt_bytes_into(&mut self, dst: &mut [u8]) -> Result<bool, Fault> {
        if !self.next_non_null()? {
            return Ok(false);
        }
        decode_bytes_into(self.d, dst)?;
        Ok(true)
    }
}

/// Record field type read from one CBOR element, implemented by `derive(RecordDecode)` for record types.
/// A required field fails on an absent element, and an optional field reads an absent or `null` element as `None`.
pub trait Field: Sized {
    /// Decode the element at the cursor of `d`
    fn decode_field(d: &mut Decoder<'_>) -> Result<Self, Fault>;

    /// Decode the next element of `a` as a required field
    #[inline]
    fn req(a: &mut Array<'_, '_>) -> Result<Self, Fault> {
        a.req_present()?;
        Self::decode_field(a.decoder())
    }

    /// Decode the next element of `a` as an optional field
    #[inline]
    fn opt(a: &mut Array<'_, '_>) -> Result<Option<Self>, Fault> {
        if !a.next_non_null()? {
            return Ok(None);
        }
        Self::decode_field(a.decoder()).map(Some)
    }
}

/// Implement `Field` for a primitive through its out-of-line decoder and `Array` methods
macro_rules! primitive_field {
    ($ty:ty, $decode:expr, $req:ident, $opt:ident) => {
        impl Field for $ty {
            #[inline]
            fn decode_field(d: &mut Decoder<'_>) -> Result<Self, Fault> {
                $decode(d)
            }

            #[inline]
            fn req(a: &mut Array<'_, '_>) -> Result<Self, Fault> {
                a.$req()
            }

            #[inline]
            fn opt(a: &mut Array<'_, '_>) -> Result<Option<Self>, Fault> {
                a.$opt()
            }
        }
    };
}

primitive_field!(bool, decode_bool, req_bool, opt_bool);
primitive_field!(u8, decode_u8, req_u8, opt_u8);
primitive_field!(u16, decode_u16, req_u16, opt_u16);
primitive_field!(u32, decode_u32, req_u32, opt_u32);
primitive_field!(u64, decode_u64, req_u64, opt_u64);
primitive_field!(i8, decode_i8, req_i8, opt_i8);
primitive_field!(i16, decode_i16, req_i16, opt_i16);
primitive_field!(i32, decode_i32, req_i32, opt_i32);

/// CBOR array of exactly `N` integers
impl<const N: usize> Field for [u8; N] {
    #[inline]
    fn decode_field(d: &mut Decoder<'_>) -> Result<Self, Fault> {
        let mut out = [0u8; N];
        decode_u8_array_into(d, &mut out)?;
        Ok(out)
    }
}

/// CBOR array of exactly three integers
impl Field for [i16; 3] {
    #[inline]
    fn decode_field(d: &mut Decoder<'_>) -> Result<Self, Fault> {
        decode_i16x3(d)
    }
}

/// Definite or indefinite CBOR array of any length
impl<T: Field> Field for Vec<T> {
    #[inline]
    fn decode_field(d: &mut Decoder<'_>) -> Result<Self, Fault> {
        decode_vec(d, T::decode_field)
    }
}

/// Record field type read from a CBOR byte string, for fields with `with = "minicbor::bytes"`
pub trait Bytes: Sized {
    /// Decode the next element of `a` as a required byte string
    fn req(a: &mut Array<'_, '_>) -> Result<Self, Fault>;

    /// Decode the next element of `a` as an optional byte string
    fn opt(a: &mut Array<'_, '_>) -> Result<Option<Self>, Fault>;
}

/// Byte string of any length
impl Bytes for Vec<u8> {
    #[inline]
    fn req(a: &mut Array<'_, '_>) -> Result<Self, Fault> {
        a.req_bytes_vec()
    }

    #[inline]
    fn opt(a: &mut Array<'_, '_>) -> Result<Option<Self>, Fault> {
        a.opt_bytes_vec()
    }
}

/// Byte string of exactly `N` bytes
impl<const N: usize> Bytes for [u8; N] {
    #[inline]
    fn req(a: &mut Array<'_, '_>) -> Result<Self, Fault> {
        let mut out = [0u8; N];
        a.req_bytes_into(&mut out)?;
        Ok(out)
    }

    #[inline]
    fn opt(a: &mut Array<'_, '_>) -> Result<Option<Self>, Fault> {
        let mut out = [0u8; N];
        Ok(if a.opt_bytes_into(&mut out)? { Some(out) } else { None })
    }
}
