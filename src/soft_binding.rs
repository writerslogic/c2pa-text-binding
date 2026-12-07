// SPDX-License-Identifier: MIT OR Apache-2.0

//! The `c2pa.soft-binding` assertion emitted for each algorithm in this family.
//!
//! This builds the normative `soft-binding-map` from the C2PA specification
//! 2.5 (`soft-binding.cddl`) as deterministic CBOR.
//!
//! Per the CDDL a block's `value` is a CBOR byte string (`bstr`) in the
//! algorithm's own format. [`SoftBinding::to_cbor`] therefore emits each value
//! as a byte string. In memory, [`Block::value`] keeps the lowercase hex of
//! those bytes, the same hex the registry descriptions record.
//!
//! Compatibility: `c2pa-rs` releases up to the 0.89 line typed `value` as a text
//! string, and the newer `serde_bytes` typing only tolerates text by reading it
//! as ASCII bytes. [`SoftBinding::from_cbor`] accepts both the byte string and the
//! legacy hex text string. [`SoftBinding::to_cbor_legacy_text`] is an explicit
//! opt-in that emits the legacy text form for readers that still require it; it
//! is not conformant to `soft-binding.cddl`.
//!
//! Window scopes for the surface fingerprint are carried as textual character
//! ranges (`regions-of-interest.cddl` `text-selector-map`, CBOR `int`); the
//! offsets are into the algorithm's normalized character stream, which is where
//! the fingerprint is computed.
//!
//! Emitting an assertion is not signing it: [`to_cbor`] returns the assertion
//! bytes, which the caller signs with [`crate::manifest::sign_cose`]. Presence
//! in the C2PA soft-binding algorithm list is not conformance certification.

use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::minhash::MinHash;
use crate::simhash::{Fingerprint, Hash256};

/// The C2PA assertion label a soft-binding payload is stored under.
pub const SOFT_BINDING_LABEL: &str = "c2pa.soft-binding";
/// Action identifier used when a watermark has been successfully bound to a
/// manifest.
pub const WATERMARKED_BOUND_ACTION: &str = "c2pa.watermarked.bound";

/// Return the collision-safe assertion label for a zero-based occurrence.
/// The first assertion uses the base label; subsequent assertions use the C2PA
/// `__1`, `__2`, … suffix convention.
pub fn assertion_label(index: usize) -> String {
    if index == 0 {
        SOFT_BINDING_LABEL.to_string()
    } else {
        format!("{SOFT_BINDING_LABEL}__{index}")
    }
}

/// Registered algorithm identifier for `text-fingerprint.1` (list id 41).
pub const ALG_FINGERPRINT: &str = "com.writerslogic.text-fingerprint.1";
/// Registered algorithm identifier for `zwc-watermark.2` (list id 42).
pub const ALG_WATERMARK: &str = "com.writerslogic.zwc-watermark.2";
/// Registered algorithm identifier for `text-structure.1` (list id 43).
pub const ALG_STRUCTURE: &str = "com.writerslogic.text-structure.1";
/// Registered algorithm identifier for `text-minhash.1` (list id 44).
pub const ALG_MINHASH: &str = "com.writerslogic.text-minhash.1";

/// A `soft-binding-map`: one or more soft bindings over the asset's content.
///
/// Field layout and names match the C2PA CDDL and the `c2pa-rs` reader. `pad`
/// is always emitted (an empty byte string) as the reference writer does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftBinding {
    /// The registered soft-binding algorithm identifier.
    pub alg: String,
    /// One block per scoped soft-binding value.
    pub blocks: Vec<Block>,
    /// A human-readable description of what this binding covers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Zero-filled padding; kept empty. Present to match the reference writer.
    #[serde(with = "serde_bytes")]
    pub pad: Vec<u8>,
}

/// Serde adapter: hex in memory, CBOR byte string on the wire; reads either a
/// byte string or a legacy text string.
mod value_codec {
    use serde::{de, ser, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(hex_value: &str, ser: S) -> Result<S::Ok, S::Error> {
        let bytes = hex::decode(hex_value)
            .map_err(|e| ser::Error::custom(format!("soft-binding value is not hex: {e}")))?;
        ser.serialize_bytes(&bytes)
    }

    struct Visitor;

    impl de::Visitor<'_> for Visitor {
        type Value = String;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("a byte string (or legacy hex text string)")
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<String, E> {
            Ok(hex::encode(v))
        }

        fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<String, E> {
            Ok(hex::encode(v))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
            Ok(v.to_string())
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<String, D::Error> {
        de.deserialize_any(Visitor)
    }
}

/// A single `soft-binding-block-map`: a scope plus the value over that scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// Where in the content this value applies.
    pub scope: Scope,
    /// Lowercase hex of the algorithm-specific value bytes over this block of
    /// content. On the wire this is a CBOR byte string; serialization fails if
    /// the string is not valid hex.
    #[serde(with = "value_codec")]
    pub value: String,
}

/// A `soft-binding-scope-map`. Only the textual `region` is used by this family;
/// an empty scope means the whole asset.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    /// A region of interest bounding this block (textual character range).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<RegionOfInterest>,
}

/// A minimal region of interest carrying one or more `Range`s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionOfInterest {
    /// The ranges making up this region.
    pub region: Vec<Range>,
}

/// A single range. Only the textual variant is produced here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    /// Range discriminator; always [`RangeType::Textual`] here.
    #[serde(rename = "type")]
    pub range_type: RangeType,
    /// The textual selection for a `Textual` range.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<Text>,
}

/// The C2PA `RangeType` discriminator (camelCase on the wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RangeType {
    /// A textual character-offset range.
    Textual,
}

/// A textual range: one or more character-offset selectors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Text {
    /// The selected sub-ranges.
    pub selectors: Vec<TextSelectorRange>,
}

/// One `[start, end)` character range over the normalized stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextSelectorRange {
    /// The selector giving the start and end character offsets.
    pub selector: TextSelector,
    /// Optional second selector bounding a range across fragments. It is not
    /// needed for plain text but is part of the C2PA wire type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<TextSelector>,
}

/// A character-offset selector. `fragment` is required by the C2PA type; for
/// plain text there is no sub-resource, so it is empty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextSelector {
    /// Sub-resource fragment identifier; empty for plain text.
    pub fragment: String,
    /// Start character offset into the normalized stream.
    pub start: Option<i64>,
    /// End character offset (exclusive) into the normalized stream.
    pub end: Option<i64>,
}

impl SoftBinding {
    /// A whole-asset soft binding: one block with an empty scope.
    pub fn whole(alg: &str, value_hex: String) -> Self {
        SoftBinding {
            alg: alg.to_string(),
            blocks: vec![Block {
                scope: Scope::default(),
                value: value_hex,
            }],
            name: None,
            pad: Vec::new(),
        }
    }

    /// Push a block scoped to the character range `[start, start+len)` of the
    /// normalized stream. Used to record the surface fingerprint's windows.
    pub fn push_window(
        &mut self,
        start: usize,
        len: usize,
        value_hex: String,
    ) -> Result<(), Error> {
        let end = start.checked_add(len).ok_or_else(|| {
            Error::InvalidInput("soft-binding window range overflows usize".into())
        })?;
        let s = i64::try_from(start).map_err(|_| {
            Error::InvalidInput(format!("soft-binding window start {start} exceeds i64"))
        })?;
        let e = i64::try_from(end).map_err(|_| {
            Error::InvalidInput(format!("soft-binding window end {end} exceeds i64"))
        })?;
        self.blocks.push(Block {
            scope: Scope {
                region: Some(RegionOfInterest {
                    region: vec![Range {
                        range_type: RangeType::Textual,
                        text: Some(Text {
                            selectors: vec![TextSelectorRange {
                                selector: TextSelector {
                                    fragment: String::new(),
                                    start: Some(s),
                                    end: Some(e),
                                },
                                end: None,
                            }],
                        }),
                    }],
                }),
            },
            value: value_hex,
        });
        Ok(())
    }

    /// Serialize to deterministic CBOR (the assertion payload to be signed), with
    /// each block `value` as a CBOR byte string as `soft-binding.cddl` requires.
    pub fn to_cbor(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out)
            .map_err(|e| Error::GenerationFailed(format!("soft-binding CBOR encode: {e}")))?;
        Ok(out)
    }

    /// Serialize with each block `value` as a hex text string, the form older
    /// `c2pa-rs` readers require. Not conformant to `soft-binding.cddl`, which
    /// types `value` as `bstr`; use only for such readers.
    pub fn to_cbor_legacy_text(&self) -> Result<Vec<u8>, Error> {
        #[derive(Serialize)]
        struct LegacyBlock<'a> {
            scope: &'a Scope,
            value: &'a str,
        }
        #[derive(Serialize)]
        struct Legacy<'a> {
            alg: &'a str,
            blocks: Vec<LegacyBlock<'a>>,
            #[serde(skip_serializing_if = "Option::is_none")]
            name: &'a Option<String>,
            #[serde(with = "serde_bytes")]
            pad: &'a [u8],
        }
        let legacy = Legacy {
            alg: &self.alg,
            blocks: self
                .blocks
                .iter()
                .map(|b| LegacyBlock {
                    scope: &b.scope,
                    value: &b.value,
                })
                .collect(),
            name: &self.name,
            pad: &self.pad,
        };
        let mut out = Vec::new();
        ciborium::into_writer(&legacy, &mut out)
            .map_err(|e| Error::GenerationFailed(format!("soft-binding CBOR encode: {e}")))?;
        Ok(out)
    }

    /// Parse a soft-binding assertion back from CBOR (for verifiers and tests).
    /// A block `value` may be a byte string (specified) or a hex text string
    /// (legacy); either is exposed as hex in [`Block::value`].
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
        let decoded: Self = ciborium::from_reader(bytes)
            .map_err(|e| Error::InvalidInput(format!("soft-binding CBOR decode: {e}")))?;
        if decoded.alg.trim().is_empty() {
            return Err(Error::InvalidInput(
                "soft-binding assertion has an empty alg".into(),
            ));
        }
        if decoded.blocks.is_empty() {
            return Err(Error::InvalidInput(
                "soft-binding assertion must contain at least one block".into(),
            ));
        }
        Ok(decoded)
    }
}

/// Build the `text-fingerprint.1` (list id 41) soft binding: the whole-document
/// SimHash plus one scoped block per overlapping window.
pub fn from_fingerprint(fp: &Fingerprint) -> Result<SoftBinding, Error> {
    let mut sb = SoftBinding::whole(ALG_FINGERPRINT, fp.whole.to_hex());
    for w in &fp.windows {
        sb.push_window(w.start, w.len, w.hash.to_hex())?;
    }
    Ok(sb)
}

/// Build the `text-structure.1` (list id 43) soft binding: the whole-document
/// structural SimHash.
pub fn from_structure(hash: &Hash256) -> SoftBinding {
    SoftBinding::whole(ALG_STRUCTURE, hash.to_hex())
}

/// Build the `text-minhash.1` (list id 44) soft binding. The value is the 128
/// signature values as big-endian `u64` bytes, hex-encoded — a deterministic,
/// verifier-reproducible serialization of the recorded signature.
pub fn from_minhash(mh: &MinHash) -> SoftBinding {
    let mut bytes = Vec::with_capacity(mh.sig.len() * 8);
    for v in &mh.sig {
        bytes.extend_from_slice(&v.to_be_bytes());
    }
    SoftBinding::whole(ALG_MINHASH, hex::encode(bytes))
}

/// Build the `zwc-watermark.2` (list id 42) soft binding. The value is the
/// routing pointer embedded in the carrier, hex-encoded — the identifier a
/// manifest repository is keyed by.
pub fn from_watermark_pointer(pointer: &[u8]) -> SoftBinding {
    SoftBinding::whole(ALG_WATERMARK, hex::encode(pointer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_binding_roundtrips_through_cbor() {
        let sb = SoftBinding::whole(ALG_FINGERPRINT, "deadbeef".into());
        let bytes = sb.to_cbor().unwrap();
        assert_eq!(SoftBinding::from_cbor(&bytes).unwrap(), sb);
    }

    #[test]
    fn windows_carry_textual_char_ranges() {
        let mut sb = SoftBinding::whole(ALG_FINGERPRINT, "00".into());
        sb.push_window(0, 512, "11".into()).unwrap();
        sb.push_window(256, 512, "22".into()).unwrap();
        assert_eq!(sb.blocks.len(), 3);
        let win = &sb.blocks[1];
        let sel = &win.scope.region.as_ref().unwrap().region[0]
            .text
            .as_ref()
            .unwrap()
            .selectors[0]
            .selector;
        assert_eq!(sel.start, Some(0));
        assert_eq!(sel.end, Some(512));
        // Whole-asset block one has no region.
        assert!(sb.blocks[0].scope.region.is_none());
        let bytes = sb.to_cbor().unwrap();
        assert_eq!(SoftBinding::from_cbor(&bytes).unwrap(), sb);
    }

    #[test]
    fn alg_is_required_and_present() {
        let sb = SoftBinding::whole(ALG_WATERMARK, "abcd".into());
        let bytes = sb.to_cbor().unwrap();
        // The decoded map must carry a non-empty alg (CDDL: no default).
        let back = SoftBinding::from_cbor(&bytes).unwrap();
        assert_eq!(back.alg, ALG_WATERMARK);
        assert!(!back.blocks.is_empty());
    }

    #[test]
    fn assertion_labels_are_collision_safe() {
        assert_eq!(assertion_label(0), "c2pa.soft-binding");
        assert_eq!(assertion_label(1), "c2pa.soft-binding__1");
        assert_eq!(assertion_label(3), "c2pa.soft-binding__3");
    }

    #[test]
    fn decode_rejects_empty_required_collections() {
        let mut empty_alg = SoftBinding::whole("", "00".into()).to_cbor().unwrap();
        assert!(SoftBinding::from_cbor(&empty_alg).is_err());

        let empty_blocks = SoftBinding {
            alg: ALG_FINGERPRINT.into(),
            blocks: Vec::new(),
            name: None,
            pad: Vec::new(),
        };
        empty_alg = empty_blocks.to_cbor().unwrap();
        assert!(SoftBinding::from_cbor(&empty_alg).is_err());
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn window_offsets_fail_instead_of_clamping() {
        let mut sb = SoftBinding::whole(ALG_FINGERPRINT, "00".into());
        assert!(sb
            .push_window(i64::MAX as usize + 1, 1, "11".into())
            .is_err());
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn offsets_beyond_i32_round_trip() {
        // `text-selector-map` start/end are CBOR `int`, not 32-bit.
        let mut sb = SoftBinding::whole(ALG_FINGERPRINT, "00".into());
        let big = i32::MAX as usize + 1;
        sb.push_window(big, 8, "11".into()).unwrap();
        let back = SoftBinding::from_cbor(&sb.to_cbor().unwrap()).unwrap();
        assert_eq!(back, sb);
        let sel = &back.blocks[1].scope.region.as_ref().unwrap().region[0]
            .text
            .as_ref()
            .unwrap()
            .selectors[0]
            .selector;
        assert_eq!(sel.start, Some(big as i64));
    }

    fn block_value_item(cbor: &[u8]) -> ciborium::Value {
        let v: ciborium::Value = ciborium::from_reader(cbor).unwrap();
        let map = v.into_map().unwrap();
        let blocks = map
            .into_iter()
            .find(|(k, _)| k.as_text() == Some("blocks"))
            .unwrap()
            .1
            .into_array()
            .unwrap();
        let block = blocks[0].clone().into_map().unwrap();
        block
            .into_iter()
            .find(|(k, _)| k.as_text() == Some("value"))
            .unwrap()
            .1
    }

    #[test]
    fn value_is_emitted_as_a_cbor_byte_string() {
        // soft-binding.cddl (2.5): "value": bstr.
        let sb = SoftBinding::whole(ALG_FINGERPRINT, "deadbeef".into());
        let item = block_value_item(&sb.to_cbor().unwrap());
        assert_eq!(item, ciborium::Value::Bytes(vec![0xde, 0xad, 0xbe, 0xef]));
    }

    #[test]
    fn legacy_text_value_is_opt_in_and_still_readable() {
        let sb = SoftBinding::whole(ALG_FINGERPRINT, "deadbeef".into());
        let legacy = sb.to_cbor_legacy_text().unwrap();
        assert_eq!(
            block_value_item(&legacy),
            ciborium::Value::Text("deadbeef".into())
        );
        // Both wire forms decode to the same in-memory binding.
        assert_eq!(SoftBinding::from_cbor(&legacy).unwrap(), sb);
        assert_eq!(SoftBinding::from_cbor(&sb.to_cbor().unwrap()).unwrap(), sb);
    }

    #[test]
    fn non_hex_value_cannot_be_emitted_as_bytes() {
        let sb = SoftBinding::whole(ALG_FINGERPRINT, "not-hex".into());
        assert!(sb.to_cbor().is_err());
        assert!(SoftBinding::whole(ALG_FINGERPRINT, "abc".into())
            .to_cbor()
            .is_err());
    }
}
