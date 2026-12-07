<!-- repo-header:start -->
<img src="https://github.com/writerslogic.png?size=160" alt="c2pa-text-binding logo" width="120" align="left">

<h1>c2pa-text-binding</h1>

<p><strong>C2PA soft binding and content fingerprinting for text assets</strong></p>

<br clear="left">

[![CI](https://img.shields.io/github/actions/workflow/status/writerslogic/c2pa-text-binding/ci.yml?style=flat-square&labelColor=20232a&branch=main&label=CI)](https://github.com/writerslogic/c2pa-text-binding/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/writerslogic/c2pa-text-binding?style=flat-square&labelColor=20232a&label=OpenSSF)](https://securityscorecards.dev/viewer/?uri=github.com/writerslogic/c2pa-text-binding) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14415/badge)](https://www.bestpractices.dev/projects/14415) [![License](https://img.shields.io/github/license/writerslogic/c2pa-text-binding?style=flat-square&labelColor=20232a&color=007ec6&label=license)](https://github.com/writerslogic/c2pa-text-binding/blob/main/LICENSE-APACHE) [![Code of Conduct](https://img.shields.io/badge/code%20of%20conduct-Contributor%20Covenant%202.1-6a4c93?style=flat-square&labelColor=20232a)](https://github.com/writerslogic/c2pa-text-binding/blob/main/CODE_OF_CONDUCT.md) [![C2PA](https://img.shields.io/badge/standard-C2PA%20related-6a4c93?style=flat-square&labelColor=20232a)](https://c2pa.org/) [![GitHub Sponsors](https://img.shields.io/badge/GitHub%20Sponsors-Sponsor-EA4AAA?style=flat-square&labelColor=20232a)](https://github.com/sponsors/dcondrey) <a href="https://crates.io/crates/c2pa-text-binding"><img src="https://img.shields.io/crates/v/c2pa-text-binding.svg?style=flat-square&labelColor=20232a&color=007ec6" alt="crates.io"></a> <a href="https://docs.rs/c2pa-text-binding"><img src="https://img.shields.io/docsrs/c2pa-text-binding?style=flat-square&labelColor=20232a&color=007ec6" alt="docs.rs"></a>
[![C2PA 2.5 | Compliant](https://img.shields.io/badge/C2PA_2.5-Compliant-2ea44f?style=flat-square)](https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html)
<!-- repo-header:end -->

## Overview

A concrete family of text soft-binding algorithms compatible with the [C2PA 2.5 Soft Binding assertion](https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html#soft_binding_assertion) framework, each registered in the [C2PA soft binding algorithm list](https://github.com/c2pa-org/softbinding-algorithm-list). A soft binding derives a content-keyed value that survives reformatting, re-encoding, excerpting, and light editing, so a manifest is recoverable when the hard binding — a byte-exact hash — has been broken.

| Module | Registered `alg` identifier | Kind |
|---|---|---|
| `simhash` | `com.writerslogic.text-fingerprint.1` | surface fingerprint |
| `stego` | `com.writerslogic.zwc-watermark.2` | zero-width watermark |
| `structure` | `com.writerslogic.text-structure.1` | structural fingerprint |
| `minhash` | `com.writerslogic.text-minhash.1` | excerpt/quotation fingerprint |

The `alg` string is what a `c2pa.soft-binding` assertion carries and what a
recovery service matches on; it is the identifier that matters.

This crate is the **perceptual/watermark recovery layer**. It is distinct from the Variation-Selector transport used elsewhere in WritersProof, which is a *hard* binding (a `c2pa.hash.data` over normalized text) and is not soft binding. Registration in the algorithm list is **not** C2PA conformance certification.

## Quick Start

```toml
[dependencies]
c2pa-text-binding = "0.3"
```

The same crate is published for JavaScript/WebAssembly and Python, built from this source:

```bash
npm install c2pa-text-binding   # wasm-bindgen build
pip install c2pa-text-binding   # PyO3 abi3 wheel, CPython 3.9+
```

### Emit and sign a `c2pa.soft-binding` assertion

`soft_binding` builds the normative CBOR assertion (it round-trips through the
`c2pa-rs` reader — see `tests/c2pa_roundtrip.rs`); `manifest` signs it as a
COSE_Sign1 / EdDSA envelope.

```rust
use c2pa_text_binding::{simhash::Fingerprint, soft_binding, sign_cose, SOFT_BINDING_LABEL};

let text = "…the document being bound…";
let secret_key = [7u8; 32];                   // caller-supplied Ed25519 secret
let assertion = soft_binding::from_fingerprint(&Fingerprint::compute(text))?;
let cbor = assertion.to_cbor()?;              // store under SOFT_BINDING_LABEL
let signed = sign_cose(&cbor, &secret_key)?;  // detached-key COSE_Sign1
# Ok::<(), c2pa_text_binding::Error>(())
```

When a manifest carries more than one soft-binding assertion, use
`assertion_label(0)` for `c2pa.soft-binding`, then `assertion_label(1)`,
`assertion_label(2)`, and so on for the required `__1`, `__2` suffixes.

For an inserted watermark, the manifest's actions assertion should record
`c2pa.watermarked.bound`. Its `parameters.relatedAssertions` array should
contain a hashed JUMBF URI resolving to the corresponding soft-binding
assertion in the same manifest. The crate exposes this action identifier as
`WATERMARKED_BOUND_ACTION`; assembling the actions assertion and hashed URI
remains the manifest builder's responsibility.

### Recover and classify a candidate

The verify path recomputes the fingerprint from the current text, compares it to
the stored value at the algorithm's registered threshold, and returns a
confidence tier. BOUND requires a *durable* fingerprint match (41/44, measured
zero false matches) plus the anti-transfer cross-check; a structural (43) match
or a watermark hit alone caps at LIKELY. Tier thresholds are grounded in
[`ROBUSTNESS.md`](ROBUSTNESS.md).

```rust
use c2pa_text_binding::{simhash::Fingerprint, soft_binding::{self, SoftBinding}, verify, Confidence};

let text = "…the document being bound…";
let cbor = soft_binding::from_fingerprint(&Fingerprint::compute(text))?.to_cbor()?;

let candidate = SoftBinding::from_cbor(&cbor)?;
let tier = verify(text, &candidate, /*watermark_verified=*/ false, /*crosscheck_ok=*/ true);
assert_eq!(tier, Confidence::Bound);
# Ok::<(), c2pa_text_binding::Error>(())
```

### Soft binding assertion and algorithm list

These algorithms are registered in the [C2PA soft binding algorithm list](https://github.com/c2pa-org/softbinding-algorithm-list). This crate produces and reads the `c2pa.soft-binding` assertion ([C2PA 2.5 soft binding assertion](https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html#soft_binding_assertion), schema in the [CDDL annex](https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html#cddl_annex_soft_binding)) that references them. It does not implement the Soft Binding Resolution API client; looking a manifest up from a value is left to the caller.

#### Block value encoding

`soft-binding.cddl` (2.5) types each block's `value` as `bstr`, and `SoftBinding::to_cbor` emits a CBOR byte string. `Block::value` holds the lowercase hex of those bytes in memory. Earlier releases of this crate emitted the hex as a CBOR text string for the `c2pa-rs` 0.89 reader, which typed `value` as text; `c2pa-rs` has since moved to bytes, and the text form is not conformant. `SoftBinding::from_cbor` accepts both forms. `SoftBinding::to_cbor_legacy_text` emits the old text form for readers that still require it.

Text selector `start` and `end` offsets are 64-bit (`i64`), as the CDDL types them `int`.

## Transport Survivability Research

The soft-binding layer above exists because *hard* bindings are fragile in text pipelines. [`TRANSPORT.md`](TRANSPORT.md) is a reproducible benchmark quantifying that fragility, comparing every invisible-text carrier — A.8 variation selectors (v1 and a proposed v2), the zero-width Reed-Solomon watermark, Unicode Tag smuggling, naive zero-width binary — against the fingerprint recovery layer, across deterministic probes and real transports (HTML sanitizers, Office, email, Markdown, `pandoc`, macOS RTF).

Key results, all reproducible with `cargo run --release --example transport_survivability` and `harness/tier1.py`:

- **Carrier survival is not provenance survival.** Email, Markdown, and `pandoc` round trips leave the invisible carrier intact but reflow the visible text, breaking the A.8 hard binding. Only the reflow-tolerant fingerprint survives.
- **A.8 needs a checksum, not just a length.** Property testing shows the v1 length field is self-corruptible — a single dropped length byte yields a wrong payload. Only an integrity field (this crate's HMAC watermark, or a v2 checksum) fails safe.
- **Error correction is decisive.** The Reed-Solomon watermark tolerates ~30–40% code-point loss where every un-coded carrier fails by 20%.
- **Sanitizers preserve invisible payloads.** Ten of thirteen real pipelines — including `bleach` and `nh3` — pass the payload through untouched; a security-relevant result.

**Interoperability.** This crate's A.8 codec is byte-identical to Encypher's [`c2pa-text`](https://pypi.org/project/c2pa-text/) reference library in both directions (`tests/interop.rs`, `harness/interop.py`), so the comparison is against the real deployed format, not a stand-in.

Runs are reproducible via a pinned venv (`harness/requirements.txt`) or the [`Dockerfile`](Dockerfile), which stamps tool and library versions with every result.

## Related Crates

Part of a family of single-purpose crates, one per C2PA embedding method. Each
is standalone and independently versioned.

| Crate | Description |
|---|---|
| [c2pa-structured-text](https://crates.io/crates/c2pa-structured-text) | Structured text: ASCII-armoured manifest in a comment or front matter |
| [c2pa-unstructured-text](https://crates.io/crates/c2pa-unstructured-text) | Unstructured text: invisible Unicode variation-selector run |
| [c2pa-html](https://crates.io/crates/c2pa-html) | HTML: `script` and `link` elements in the document head |
| [c2pa-http](https://crates.io/crates/c2pa-http) | HTTP: the `c2pa-manifest` `Link` header, with a Tower middleware |
| [c2pa-vtt](https://crates.io/crates/c2pa-vtt) | WebVTT caption and subtitle embedding |
| [c2pa-zip](https://crates.io/crates/c2pa-zip) | ZIP-based documents: EPUB, DOCX, ODT, OXPS |
| [c2pa-warc](https://crates.io/crates/c2pa-warc) | WARC web archive embedding (ISO 28500) |
| [c2pa-fonts](https://crates.io/crates/c2pa-fonts) | OpenType/TrueType (SFNT) font embedding |
| [c2pa-ml](https://crates.io/crates/c2pa-ml) | ML model containers: GGUF, SafeTensors, ONNX |
| [c2pa](https://crates.io/crates/c2pa) | Official C2PA SDK |

## Security

Found a vulnerability? Please report it privately — see [SECURITY.md](./SECURITY.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.

Built by [WritersLogic](https://writerslogic.com)
