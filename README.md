# oxideav-pdf

[![CI](https://github.com/OxideAV/oxideav-pdf/actions/workflows/ci.yml/badge.svg)](https://github.com/OxideAV/oxideav-pdf/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/oxideav-pdf.svg)](https://crates.io/crates/oxideav-pdf) [![docs.rs](https://docs.rs/oxideav-pdf/badge.svg)](https://docs.rs/oxideav-pdf) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Pure-Rust **PDF writer + reader** for the oxideav framework. The writer
emits PDF 1.4+ vector documents from
[`VectorFrame`](https://docs.rs/oxideav-core) /
[`Scene`](https://docs.rs/oxideav-scene) inputs (paths stay paths, fills
stay fills); the reader walks bytes back into a `Scene`, with optional
decryption for password- and certificate-protected files. Zero C
dependencies.

Part of the [oxideav](https://github.com/OxideAV/oxideav-workspace)
framework — a pure-Rust media stack. Implemented from ISO 32000-1:2008
and ISO 32000-2:2020 (no C codec libraries linked or wrapped, no `*-sys`
crates).

## Vector writing

The writer emits the full vector IR:

- **Paths**: `MoveTo` (`m`), `LineTo` (`l`), `CubicCurveTo` (`c`),
  `QuadCurveTo` (lifted to cubic), `ArcTo` (flattened to cubic per
  SVG 1.1 Appendix F.6.5), `Close` (`h`).
- **Fills**: `Paint::Solid` (DeviceRGB `sc`), `Paint::LinearGradient`
  (axial shading, `Pattern Type 2` + `Function Type 2`),
  `Paint::RadialGradient` (radial shading, `Function Type 3`).
- **Strokes**: width (`w`), cap (`J`), join (`j`), miter limit (`M`),
  dash pattern (`d`).
- **Transforms**: each `Group::transform` emits one `cm` operator.
- **Groups**: `q … Q` save/restore brackets; group opacity becomes an
  `ExtGState` resource referenced via `/GSx gs`.
- **Clip paths** (`W n` / `W* n`) and **fill rules** (`NonZero` /
  `EvenOdd`).
- **Embedded raster**: an `ImageRef` whose `VideoFrame` is RGBA8 lands
  as a FlateDecode `Image` XObject painted with `Do`.

```rust,ignore
let pdf = oxideav_pdf::write_pdf(&vector_frame)?;        // single VectorFrame
let pdf = oxideav_pdf::write_pdf_from_scene(&scene)?;    // multi-page Scene
```

## File structure: xref tables, streams, ObjStm, linearization

Both reader and writer support every PDF file-structure form:

- **Classic `xref` table** (PDF 1.0–1.4) — the writer's default, also
  accepted on input.
- **Cross-reference streams** (PDF 1.5, §7.5.8) — `/Type /XRef` with
  `/W`-packed big-endian fields, Flate-compressed with `/Predictor 12`.
  Opt in via [`write_pdf_from_scene_xref_stream`]. Hybrid-reference
  files (§7.5.8.4 — classic subsection plus an `/XRefStm` supplement)
  are merged on the read path with the spec resolution order and a
  newer-wins policy; `/Prev` and `/XRefStm` chains are bounded and
  cycle-guarded. Unknown entry types resolve to null per §7.5.8.3.
- **Object streams** (`/Type /ObjStm`, §7.5.7) — the reader resolves
  `Compressed` entries; the writer packs every compressible indirect
  object into one container via [`write_pdf_from_scene_object_stream`].
- **Linearization (Fast Web View)** (§7.5.6 + Annex F) — 
  [`write_pdf_from_scene_linearized`] emits a complete linearization
  parameter dictionary in the first 1024 bytes plus a hint stream with
  per-page offset entries. The output is also a valid plain PDF.
- **Incremental updates** (§7.5.6) —
  [`write_pdf_incremental_update`] appends a new revision (changed slots
  + `/Prev`); the reader follows the `/Prev` chain, newest-wins.

Indirect stream `/Length` references (§7.3.10) are resolved against the
xref table — the shape every one-pass writer produces.

The reader resolves the inheritable page attributes `MediaBox`,
`Resources`, and `Rotate` (§7.7.3.4) by walking the leaf page's
`/Parent` chain, so a document that defines them once on an intermediate
`/Pages` node renders at the right size, with its fonts / XObjects /
shadings in scope, and with the correct clockwise rotation on
`Page::orientation` (normalised to `0` / `90` / `180` / `270`). The walk
is depth-bounded and cycle-guarded.

## Stream filters

`decode_stream` recovers a stream's raw payload by applying its
`/Filter` (single `Name` or `Array` chain) in array order:

- **`/FlateDecode`** — zlib DEFLATE; the writer's default.
- **`/LZWDecode`** — variable-width (9–12-bit) MSB-first LZW with the
  `/EarlyChange` parameter honoured.
- **`/ASCII85Decode`**, **`/ASCIIHexDecode`**, **`/RunLengthDecode`** —
  in single + chain position, including the inline-image abbreviations.
- **`/DecodeParms /Predictor`** post-filter — PNG predictors (`10..=15`)
  and TIFF Predictor 2, with sub-byte `/BitsPerComponent` handling.

Terminal image-codec filters (`/DCTDecode`, `/JPXDecode`,
`/JBIG2Decode`, `/CCITTFaxDecode`) are not decoded here — they route to
the dedicated image walkers that hand the opaque payload to a codec
crate.

The DEFLATE/zlib layer runs on [`compcol`](https://crates.io/crates/compcol),
the workspace-wide pure-Rust compression collection.

## Encryption

### Password (standard security handler)

Reader and writer cover the full revision range ISO 32000 defines:
R=2 (RC4-40), R=3 (RC4-128), R=4 (AES-128 CBC or RC4-128 via `CFM`),
R=5 (AES-256, Adobe extension level 3), R=6 (AES-256, ISO 32000-2:2020,
Algorithm 2.B iterated hash chain + `/Perms` validation). Both user and
owner passwords authenticate; the empty user password is tried first.

```rust,ignore
// Read — empty user password tried automatically.
let scene = oxideav_pdf::read_pdf_to_scene(&pdf)
    .or_else(|_| oxideav_pdf::read_pdf_to_scene_with_password(&pdf, b"hunter2"))?;

// Write.
use oxideav_pdf::encrypt::EncryptionConfig;
let cfg = EncryptionConfig::aes_256_r6(b"hunter2", b"FILE-ID-16-BYTES");
let pdf = oxideav_pdf::write_pdf_from_scene_encrypted(&scene, &cfg)?;
```

A stream may opt out of per-object encryption via `/Crypt /Identity`
(§7.6.5) on both read and write — the classic case is searchable XMP
metadata in an encrypted file.

### Public-key (certificate)

Reader and writer handle public-key-encrypted PDFs under the
`adbe.pkcs7.s3` / `s4` / `s5` SubFilters (ISO 32000-1 §7.6.4 +
ISO 32000-2 §7.6.5):

- **KTRI** (key transport) — `RSAES-PKCS1-v1_5`, matched by
  `IssuerAndSerialNumber` or `SubjectKeyIdentifier`.
- **KARI** (key agreement) — ECDH on P-256 / P-384 / P-521, X25519, and
  X448, with X9.63 and HKDF KDFs and RFC 3394 AES Key Wrap.

Content algorithms RC4 / AES-128 / AES-256 CBC encode and decode;
legacy RC2-CBC and DES-EDE3-CBC decode (read-only). Long-term-cert
originators resolve through a `TrustStore`, with temporal-validity
lookup for multi-generation archives.

```rust,ignore
use oxideav_pdf::{read_pdf_to_scene_with_certificate, PubSecCredential};
let credential = PubSecCredential::from_der(&cert_der, &pkcs8_der)?;
let scene = read_pdf_to_scene_with_certificate(&pdf_bytes, &credential)?;
```

Writer entry points: [`write_pdf_from_scene_pubsec_encrypted`],
[`write_pdf_from_scene_pubsec_kari`] (key-agreement recipients), and
[`write_pdf_from_scene_pubsec_multi_cf`] (per-crypt-filter permission
sets, each its own envelope).

## Digital signatures

The `sig` module emits signed PDFs with valid `/ByteRange` + CMS
`SignedData` `/Contents` blobs (ISO 32000-1 §12.7.4.5 + §12.8.1 +
RFC 5652). The placeholder-fill-in pattern is implemented end-to-end; a
[`Signer`] trait decouples the crypto (reference
[`RsaPkcs1v15Sha256Signer`] / [`EcdsaP256Sha256Signer`] provided, or
bring your own HSM).

```rust,ignore
use oxideav_pdf::{sign_pdf_from_scene, RsaPkcs1v15Sha256Signer, SignerIdentity};
let signer = RsaPkcs1v15Sha256Signer::new(private_key);
let identity = SignerIdentity::from_signer_cert_der(cert_der)?;
let signed_pdf = sign_pdf_from_scene(&scene, &signer, identity)?;
```

[`add_document_timestamp`] appends an RFC 3161 Document Time-Stamp
revision (§12.8.5) via a [`TsaSigner`] integration seam.

Verification: `pubsec::verify::verify_signature` resolves the signer
cert from a pool, hashes the canonical `signedAttrs` re-encoding, and
verifies against `signature`. Hash: SHA-1 / SHA-256 / SHA-384 /
SHA-512. Signature: RSA-PKCS#1 v1.5, RSA-PSS, and ECDSA on P-256 /
P-384 / P-521; the `messageDigest` attribute is cross-checked against
the eContent hash, and detached (PAdES) signatures are supported.
`DocumentReader::signatures()` surfaces each `/Sig` field with its
`/ByteRange`, `/Contents`, `/SubFilter`, metadata, and parsed
`SignedData`; `PdfSignature::signed_message` rebuilds the hashed bytes
for an end-to-end verify.

## Reader extraction surfaces

[`DocumentReader::open`] gives access to a family of extraction walkers:

- **Text extraction** — `text_extraction()` emits one `TextRun` per
  `Tj` / `TJ` / `'` / `"` show with its user-space origin, the text
  matrix through the CTM (`cm`, `q` / `Q`, form matrices)
  and advance (`end()` / `em()`), font + size, and Unicode mapping via
  `/ToUnicode` CMap (mixed-width codespaces honoured; a simple font's
  codes stay one byte whatever the CMap's codespace claims) or
  simple-font encoding (`WinAnsi` / `MacRoman` / `/Differences` over
  the full Adobe Glyph List with the AGL §2 rules — `.suffix` dropped,
  `f_f_i` components, `uniXXXX` / `uXXXXXXXX` escapes; the full Annex
  D.5 Symbol and ZapfDingbats built-ins). Fonts without a `/ToUnicode`
  read their **embedded programs**: a Type 1 cleartext `/Encoding`, a
  CFF (`/FontFile3` Type1C or OpenType) built-in encoding and charset
  (TN #5176), a symbolic TrueType's `(3,0)` / `(1,0)` glyph selection
  (§9.6.6.4) with the glyph's text from the font's Unicode `cmap` run
  backwards or its `post` name; glyph-index `/Differences` names
  (`/G12`, `/g250`) resolve through the program, and a glyph that
  draws nothing reads as a space. **CIDFonts** without a `/ToUnicode`
  map CIDs through `CIDToGIDMap` / the CFF charset to the program's
  glyphs, or through the Adobe-Japan1 / GB1 / CNS1 / Korea1 / KR
  collection named by `/CIDSystemInfo`; a `/ToUnicode` that leaves
  codes out falls back to the same sources. Text inside **Form
  XObjects** (`Do`, §8.10 — watermarks, headers, imported pages) is
  extracted with the form's own resources, nested forms included;
  fonts load once per document. `/ActualText` spans (§14.9.4) replace the glyphs they
  wrap. **Reading order**: `DocumentReader::text(&TextLayoutOptions)`
  reads a Tagged PDF in the order of its logical structure tree
  (§14.8; marked-content items by `/MCID`, property lists named from
  `/Properties`, each page's artifacts and unmarked text after its
  logical content or dropped on request) and anything else in
  geometric reading order: columns are found from the gutter between
  them and read one after the other, lines spanning the columns
  (titles, footers) cut the page into sections, table rows stay
  together, rotated and vertical text is laid out in its own frame,
  and pieces of a line painted out of order rejoin it. Words
  hyphenated across a line end are joined, ligatures spelled out,
  render-mode-3 text optionally dropped; `TextOrder::Stream` keeps the
  painting order. `flat_text()` / `lines()` / `text_with()` on the
  extraction do the geometric layout page by page.
  Words and lines are assembled from the
  runs' geometry — one show per word, per word plus a space glyph, or
  per glyph (pdfTeX, cairo, Skia / Chrome) all rebuild the same text;
  letter-spaced lines keep their words (tracking is inferred only when
  the typical glyph gap is open, so justified glyph-by-glyph lines keep
  their word gaps), a spacing accent drawn over the next letter
  composes with it (`J¨urgen` → `Jürgen`), overprinted fake-bold text
  comes out once, right-to-left lines painted in
  visual order come back in logical order. Each run carries its text
  render mode (`Tr` — including the invisible OCR layer) and text rise
  (`Ts`). `cargo run --example pdf2text -- file.pdf [--runs]` prints
  the flat text or the runs.
  Consecutive shows on one line advance the text origin per §9.4.4
  (`tx = ((w0 − Tj/1000)·Tfs + Tc + Tw)·Th`) using per-glyph `/Widths`
  (simple), `/W` / `/DW` (Type0), or the standard-14 AFM metrics when
  a core font omits `/Widths` (§9.6.2.2), so runs without an explicit
  `Td` / `Tm` still get distinct positions. Type 3 font widths
  are scaled into text space by the font's `/FontMatrix` (§9.6.5), not
  the 1/1000 Type1 convention. A Type 0 font whose `/Encoding` is an
  **embedded CMap stream** (§9.7.5.3) segments show operands at the
  CMap's codespace widths (§9.7.6.2, with the §9.7.6.3 invalid-code
  partial-match and notdef → CID 0 fallbacks) and maps each code to
  its CID before the CID-keyed `/W` width lookup; `/UseCMap`
  inheritance resolves from the Table 120 stream-dictionary entry.
  The **predefined CJK CMaps** (§9.7.5.2 — `90ms-RKSJ-H`,
  `GBK-EUC-H`, `B5pc-H`, `KSC-EUC-H`, … all 94 legacy-encoding CMaps
  of Adobe's cmap-resources, plus every `Uni…-UCS2/UTF8/UTF16/UTF32`
  CMap) segment, map to CIDs (for widths) and to Unicode (§9.10.2)
  from a ~320 KB generated table behind the default-on `cjk-cmaps`
  feature. **Vertical writing mode** (`Identity-V`, a `-V` predefined
  CMap, or an embedded CMap with `/WMode 1`) advances runs down the column by the
  §9.7.4.3 `/W2` / `/DW2` vertical displacements, `TJ` adjustments
  included, per the §9.4.4 `ty` equation (no `Th`).
- **Document outline + links** — `outline()` collapses the §12.3.3
  bookmark tree's `/First`/`/Next` lists into a parent-owned tree;
  `links()` surfaces every Link annotation (§12.5.6.5) with its
  rectangle and target. **Named destinations** (§12.3.2.3) resolve
  through both definition sources — the PDF 1.1 catalogue `/Dests`
  dictionary and the `/Names → /Dests` name tree — so a bookmark or
  link whose `/Dest` is a Name / byte string carries the structured
  Table 151 destination; `named_destinations()` enumerates the merged
  set and `resolve_named_destination()` resolves one name via the
  §7.9.6 `/Limits`-guided descent. The shared `nametree` module
  (§7.9.6 name trees + §7.9.7 number trees) backs these plus the
  attachments walker.
- **Selective decoding** — `let mut pages = oxideav_pdf::PageReader::open(&pdf)?;`
  indexes the page dictionaries once. `pages.page_info(0)?` reads the first
  page's unrotated dimensions, rotation and optional label without decoding
  content or resources. `pages.read_page(0)?` returns that page alone.
  `pages.read_pages(&[2, 0, 2])?` produces a scene in the requested order
  with document metadata and the original page labels.
- **Page labels** — `page_labels()` synthesises the §12.4.2 per-page
  label strings from the catalogue `/PageLabels` number tree (decimal
  / Roman / letter styles, prefix, `/St` start value);
  `page_label_ranges()` surfaces the raw Table 159 ranges.
- **Article threads** — `threads()` unrolls each §12.4.3 thread's
  circular bead ring into reading order (per-bead page index + `/R`
  rectangle, `/I` title/author/subject), stopping at the ring closure
  or any malformed revisit.
- **Logical reading order** — `read_in_logical_order()` walks the
  `/StructTreeRoot` tree (Tagged PDF, §14.6–14.8) and emits runs in
  author order, falling back to raster order when no struct tree exists.
- **Image XObjects** — `image_xobjects()` surfaces every `/DCTDecode`
  Image XObject as a self-contained JPEG stream with dimensions,
  colour space, and bits-per-component, plus its `/SMask` soft-mask
  image (§11.6.5.3) — dimensions, decoded gray samples, and the
  `/Matte` preblending colour.
- **Inline images** — `inline_images()` surfaces every `BI … ID … EI`
  triplet (§8.9.7) with its filter tag. The content-stream walker also
  consumes inline images in place (so a binary payload no longer
  corrupts the surrounding shapes or aborts the parse) and reports each
  on `ParsedContent::inline_images` as a `ContentInlineImage` with the
  CTM (unit-square → user-space placement) and active clip.
- **Annotations** — `annotations()` decodes the §12.5.6 subtype taxonomy
  (Text, FreeText, the markup variants, Line, Polygon, PolyLine, Ink,
  Caret, Popup, FileAttachment, Watermark, Redact, Sound, Movie, Screen,
  PrinterMark, TrapNet, 3D, …) with common Table 164 fields, plus each
  annotation's `/AP` appearance summary (`N`/`R`/`D` presence + the
  union of appearance-state names) and its `/AS` selector.
- **Optional content / OCG layers** — `optional_content()` resolves
  group visibility from `/OCProperties` (§8.11), including OCMD
  membership and `/VE` visibility expressions.
- **Actions** — `actions()` enumerates every action carrier (catalog /
  page / annotation / form-field `/AA` + `/A`, JavaScript name tree),
  following `/Next` chains, with per-type payload decode.
- **XMP metadata** — `xmp_packet()` parses the document `/Metadata`
  packet into a structured `XmpPacket` (Dublin Core, XMP Basic, PDF
  schema, PDF/A identification).
- **Embedded attachments** — [`read_pdf_attachments`] walks the
  `/Names → /EmbeddedFiles` name tree, surfacing PDF 2.0 Associated
  Files (`/AFRelationship`).

## Content-stream colour & state

The content parser honours DeviceGray / DeviceRGB / DeviceCMYK (`g` /
`rg` / `k` and the `cs`/`CS` + `sc`/`scn` forms, §8.6), resource colour
spaces (`ICCBased` via `/Alternate` or `/N`; `Indexed`; the CIE-based
families `CalGray` (§8.6.5.2), `CalRGB` (§8.6.5.3) and `Lab` (§8.6.5.4),
each decoded to CIE 1931 XYZ via its `/WhitePoint` / `/Gamma` / `/Matrix`
/ `/Range` and reduced to device RGB through the standard sRGB display
colorimetry; `Separation` and
`DeviceN` (§8.6.6.5) with Type 0 sampled / Type 2 / Type 3 / Type 4
PostScript-calculator tint transforms, §7.10 — Type 0 sampled functions
interpolate over any number of input dimensions, `/Order 1` multilinear
or `/Order 3` cubic-spline (a per-axis Catmull-Rom blend through the four
nearest knots, with the §7.10.2 `/Size < 4` linear fallback), so a
multi-colorant DeviceN tint transform maps through its device
alternate), the `gs` ExtGState operator (line state
+ alpha, cumulative), `Tj`/`TJ` text shows resolved against
`/Resources /Font`, and the marked-content operators
(`BMC`/`BDC`/`EMC`/`MP`/`DP`, §14.6) with named-property resolution.

**Form XObjects** (§8.10) painted via `name Do` are spliced into the
`Scene`: the page's `/Resources /XObject` subdictionary is resolved, each
`/Subtype /Form` entry's content stream decoded and recursively parsed
against its own `/Resources` (including nested Form XObjects), and the
result becomes a nested `Group` carrying the form's `/Matrix` as its
transform and the `/BBox` rectangle as its clip — the §8.10.1
q / concat-Matrix / clip-BBox / paint / Q algorithm. Form recursion is
depth-bounded and cycle-guarded, so a self-referential appearance stream
terminates.

**Image XObjects** (§8.9.5) whose `/Filter` chain the crate decodes
end-to-end (Flate / LZW / ASCII / RunLength / none) are painted into
the `Scene` as `Node::Image` at the **full §8.9.5.2 sample model**:
`/BitsPerComponent` 1 / 2 / 4 / 8 / 16 (rows byte-aligned, samples
MSB-first per §8.9.3), the `/Decode` array (Table 90 per-space
defaults, inversion per NOTE 3), and every colour space the crate
reduces to device RGB — the device families, `Indexed`, `ICCBased`
via its alternate, `CalGray` / `CalRGB` / `Lab`, and `Separation` /
`DeviceN` through their §7.10 tint transforms, with a *named*
`/ColorSpace` resolved through `/Resources /ColorSpace`. **Masking
(§8.9.6)** folds into the alpha channel: an `/ImageMask true` stencil
(§8.9.6.2) is poured with the nonstroking colour in force at `Do`
time (`Decode [1 0]` reversal honoured); an explicit `/Mask` stencil
stream (§8.9.6.3) resamples onto the base image's grid; a `/Mask`
colour-key array (§8.9.6.4) tests raw pre-`Decode` codes; and
`/SMask` (§11.6.5.3 — any supported bit depth, own `/Decode`,
nearest-neighbour resampled) **overrides** `/Mask` per Table 89. The
image is placed on the §8.9.5.2 unit square with sample (0,0) on the
top edge, in the writer's own `ImageRef` convention — so `write_pdf`
→ `read_pdf_to_scene` reproduces an authored image node's pixels,
alpha, and placement exactly, and the decoded pixels are black-box
validated against Ghostscript renders of the same fixtures.
Image-codec payloads (`DCTDecode` / `JPXDecode` / …) stay scene-side
no-ops, surfaced by `image_xobjects()`.

**Inline images** (§8.9.7) paint into the `Scene` the same way: a
`BI … ID … EI` triplet with no terminal image-codec filter splices a
`Node::Image` under the CTM in force — device colour spaces, an
inline `[/I base hival lookup]` Indexed array (Table 94), or a named
`/Resources /ColorSpace` key, with `/D` honoured and `/IM true`
stencils poured with the current nonstroking colour. Terminal-codec
inline payloads stay event-only on `inline_images()`.

**Type 3 font glyphs** (§9.6.5) are painted into the `Scene` as vector
geometry. A Type 3 font is the one simple-font family whose glyphs are
themselves content streams (`/CharProcs`) of PDF marking operators — no
external font program, so no glyph rasteriser is needed. On a
`Tj` / `TJ` / `'` / `"` show under a Type 3 font, the reader resolves
each character code through `/Encoding /Differences` to a glyph name
(§9.6.6.1), looks the name up in `/CharProcs` to get its description
stream (parsed against the font's own `/Resources` into a `Group`), and
splices that group at the glyph's text-rendering matrix —
`Tm ∘ [Tfs·Th 0 0 Tfs 0 Trise] ∘ /FontMatrix` (§9.4.4) — advancing the
glyph origin between the bytes of a single show by each glyph's
`/Widths` displacement. The `d0` / `d1` glyph-metric operators
(Table 113) are consumed (the width comes from `/Widths`, the bbox is
advisory); a **`d1` shape-only glyph** is recoloured to the current fill
colour at paint time (its own colour operators disregarded, Table 113
NOTE 2), while a **`d0` self-coloured glyph** keeps its own colours.
Render mode 3 (invisible OCR layer) paints nothing, and a glyph absent
from `/Encoding` or `/CharProcs` is skipped. Glyph descriptions that
themselves show Type 3 text are depth-bounded.

The `sh` shading-paint operator (§8.7.4.5) surfaces a `ContentShading`
event per paint with the resolved shading dictionary, the effective CTM,
and the active clip. A **clipped** axial / radial `sh` is additionally
painted into the `Scene`: the active clip path is filled with the
equivalent `Paint::LinearGradient` / `Paint::RadialGradient`, so a
gradient drawn by `… W n /Sh sh` is visible rather than event-only. (An
unclipped `sh` would fill the whole page, so it stays event-only;
function-based and mesh shadings have no `Paint` analogue.) **Type 1–3
shadings** (function-based / axial /
radial, §8.7.4.5.2–4) are evaluated to geometry + sampled colour stops
on `ContentShading::gradient`: an axial shading carries its axis
endpoints + `Extend` flags + 64 RGB stops across the parametric domain; a
radial shading carries its two circles + stops; a function-based shading
carries its domain rectangle + `Matrix` + a 16×16 RGB sample grid of its
2-in/n-out colour function. **Type 4–7 (mesh) shadings** (§8.7.4.5.5–8)
are evaluated to device-space geometry on `ContentShading::mesh`:
free-form
(Type 4) and lattice-form (Type 5) Gouraud triangle meshes become a list
of triangles with per-vertex RGB; Coons (Type 6) and tensor-product
(Type 7) patch meshes become a list of bicubic patches with four corner
colours (Coons patches expanded to the 16-control-point tensor form via
the §8.7.4.5.8 internal-control-point equations). The bit-packed stream
body is unpacked at the dictionary's `BitsPerCoordinate` /
`BitsPerComponent` / `BitsPerFlag` widths, decoded through the `Decode`
array (§8.9.5.2), and each vertex / corner colour reduced through the
shading's `ColorSpace` and optional parametric `/Function`. Edge-flag
triangle/patch continuation (Tables 85/86) is honoured. `mesh` and
`gradient` are mutually exclusive — a Type 1–3 shading populates
`gradient` (and leaves `mesh` `None`), a Type 4–7 shading the reverse. A
shading's `/ColorSpace` may be an inline array or a *named*
`/Resources /ColorSpace` key (resolved like `cs`/`CS`).

**Annotation appearance streams** (§12.5.5) paint into the `Scene` on
top of the page content. Each `/Annots` annotation's applicable
appearance — the normal (`/N`) stream, or the `/AS`-selected entry when
`/N` is a state subdictionary (the checkbox `On`/`Off` shape) — is a
Form XObject parsed against its own `/Resources` and placed by the
§12.5.5 algorithm: the `/BBox` corners transform through `/Matrix`, the
enclosing upright rectangle maps onto the annotation `/Rect` by a
scale+translate `A`, and content maps through `AA = Matrix × A`.
Hidden / NoView-flagged annotations (§12.5.3) and Popups (§12.5.6.14)
paint nothing, and the `/OC` entry (§12.5.2) is honoured — an
annotation on an OFF optional-content layer (direct OCG or OCMD with
`/P` policy / `/VE` expression, §8.11) is skipped as if absent.
Annotations without a usable appearance stay event-only on the
`annotations()` surface.

**Shading-pattern fills** (`/PatternType 2`, §8.7.3.3) paint directly
into the `Scene`: a `scn`/`SCN` whose `/Pattern` operand names a shading
pattern becomes a `Paint::LinearGradient` (axial) or
`Paint::RadialGradient` (radial), with the shading axis / circles mapped
to device space through the pattern `/Matrix` composed with the CTM.

**Tiling-pattern fills** (`/PatternType 1`, §8.7.3) replicate the pattern
cell across the filled region. Each tiling pattern's cell content stream
is decoded and parsed against its own `/Resources` (fonts, ExtGState,
shadings, colour spaces, nested Form XObjects, even nested tiling
patterns) into a cell `Group`; a `scn`/`SCN` naming the pattern then
tiles that cell at integer multiples of `/XStep` / `/YStep` (§8.7.3.1)
over the painted region's bounding box, clipping each tile to the cell
`/BBox` and the whole tiling to the fill path. The cell lattice is
anchored to the page's default coordinate space through the pattern
`/Matrix` independent of any `cm` in force (§8.7.2 NOTE 1); the tile
count is hard-capped (4096) and a degenerate / singular pattern matrix
falls back to black. A coloured cell (`/PaintType 1`) paints with its
own colours; an **uncoloured** cell (`/PaintType 2`, §8.7.3.3) is a
stencil poured with the underlying colour the `scn` supplies before the
pattern name (`c… /Pname scn`, read by component count — gray / RGB /
CMYK), so the same cell shape tiles different regions in different
colours.

## Transparency (§11.6)

The **graphics state is saved and restored across `q`/`Q`** (§8.4.4
Table 57): colour + colour space, line state, the §11.6.4.4 alpha
constants, the text-state parameters, the tiling-pattern selection, and
the current soft mask are all snapshotted by `q` and reinstated by the
matching `Q` (the CTM and clip save/restore is structural — each
bracket nests a `Group`).

**Soft masks** (§11.6.4.3 + §11.6.5.2) paint into the `Scene`: a `gs`
whose parameter dictionary carries an `/SMask` soft-mask dictionary
establishes the current soft mask, and every object painted while it
is in force — paths, `Do` form splices, clipped `sh` gradients, tiling
fills, Type 3 glyphs — is wrapped in the core IR's `Node::SoftMask`.
The `/G` transparency-group XObject resolves exactly like a
`Do`-spliced form (`/Matrix` on the transform, `/BBox` as the clip,
content against its own `/Resources`, cycle-guarded); `/S /Luminosity`
maps to `MaskKind::Luminance` (§11.5.3) and `/S /Alpha` to
`MaskKind::Alpha` (§11.5.2). The mask's coordinate system is fixed at
the moment the `gs` executes (§11.6.5.2 — `/Matrix ∘ CTM-at-gs-time`),
so painting under a later `cm` re-expresses the mask by the inverse of
the intervening transform. A non-black `/BC` backdrop pours the `/BBox`
rectangle with the colour under the group content (1 gray / 3 RGB /
4 CMYK component reduction); `/SMask /None` — and a `Q` restoring a
state saved before the mask was set — clears it.

**Transparency-group XObjects** (§11.6.6) composite as a unit on `Do`:
a form whose `/Group` subtype is `/Transparency` takes the current
nonstroking alpha constant on the spliced group's opacity (§11.6.4.4),
while an ordinary form gets no grouping behaviour. Group content
starts from a fresh state (alphas 1.0, soft mask `None`) per the
§11.6.6 initialisation rule, so nothing applies twice.

The **writer emits `Node::SoftMask` symmetrically**: the mask subtree
becomes a `/G` transparency-group form XObject (own `/Resources`,
computed `/BBox`), an `/ExtGState` entry carries the
`/SMask << /S /Luminosity|/Alpha … >>` dictionary, and the content
paints inside a `q /GSn gs … Q` bracket. Writer output round-trips
through the reader and passes `qpdf --check`.

**Soft-mask images** (§11.6.5.3) surface on `image_xobjects()`:
`PdfImageXObject.smask` carries the subsidiary `/SMask` image's
dimensions, bits, decoded `/DeviceGray` samples, and the `/Matte`
preblending colour (Table 146).

## Interactive-form & annotation writers

- [`write_pdf_with_form`] emits an `/AcroForm` with Text, Checkbox,
  Radio, Choice, and Signature widgets (§12.7.4). Checkbox and
  radio-kid widgets carry two-state `/AP << /N << /<on> … /Off … >> >>`
  appearance subdictionaries (self-contained vector streams — border
  box + check mark, ellipse border + dot) matching their `/AS`, so
  rendering no longer depends on the PDF 2.0-deprecated
  `/NeedAppearances`.
- [`write_pdf_with_annotations`] emits the §12.5.6 subtype taxonomy
  symmetric to the reader (Text, Link, FreeText, the markup variants,
  Square, Circle, Ink, Line, Polygon, PolyLine, Caret, Popup,
  FileAttachment, Sound, Watermark, PrinterMark). Geometry-determined
  kinds additionally get a **normal appearance stream** (§12.5.5 —
  `/AP /N` form XObject with `/BBox` = `/Rect`): Square / Circle
  (inscribed per §12.5.6.8, border inset per §12.5.4, `/IC` fill +
  `/C` stroke), Line / Ink / Polygon / PolyLine (stroked geometry,
  Polygon pours `/IC`), and the text-markup family (Highlight quad
  fills; Underline / StrikeOut / Squiggly strokes at documented
  quad-relative positions).
- [`write_pdf_with_attachments`] embeds files as `/EmbeddedFile` streams
  with `/Filespec` dictionaries in the `/Names → /EmbeddedFiles` tree,
  optionally with `/FileAttachment` annotation markers and PDF 2.0
  `/AFRelationship`.
- [`write_pdf_from_scene_with_outlines`] /
  [`write_pdf_from_scene_with_xmp`] add document outline and XMP packet.

## Fuzzing & benchmarks

A cargo-fuzz harness lives under `fuzz/` with five targets asserting
the public entry points always return a `Result` rather than panicking,
aborting, hanging, or OOMing:

- **`parse`** — the full reader on arbitrary bytes (lexer, object
  parser, xref walker, filter chain, content-stream evaluator), plus
  the standalone linearization-dict parser and inline-image scanner.
  On any input that opens as a document it additionally drives **every**
  catalog-level extraction walker — outline + named destinations, page
  labels, text extraction, annotations, actions, links, attachments,
  article threads, image + inline-image XObjects, optional content,
  logical reading order, signatures + document timestamps, PDF/A
  signals, hierarchy verification, XMP — so the whole §12 interactive
  tree surface is exercised behind its depth bounds and cycle guards.
- **`xref`** — the §7.5.4 classic table, §7.5.8 stream, and §7.5.8.4
  hybrid-reference parsers, plus the byte-precision offset arithmetic.
- **`decrypt`** — the §7.6 standard-handler R=2..R=6 dispatch with a
  fuzzer-supplied password split off the input.
- **`filters`** — the §7.4 stream-decode primitives (ASCIIHex /
  ASCII85 / RunLength / LZW both `/EarlyChange` settings / Flate) and
  the §7.4.4.4 predictor post-filter driven directly on hostile bytes
  with attacker-controlled `/Colors` / `/BitsPerComponent` /
  `/Columns` / `/Predictor` geometry. `/FlateDecode` output is capped
  (512 MiB) so a decompression bomb returns an error instead of an
  unbounded allocation.
- **`roundtrip`** — the write→read contract: a valid-by-construction
  `VectorFrame` / `Scene` page plan built from the fuzz input (some
  coordinates reinterpreted as raw `f32`, so NaN / ±Inf / subnormal
  reach the writer) driven through every §7.5 file-structure serialiser
  (plain / xref-stream / object-stream / linearized / incremental) and
  fed back through the reader.

The corpus is seeded with in-tree fixtures; a hard parse-depth ceiling
and cycle guards protect the resolver, the parser, and every page-tree
walker, and expansion loops (`/W`, `/ToUnicode` bfrange spans) are
bounded so a hostile CMap cannot spin the extractor. Fan-out is bounded
as well as depth: forms painting forms draw from a per-page allowance
(64 MiB of form content for text extraction; two million spliced nodes
or image kibibytes for the scene reader, shared with tiling cells and
Type 3 glyphs), past which a `Do` paints nothing. CI runs the suite
daily.

Three Criterion bench binaries under `benches/` measure the reader hot
paths (`reader_open`, `xref`, `content_stream`) against writer-emitted
PDFs. `examples/profile_read.rs` is a reproducible profiling harness for
the bytes → `Scene` path.

```sh
cargo bench -p oxideav-pdf --bench reader_open
```

### Text extraction throughput

`examples/profile_text.rs` times open → extract → layout on a document
(`cargo run --release --example profile_text -- file.pdf 7`). Profiled
first (ISO 32000-2, sampling profiler): 62 % of the time was the
content-stream walk — a quarter of that copying the current font's
metrics at every show — 17 % inflating streams, 8 % layout.

Before and after, interleaved on one machine under heavy shared load
(median of five rounds, each the median of seven runs):

| Document | Pages | Before | After |
|---|---|---|---|
| ISO 32000-1:2008 | 756 | 347 ms (2 180 pages/s) | 250 ms (3 020 pages/s) |
| ISO 32000-2:2020 | 1 003 | 732 ms (1 370 pages/s) | 417 ms (2 400 pages/s) |

Fonts (decoder and metrics) are parsed once per document and shared by
reference between pages, forms and the walker, which binds them when
the font changes instead of looking them up and copying them per show;
matrix operands are read off the operand stack in place; string
operands are sized in one allocation; number tokens of up to seven
digits are converted by one exact division. The extracted runs and
text were byte-identical before and after on 164 documents. What is
left is mostly inflate (about a quarter) and per-show allocation.

### Agreement with a black-box extractor

A scratch harness compares the word sequence of `pdf2text` with that
of a black-box text extractor on 161 documents (two per producer among
the project's reference PDFs under 1.5 MB), counting the share of the
reference's words matched in order.

| | Files ≥ 95 % | Files ≥ 90 % | Mean |
|---|---|---|---|
| Painting order (before) | 70 | 126 | 0.926 |
| Geometric reading order | 112 | 141 | 0.951 |
| Default (structure tree on the 23 tagged files) | 99 | 136 | 0.942 |

The structure order scores lower by construction: it places a page's
artifacts after its logical content, where the reference keeps them in
place. The files still under 95 % in geometric order differ mainly in
tables (rows are kept together here; the reference reads many tables
column by column), in formula sub- and superscript order, in pages
where the reference interleaves two columns that are read one after
the other here, and in glyphs of mathematical fonts whose names no
staged glyph list maps.

## Deferred

- Writer-side `BT … Tj … ET` text emission for `Node::Text` (the
  reader-side extraction surface is complete). The same gap defers
  FreeText annotation appearance streams (they need laid-out text).
- Table 176 line-ending glyphs (`/LE` arrows / diamonds / …) in the
  generated Line / PolyLine appearances.
- Writer-side JPEG passthrough on `ImageRef` (needs core IR support for
  raw codec bytes; the reader-side surface is complete).
- Ed25519 / Ed448 signature dispatch in `pubsec::verify`.
- Soft-mask edges with no vector-IR analogue: a non-identity `/TR`
  transfer function (per-pixel remap — tolerated-ignored), a non-black
  `/BC` *outside* the group's `/BBox` (the inside-`/BBox` backdrop is
  exact), and the alpha-is-shape flag (`/AIS`).
- Blend modes beyond `Normal` (`/BM`, §11.3.5) and the isolated /
  knockout group flags (`/I` / `/K`, §11.6.6) — the IR composites with
  plain alpha.
- DeviceN `/Attributes` NChannel custom-blending hints (`/Colorants`,
  `/Process`, `/MixingHints`); the space still renders through its
  `alternateSpace` + `tintTransform`, which §8.6.6.5 permits.

## Usage

```toml
[dependencies]
oxideav-core = "0.3"
oxideav-pdf  = "0.0"
```

```rust
use oxideav_core::{
    FillRule, Group, Node, Paint, Path, PathNode, Point, Rgba, TimeBase,
    VectorFrame,
};

let mut p = Path::new();
p.move_to(Point::new(10.0, 10.0))
    .line_to(Point::new(110.0, 10.0))
    .line_to(Point::new(110.0, 60.0))
    .line_to(Point::new(10.0, 60.0))
    .close();

let frame = VectorFrame {
    width: 200.0,
    height: 100.0,
    view_box: None,
    root: Group {
        children: vec![Node::Path(PathNode {
            path: p,
            fill: Some(Paint::Solid(Rgba::opaque(0xFF, 0x80, 0x00))),
            stroke: None,
            fill_rule: FillRule::NonZero,
        })],
        ..Group::default()
    },
    pts: None,
    time_base: TimeBase::new(1, 1),
};

let pdf = oxideav_pdf::write_pdf(&frame).expect("vector → PDF");
std::fs::write("out.pdf", pdf).unwrap();
# Ok::<(), Box<dyn std::error::Error>>(())
```

## License

MIT — see [LICENSE](LICENSE).
