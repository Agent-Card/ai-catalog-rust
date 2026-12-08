---
name: ai-catalog-rust
description: Use this skill whenever the user is writing Rust code that reads, queries, discovers, validates, or verifies AI Catalog documents (application/ai-catalog+json) — catalogs that index MCP servers, A2A agents, agent skills, datasets, and nested catalogs. Triggers include depending on the ai-catalog, ai-catalog-validate, ai-catalog-trust, ai-catalog-discover, or ai-catalog-oci crates, parsing a catalog file, finding entries by identifier or keyword, discovering a site's catalog, checking catalog conformance, verifying Trust Manifest signatures, computing digests or JCS canonical forms, or packaging a catalog as an OCI artifact.
license: Apache-2.0
compatibility: Rust crates published to crates.io; add them with `cargo add`. The minimum Rust version is declared in the workspace Cargo.toml.
metadata:
  author: ai-catalog-rust
  version: "0.9.0"
---

# AI Catalog Rust SDK

Five crates implement the [AI Catalog specification](https://ai-catalog.io/spec/). Add only what you need:

```bash
cargo add ai-catalog ai-catalog-validate ai-catalog-trust ai-catalog-discover
```

| Need | Crate | Entry points |
|---|---|---|
| Parse, serialize, query a document | `ai-catalog` | `parse_file`, `parse_str`, `AiCatalog::get_by_id`, `search` |
| Check structure and conformance | `ai-catalog-validate` | `validate`, `validate_with` |
| Check signatures and artifacts | `ai-catalog-validate` | `verify` |
| Digests, JCS canonicalization, ES256 | `ai-catalog-trust` | `verify_digest`, `canonicalize_for_signature`, `verify_es256` |
| Find a site's catalog | `ai-catalog-discover` | `discover`, `discover_with` |
| Pack a catalog as an OCI artifact | `ai-catalog-oci` | `pack_catalog`, `unpack_catalog` |

`ai-catalog-oci` is a convenience for distribution, not part of the specification.

## Spec version and identifiers

The crates implement AI Catalog spec v0.9, a release candidate for v1.0. See `COMPATIBILITY.md` for which SDK version targets which spec revision.

- Write `"specVersion": "0.9"` in catalogs you produce. v0.9 is not an alias for v1.0.
- `validate` accepts major versions up to 1, so both `"0.9"` and `"1.0"` pass, and rejects higher majors.
- The recommended identifier form is `urn:air:{publisher}:{name}[:{kind}]`, for example `urn:air:acme.com:engineering/code-review:skill`. `{name}` is publisher-defined and may contain `/` or `.`; `{kind}` is an optional single segment.
- Catalog, entry, host, and publisher objects are open: unrecognized members are allowed and kept in `extra_fields`, so they survive a parse and serialize round trip.

## Parse and query

```rust
let catalog = ai_catalog::parse_file("ai-catalog.json")?;

let entry = catalog.get_by_id("urn:air:example.com:finance:agent");
for entry in catalog.search("finance") {
    println!("{}", entry.identifier);
}
let matches = catalog.search_by_regex(r"^urn:air:example\.com:")?;
```

- Other parsers: `parse_str`, `parse_slice`, `parse_reader`. Writers: `to_string`, `to_string_pretty`, `write_writer`.
- `entry.is_nested_catalog()` marks a nested catalog. Queries cover one document; nested catalogs are not followed.
- `AiCatalog` serialization drops empty arrays, empty strings, and `null`s, so never use it as the payload for a signature.

## Validate

```rust
let result = ai_catalog_validate::validate(&catalog);

if !result.is_valid {
    for diagnostic in &result.errors {
        eprintln!("{} {}: {}", diagnostic.code, diagnostic.path, diagnostic.message);
    }
}
println!("{}", result.conformance_level);
```

- Match on the diagnostic `code`, never on the message.
- `validate` is offline and structural, so it reports at most Discoverable. It never reports Trusted.
- Profile violations and expired signatures are warnings.
- Fix the clock or the nesting limit (default 4):

```rust
use ai_catalog_validate::{Options, validate_with};

let options = Options::default()
    .with_clock(std::time::SystemTime::now())
    .with_max_nesting_depth(2);
let result = validate_with(&catalog, &options);
```

## Verify signatures (Trusted level)

Trusted comes only from `verify`. Pass the document bytes exactly as served: signatures cover members the typed model does not keep, so a re-serialized catalog verifies the wrong payload.

```rust
use ai_catalog_validate::{Options, verify};

let fetch = |url: &str| -> Result<Vec<u8>, String> {
    // Fetch url safely: https only, no private, loopback, or link-local
    // addresses (also after redirects), a size limit, and a timeout.
    todo!()
};
let options = Options::default()
    .with_base_url("https://example.com/.well-known/ai-catalog.json")
    .with_authorized_operators(["did:web:example.com"]);

let result = verify(&document_bytes, &options, &fetch)?;
println!("{}", result.conformance_level);
```

- The crate has no HTTP client for this. The `Fetch` you pass must enforce the specification's safe-fetching rules.
- Each check is an `Outcome`: `Verified`, `Failed`, or `Unverifiable` (the check could not run, for example a failed fetch). Treat `Unverifiable` as not verified.
- A catalog is Trusted when at least one entry has a verified publisher endorsement and no publisher-signed manifest fails. A catalog signature is authorized only for signers in `with_authorized_operators`.
- Nested catalogs are not opened.

## Discover a catalog from a domain

```rust
let found = ai_catalog_discover::discover("example.com")?;
println!("{} via {}", found.url, found.method);
let catalog = &found.catalog;
```

`discover` accepts a URL or bare domain and tries, in order: the URL itself, a `Link: rel="ai-catalog"` header, an HTML `<link rel="ai-catalog">`, then `/.well-known/ai-catalog.json`. `Discovery` also carries the bytes as served, which is what a signature covers. When nothing is found, `Error::NotFound` lists every URL tried.

Only `https` is requested, redirects to `http` are refused, requests time out after 30 seconds, and bodies are limited to 10 MiB. Discovery does not block private addresses. A service that runs it for untrusted callers must use `discover_with` and its own `Fetcher` that checks where it connects.

## Trust primitives

```rust
let matches = ai_catalog_trust::verify_digest("sha256:9f86d081...", bytes)?;

let key = ai_catalog_trust::P256Key::from_jwk(&jwk)?;
ai_catalog_trust::verify_es256(jws, payload, &key)?;

let payload = ai_catalog_trust::canonicalize_for_signature(original_json)?;
```

- Digests accept SHA-256, SHA-384, and SHA-512; weaker algorithms are rejected.
- `canonicalize_for_signature` returns the JCS payload of a catalog or manifest without its own `signature.jws` and `additionalSignatures`. Pass the original JSON.
- `canonicalize_trust_manifest` is for manifest-level signatures. `canonicalize` handles any JSON document.
- All canonicalization functions reject duplicate member names.

## Common mistakes

- Treating `validate` output as proof of trust. Only `verify` can report Trusted.
- Passing a serialized `AiCatalog` to `verify` or to canonicalization. Pass the served bytes.
- Using an unrestricted HTTP client as the verification `Fetch`.
- Assuming queries descend into nested catalogs.
- Parsing identifiers by hand. Treat `identifier` as opaque unless you need the `urn:air` publisher.
