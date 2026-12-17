---
'@credo-ts/core': patch
---

Added the `eddsa-rdfc-2022` Data Integrity cryptosuite from VC Data Integrity EdDSA Cryptosuites v1.0, for Ed25519 keys. It canonicalizes the document and the proof configuration with RDF Dataset Canonicalization (RDFC-1.0) instead of JCS, so Data Integrity proofs can be exchanged with ecosystems that use RDF canonicalization. Contexts are loaded with the document loader of the `JsonLdModule`. Canonicalization uses `rdf-canonize` 5, a new dependency of `@credo-ts/core`, because the `rdf-canonize` version of the JSON-LD library on this release line implements URDNA2015, the draft of RDFC-1.0, which escapes control characters in literals differently. The `W3cDataIntegrityModule` registers it by default after `eddsa-jcs-2022`, so VC Data Model 2.0 credentials and presentations can be signed and verified with `cryptosuite: 'eddsa-rdfc-2022'`. Ed25519 keys still use `eddsa-jcs-2022` when no cryptosuite is given.

Every term of a document secured with `eddsa-rdfc-2022` must be defined by its `@context`: data that JSON-LD processing would drop, such as an undefined term or a relative IRI, fails with a `PROOF_TRANSFORMATION_ERROR` instead of being left out of the proof. The error detail names the term or IRI, so the `@context` that has to define it can be found.
