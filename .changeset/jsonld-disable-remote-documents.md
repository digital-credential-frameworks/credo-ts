---
'@credo-ts/core': patch
---

Added a `disableRemoteDocuments` option to the `JsonLdModule`. With it, the default document loader only loads the contexts bundled with Credo, its `additionalContexts` and DIDs. It refuses any other document, also in the `@context` of a DID document it resolves. VC Data Integrity section 2.4.1 requires applications to validate contexts and lists a document loader with only local copies as one way. It is off by default. The `https://w3id.org/security/suites/jws-2020/v1` context, which Credo puts in `did:jwk` and some `did:key` documents, is now bundled.
