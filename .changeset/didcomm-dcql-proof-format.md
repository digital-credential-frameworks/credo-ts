---
'@credo-ts/didcomm': minor
---

Add the DCQL proof format for present-proof v2 (Aries RFC 0882). `DidCommDcqlProofFormatService` requests and presents `dc+sd-jwt`, `vc+sd-jwt` and `ldp_vc` credentials with a DCQL query, over a connection, out of band without a handshake, or connectionless with a `~service`. The format is experimental and could have unexpected breaking changes. The holder checks that the request `audience` names the verifier it answers to.

Over a connection, the verifier names its DID for the connection as the `audience`. The holder accepts that DID, or another DID whose DID document has all the recipient keys of the connection (the `keyAgreement` keys over DIDComm v2). Without a connection, the holder accepts only the DID in the `services` of the invitation, or the `did:key` of the recipient key of a service that has one recipient key. RFC 0882 also permits another DID whose DID document has those keys, which is not supported without a connection. The holder rejects a request that is attached to the invitation that creates the connection. Send such a request after the connection exists.

A request received without a connection that fails these checks is rejected without a problem report, because there is no connection to send it over.

RFC 0882 leaves the verification of credentials and presentations to the specification of each format. The limits below on the age of a presentation, on `expires` and on `credentialStatus` are choices of this implementation, not rules of the RFC.

The verifier rejects a KB-JWT or `vp+sd-jwt` whose `iat` is older than the `maxPresentationAgeSeconds` constructor option (default 300) plus `validitySkewSeconds`.

A `vc+sd-jwt` with a `credentialStatus` is rejected, because Credo can't check W3C VC 2.0 status yet. A `vc+sd-jwt` can only be presented when the agent created the DID it signs with (its `credentialSubject.id`, or its `cnf.kid` DID when it has no subject), which is a limit of core.

`ldp_vc` covers VC Data Model 2.0 credentials secured with Data Integrity, and VC Data Model 1.1 credentials with a Linked Data Proof, such as `Ed25519Signature2018`. A VC Data Model 1.1 credential with a `DataIntegrityProof` is not supported. The credential is presented in a Verifiable Presentation with a proof of the same kind. The proof has `challenge` equal to the request `nonce` and `domain` equal to the request `audience`. The verifier rejects a presentation proof whose `created` is outside the `maxPresentationAgeSeconds` window, and a presentation or credential proof whose `expires` is in the past. An `ldp_vc` credential can only be presented when the agent created the DID in its one `credentialSubject.id`. An `ldp_vc` with a `credentialStatus` is rejected, because Credo can't check it yet. AnonCreds credentials in the W3C representation are not presented as `ldp_vc`.

A `vc+sd-jwt` or `ldp_vc` query that sets `require_cryptographic_holder_binding` to `false` is not supported. The `jwt_vc_json` and `mso_mdoc` formats of the RFC are not supported yet.

`DidCommProofFormatService.processRequest` now takes `DidCommProofFormatProcessRequestOptions`, which adds a required `requestMessage`. Custom proof protocols that call `processRequest` on a format service must pass the request message.
