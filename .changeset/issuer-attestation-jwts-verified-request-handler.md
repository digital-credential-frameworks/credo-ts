---
"@credo-ts/openid4vc": minor
---

The issuer now passes on the wallet and key attestation JWTs, and an app can reject a verified request.

- `walletAttestation.clientAttestationJwt` on the issuance session is the latest wallet attestation that Credo verified at a pushed authorization, authorization challenge or token request of the session.
- `holderBinding.keyAttestation.jwt` is the key attestation JWT, for both the `jwt` and `attestation` proof types. Deferred transactions stored before this release don't have it.
- Each credential the credential request mapper returns must be bound to the key at the same index in `holderBinding.keys`, otherwise the credential request fails. A W3C credential without a `holder` is bound through the DID of its credential subject, which is a `did:jwk` for a key from a `jwk` proof. A credential configuration without `cryptographic_binding_methods_supported` also allows unbound credentials.
- The new `verifiedRequestHandler` issuer option is called after Credo verified a pushed authorization, authorization challenge, access token or credential request, before the session is updated. Return `success: false` to send `errorResponse` to the wallet. With `endSession: true` the session moves to `Error`, otherwise the wallet can retry.

```ts
new OpenId4VcModule({
  issuer: {
    verifiedRequestHandler: async (request) => {
      const walletAttestationJwt = request.type !== 'credentialRequest' ? request.clientAttestation?.jwt : undefined
      if (walletAttestationJwt && (await isRevoked(walletAttestationJwt))) {
        return {
          success: false,
          endSession: true,
          errorResponse: { error: 'invalid_client', error_description: 'The wallet attestation is revoked.' },
        }
      }

      return { success: true }
    },
  },
})
```
