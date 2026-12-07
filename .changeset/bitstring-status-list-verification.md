---
'@credo-ts/core': minor
---

Credo now verifies the `credentialStatus` of W3C credentials that use a [Bitstring Status List](https://www.w3.org/TR/vc-bitstring-status-list/). When `verifyCredentialStatus` is enabled, each `BitstringStatusListEntry` is checked once the proof and the other checks of the credential pass. The status list credential it references is fetched and verified, it must be issued by the issuer of the credential, and its status purpose must match the entry. As that issuer is trusted already, a `getTrustedIssuersForVerification` or `trustedIssuers` callback isn't called for the status list credential. When the credential is revoked or suspended, or its status can't be verified, the `credentialStatus` validation of the result fails with a `BitstringStatusListError` whose `reason` is `revoked`, `suspended` or `unverifiable`. Other status types still fail the verification.

`verifyCredentialStatus` defaults to `true` for VCDM 1.1 credentials (`ldp_vc` and `jwt_vc`), so verifying a 1.1 credential with a `BitstringStatusListEntry` now fetches its status list, where it used to fail. Pass `verifyCredentialStatus: false` to skip it. An `ldp_vp` presentation with a credential that has a `credentialStatus` always failed verification, and its status is now verified the same way. For VCDM 2.0 credentials the option stays off by default, and `verifyPresentation` of the `W3cV2CredentialService` now accepts it too.

The status list credential is fetched over https with the fetch limits of the agent, and redirects are not followed. Configure the new default `bitstringStatusList` module (`BitstringStatusListModule`) to set a `customStatusListFetcher`, `maxStatusListBytes`, `minimumNumberOfEntries` (default 131,072) or `requireSameIssuer` (default `true`). With `requireSameIssuer: false`, a status list credential from another issuer must be trusted like a credential.

`W3cCredential.credentialStatus` can now be an array, and it keeps all properties of each entry, such as `statusListIndex`. The `https://www.w3.org/ns/credentials/status/v1` JSON-LD context is bundled.

Breaking:

- `W3cCredential.credentialStatus` is now `SingleOrArray<W3cCredentialStatus>`, as a credential can have more than one status entry. Handle an array before reading `id` or `type`, for example with `asArray`.

```ts
// Before
const statusId = credential.credentialStatus?.id

// After
const statusIds = asArray(credential.credentialStatus).map((status) => status.id)
```
