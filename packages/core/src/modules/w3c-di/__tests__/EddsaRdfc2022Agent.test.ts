import { getAgentOptions } from '../../../../tests/helpers'
import { Agent } from '../../../agent/Agent'
import { JsonTransformer } from '../../../utils'
import type { KeyDidCreateOptions } from '../../dids'
import { ClaimFormat, W3cV2Credential, W3cV2Presentation } from '../../vc'

describe('eddsa-rdfc-2022 with VC Data Model 2.0 credentials and presentations', () => {
  const agent = new Agent(getAgentOptions('eddsaRdfc2022Agent'))
  let issuerVerificationMethod: string
  let holderVerificationMethod: string

  async function createDidKey() {
    const { keyId } = await agent.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
    const { didState } = await agent.dids.create<KeyDidCreateOptions>({ method: 'key', options: { keyId } })
    if (!didState.didDocument) throw new Error('did:key was not created')
    return didState.didDocument.verificationMethod?.[0].id as string
  }

  beforeAll(async () => {
    await agent.initialize()
    issuerVerificationMethod = await createDidKey()
    holderVerificationMethod = await createDidKey()
  })

  afterAll(async () => {
    await agent.shutdown()
  })

  const signCredential = () =>
    agent.w3cV2Credentials.signCredential<ClaimFormat.DiVc>({
      format: ClaimFormat.DiVc,
      cryptosuite: 'eddsa-rdfc-2022',
      verificationMethod: issuerVerificationMethod,
      credential: JsonTransformer.fromJSON(
        {
          '@context': ['https://www.w3.org/ns/credentials/v2'],
          type: ['VerifiableCredential'],
          issuer: issuerVerificationMethod.split('#')[0],
          validFrom: '2024-01-01T00:00:00Z',
          credentialSubject: { id: holderVerificationMethod.split('#')[0], name: 'Alice' },
        },
        W3cV2Credential
      ),
    })

  test('signs and verifies a credential', async () => {
    const credential = await signCredential()

    expect(credential.securedCredential.proof).toMatchObject({
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-rdfc-2022',
      proofPurpose: 'assertionMethod',
      verificationMethod: issuerVerificationMethod,
    })
    expect(credential.securedCredential.proof).not.toHaveProperty('@context')

    const result = await agent.w3cV2Credentials.verifyCredential({ credential })
    expect(result.isValid).toBe(true)
  })

  test('does not verify a tampered credential', async () => {
    const credential = await signCredential()
    const securedCredential = credential.securedCredential as unknown as Record<string, unknown>
    securedCredential.credentialSubject = { id: holderVerificationMethod.split('#')[0], name: 'Mallory' }

    const result = await agent.w3cV2Credentials.verifyCredential({ credential })
    expect(result.isValid).toBe(false)
  })

  const signPresentation = (credential: Awaited<ReturnType<typeof signCredential>>) =>
    agent.w3cV2Credentials.signPresentation<ClaimFormat.DiVp>({
      format: ClaimFormat.DiVp,
      cryptosuite: 'eddsa-rdfc-2022',
      verificationMethod: holderVerificationMethod,
      challenge: 'f9ab4a0f-4e19-4b5b-bd4f-4d48a4a1e7a5',
      domain: 'verifier.example',
      presentation: new W3cV2Presentation({
        holder: holderVerificationMethod.split('#')[0],
        verifiableCredential: [credential],
      }),
    })

  test('signs and verifies a presentation of the credential', async () => {
    const credential = await signCredential()

    const presentation = await signPresentation(credential)

    expect(presentation.securedPresentation.proof).toMatchObject({
      cryptosuite: 'eddsa-rdfc-2022',
      proofPurpose: 'authentication',
      challenge: 'f9ab4a0f-4e19-4b5b-bd4f-4d48a4a1e7a5',
      domain: 'verifier.example',
    })

    const verify = (challenge: string, domain = 'verifier.example') =>
      agent.w3cV2Credentials.verifyPresentation({ presentation, challenge, domain })

    await expect(verify('f9ab4a0f-4e19-4b5b-bd4f-4d48a4a1e7a5')).resolves.toMatchObject({ isValid: true })
    await expect(verify('another-challenge')).resolves.toMatchObject({ isValid: false })
    await expect(verify('f9ab4a0f-4e19-4b5b-bd4f-4d48a4a1e7a5', 'other.example')).resolves.toMatchObject({
      isValid: false,
    })
  })

  test('does not verify a presentation of a tampered credential, even when the holder signed it', async () => {
    const credential = await signCredential()
    const securedCredential = credential.securedCredential as unknown as Record<string, unknown>
    securedCredential.credentialSubject = { id: holderVerificationMethod.split('#')[0], name: 'Mallory' }
    const presentation = await signPresentation(credential)

    const result = await agent.w3cV2Credentials.verifyPresentation({
      presentation,
      challenge: 'f9ab4a0f-4e19-4b5b-bd4f-4d48a4a1e7a5',
      domain: 'verifier.example',
    })
    expect(result.isValid).toBe(false)
  })
})
