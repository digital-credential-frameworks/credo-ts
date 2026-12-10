import nock from 'nock'
import {
  type CreateDidKidVerificationMethodReturn,
  createDidKidVerificationMethod,
  getAgentOptions,
} from '../../../../tests'
import { Agent } from '../../../agent/Agent'
import { JsonTransformer } from '../../../utils'
import { KnownJwaSignatureAlgorithms } from '../../kms'
import {
  ClaimFormat,
  CREDENTIALS_CONTEXT_V1_URL,
  W3cCredential,
  type W3cCredentialStatusOptions,
  W3cCredentialSubject,
  W3cPresentation,
  W3cV2Credential,
  W3cV2EnvelopedVerifiableCredential,
  W3cV2Presentation,
  w3cDate,
} from '../../vc'
import { purposes } from '../../vc/linked-data-proofs/adapters/jsonld-signatures-adapter'
import type { VerifyW3cCredentialStatusOptions, W3cCredentialStatusEntry } from '../../vc/W3cCredentialStatusVerifier'
import { BitstringStatusListError } from '../BitstringStatusListError'
import { BitstringStatusListModule } from '../BitstringStatusListModule'
import {
  BitstringStatusListModuleConfig,
  type BitstringStatusListModuleConfigOptions,
  type CustomBitstringStatusListFetcher,
} from '../BitstringStatusListModuleConfig'
import { BitstringStatusListService } from '../BitstringStatusListService'
import { encodeBitstringStatusList, setBitstringStatus } from '../bitstring'

const STATUS_CONTEXT_V1_URL = 'https://www.w3.org/ns/credentials/status/v1'
const MINIMUM_NUMBER_OF_ENTRIES = 131072

// Status list credentials by url, served by the custom fetcher
const statusListCredentials = new Map<string, string>()
const fetchedUrls: string[] = []

const customStatusListFetcher: CustomBitstringStatusListFetcher = async (url, { defaultFetcher }) => {
  fetchedUrls.push(url)
  return statusListCredentials.get(url) ?? defaultFetcher()
}

const agent = new Agent(
  getAgentOptions(
    'BitstringStatusListService',
    {},
    {},
    { bitstringStatusList: new BitstringStatusListModule({ customStatusListFetcher }) }
  )
)

function useConfig(options: BitstringStatusListModuleConfigOptions) {
  agent.context.dependencyManager.registerInstance(
    BitstringStatusListModuleConfig,
    new BitstringStatusListModuleConfig({ customStatusListFetcher, ...options })
  )
}

function encodedListWith(
  statuses: Record<number, number> = {},
  { statusSize = 1, numberOfEntries = MINIMUM_NUMBER_OF_ENTRIES } = {}
) {
  const bitstring = new Uint8Array(Math.ceil((numberOfEntries * statusSize) / 8))
  for (const [index, status] of Object.entries(statuses)) {
    setBitstringStatus(bitstring, Number(index), status, statusSize)
  }

  return encodeBitstringStatusList(bitstring)
}

let statusListNumber = 0
const newStatusListUrl = () => `https://status.example.com/lists/${++statusListNumber}`

function statusEntry(
  statusListCredential: string,
  statusListIndex: number,
  statusPurpose = 'revocation',
  properties: Record<string, unknown> = {}
): W3cCredentialStatusOptions {
  return {
    id: `${statusListCredential}#${statusListIndex}`,
    type: 'BitstringStatusListEntry',
    statusPurpose,
    statusListIndex: `${statusListIndex}`,
    statusListCredential,
    ...properties,
  }
}

interface StatusListCredentialOptions {
  issuer?: CreateDidKidVerificationMethodReturn
  // Signs with the key of another did than the issuer
  signer?: CreateDidKidVerificationMethodReturn
  statusPurpose?: string | string[]
  encodedList?: string
  type?: string[]
  validUntil?: string
}

describe('BitstringStatusListService', () => {
  let issuer: CreateDidKidVerificationMethodReturn
  let otherIssuer: CreateDidKidVerificationMethodReturn
  let holder: CreateDidKidVerificationMethodReturn

  function statusListCredential(url: string, options: StatusListCredentialOptions) {
    return {
      id: url,
      type: options.type ?? ['VerifiableCredential', 'BitstringStatusListCredential'],
      issuer: (options.issuer ?? issuer).did,
      credentialSubject: {
        id: `${url}#list`,
        type: 'BitstringStatusList',
        statusPurpose: options.statusPurpose ?? 'revocation',
        encodedList: options.encodedList ?? encodedListWith(),
      },
    }
  }

  // VCDM 1.1 status list credential with a Data Integrity proof
  async function publishLdpStatusList(options: StatusListCredentialOptions = {}) {
    const url = newStatusListUrl()
    const { credentialSubject, ...credential } = statusListCredential(url, options)
    const { id, ...claims } = credentialSubject

    const signed = await agent.w3cCredentials.signCredential<ClaimFormat.LdpVc>({
      format: ClaimFormat.LdpVc,
      proofType: 'Ed25519Signature2018',
      verificationMethod: (options.signer ?? options.issuer ?? issuer).kid,
      credential: new W3cCredential({
        ...credential,
        context: [CREDENTIALS_CONTEXT_V1_URL, STATUS_CONTEXT_V1_URL],
        issuanceDate: w3cDate(Date.now() - 60_000),
        expirationDate: options.validUntil,
        credentialSubject: new W3cCredentialSubject({ id, claims }),
      }),
    })

    statusListCredentials.set(url, JSON.stringify(JsonTransformer.toJSON(signed)))
    return url
  }

  // VCDM 1.1 status list credential as a JWT
  async function publishJwtStatusList(options: StatusListCredentialOptions = {}) {
    const url = newStatusListUrl()
    const { credentialSubject, ...credential } = statusListCredential(url, options)
    const { id, ...claims } = credentialSubject

    const signed = await agent.w3cCredentials.signCredential<ClaimFormat.JwtVc>({
      format: ClaimFormat.JwtVc,
      alg: KnownJwaSignatureAlgorithms.EdDSA,
      verificationMethod: (options.signer ?? options.issuer ?? issuer).kid,
      credential: new W3cCredential({
        ...credential,
        context: [CREDENTIALS_CONTEXT_V1_URL, STATUS_CONTEXT_V1_URL],
        issuanceDate: w3cDate(Date.now() - 60_000),
        expirationDate: options.validUntil,
        credentialSubject: new W3cCredentialSubject({ id, claims }),
      }),
    })

    statusListCredentials.set(url, signed.serializedJwt)
    return url
  }

  // VCDM 2.0 status list credential as a JWT
  async function publishV2JwtStatusList(options: StatusListCredentialOptions = {}) {
    const url = newStatusListUrl()

    const signed = await agent.w3cV2Credentials.signCredential<ClaimFormat.JwtW3cVc>({
      format: ClaimFormat.JwtW3cVc,
      alg: KnownJwaSignatureAlgorithms.EdDSA,
      verificationMethod: (options.signer ?? options.issuer ?? issuer).kid,
      credential: new W3cV2Credential({
        ...statusListCredential(url, options),
        validFrom: w3cDate(Date.now() - 60_000),
        validUntil: options.validUntil,
      }),
    })

    statusListCredentials.set(url, signed.encoded)
    return url
  }

  function verifyCredentialStatus(
    credentialStatus: W3cCredentialStatusEntry | W3cCredentialStatusEntry[],
    credentialIssuerId = issuer.did,
    trustedIssuers?: VerifyW3cCredentialStatusOptions['trustedIssuers']
  ) {
    return agent.dependencyManager
      .resolve(BitstringStatusListService)
      .verifyCredentialStatus(agent.context, { credentialIssuerId, credentialStatus, trustedIssuers })
  }

  function expectStatusError(
    result: { isValid: boolean; error?: Error },
    reason: BitstringStatusListError['reason'],
    message: string | RegExp
  ) {
    expect(result.isValid).toBe(false)
    expect(result.error).toBeInstanceOf(BitstringStatusListError)
    expect((result.error as BitstringStatusListError).reason).toBe(reason)
    expect(result.error?.message).toMatch(message)
  }

  beforeAll(async () => {
    nock.disableNetConnect()
    await agent.initialize()

    issuer = await createDidKidVerificationMethod(agent.context)
    otherIssuer = await createDidKidVerificationMethod(agent.context)
    holder = await createDidKidVerificationMethod(agent.context)

    // Trusted explicitly, so the tests don't depend on what is trusted by default
    agent.context.config.setTrustedIssuersForVerification(async (_agentContext, { signer }) =>
      signer.method === 'did'
        ? { trustedIssuers: [issuer.did, otherIssuer.did].map((issuance) => ({ method: 'did' as const, issuance })) }
        : undefined
    )
  })

  afterEach(() => {
    useConfig({})
    fetchedUrls.length = 0
    nock.cleanAll()
  })

  afterAll(async () => {
    nock.enableNetConnect()
    await agent.shutdown()
  })

  describe('verifyCredentialStatus', () => {
    test.each([
      ['ldp_vc', publishLdpStatusList],
      ['jwt_vc', publishJwtStatusList],
      ['VCDM 2.0 jwt', publishV2JwtStatusList],
    ])('verifies the status in a %s status list credential', async (_, publishStatusList) => {
      const url = await publishStatusList({ encodedList: encodedListWith({ 7: 1 }) })

      expect(await verifyCredentialStatus(statusEntry(url, 6))).toEqual({ isValid: true })
      expectStatusError(await verifyCredentialStatus(statusEntry(url, 7)), 'revoked', 'The credential is revoked')
    })

    test('fails when the credential is suspended', async () => {
      const url = await publishV2JwtStatusList({ statusPurpose: 'suspension', encodedList: encodedListWith({ 3: 1 }) })

      expect(await verifyCredentialStatus(statusEntry(url, 4, 'suspension'))).toEqual({ isValid: true })
      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 3, 'suspension')),
        'suspended',
        'The credential is suspended'
      )
    })

    test('verifies an entry against a status list with more than one status purpose', async () => {
      const url = await publishV2JwtStatusList({
        statusPurpose: ['revocation', 'suspension'],
        encodedList: encodedListWith({ 3: 1 }),
      })

      expectStatusError(await verifyCredentialStatus(statusEntry(url, 3, 'suspension')), 'suspended', 'suspended')
    })

    test('reads statuses of more than one bit and adds the status message to the error', async () => {
      const url = await publishV2JwtStatusList({ encodedList: encodedListWith({ 5: 2 }, { statusSize: 2 }) })
      const statusMessage = [
        { status: '0x0', message: 'valid' },
        { status: '0x1', message: 'revoked by the holder' },
        { status: '0x2', message: 'revoked by the issuer' },
        { status: '0x3', message: 'other' },
      ]

      expect(await verifyCredentialStatus(statusEntry(url, 4, 'revocation', { statusSize: 2, statusMessage }))).toEqual(
        { isValid: true }
      )
      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 5, 'revocation', { statusSize: 2, statusMessage })),
        'revoked',
        'The credential is revoked (status 0x2: revoked by the issuer)'
      )
    })

    test('fetches a status list that more than one entry references once, and returns the most severe status', async () => {
      const url = await publishV2JwtStatusList({ encodedList: encodedListWith({ 1: 1 }) })
      const suspensionUrl = await publishV2JwtStatusList({
        statusPurpose: 'suspension',
        encodedList: encodedListWith({ 1: 1, 2: 1 }),
      })

      expectStatusError(
        await verifyCredentialStatus([
          { type: 'StatusList2021Entry' },
          statusEntry(suspensionUrl, 1, 'suspension'),
          statusEntry(url, 1),
          statusEntry(url, 2),
        ]),
        'revoked',
        'The credential is revoked'
      )
      expect(fetchedUrls).toEqual([suspensionUrl, url])

      expectStatusError(
        await verifyCredentialStatus([statusEntry(url, 2), statusEntry(suspensionUrl, 2, 'suspension')]),
        'suspended',
        'The credential is suspended'
      )
    })

    test('skips entries with the refresh or message status purpose', async () => {
      const url = newStatusListUrl()

      expect(
        await verifyCredentialStatus([
          statusEntry(url, 1, 'refresh'),
          statusEntry(url, 1, 'message', {
            statusSize: 1,
            statusMessage: [
              { status: '0x0', message: 'no message' },
              { status: '0x1', message: 'a message' },
            ],
          }),
        ])
      ).toEqual({ isValid: true })
      expect(fetchedUrls).toEqual([])
    })

    test('fails for a status type other than BitstringStatusListEntry', async () => {
      expectStatusError(
        await verifyCredentialStatus({ type: 'StatusList2021Entry', statusListIndex: '1' }),
        'unverifiable',
        "Credential status type 'StatusList2021Entry' is not supported. Only 'BitstringStatusListEntry' is supported"
      )
    })

    test('fails for an unknown status purpose', async () => {
      const url = await publishV2JwtStatusList()

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1, 'archival')),
        'unverifiable',
        "Status purpose 'archival' is not supported"
      )
      expect(fetchedUrls).toEqual([])
    })

    test('fails for an invalid entry', async () => {
      expectStatusError(
        await verifyCredentialStatus(statusEntry(newStatusListUrl(), 1, 'revocation', { statusListIndex: '1.0' })),
        'unverifiable',
        /^Invalid BitstringStatusListEntry in the credentialStatus\. .*statusListIndex/s
      )
    })

    test('fails when the status purpose of the status list is different', async () => {
      const url = await publishV2JwtStatusList({ statusPurpose: 'revocation' })

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1, 'suspension')),
        'unverifiable',
        `The status list credential '${url}' has status purpose 'revocation', not 'suspension'`
      )
    })

    test('fails when the index is out of range of the status list', async () => {
      const url = await publishV2JwtStatusList()

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, MINIMUM_NUMBER_OF_ENTRIES)),
        'unverifiable',
        `Unable to read the status at statusListIndex ${MINIMUM_NUMBER_OF_ENTRIES}. The index ${MINIMUM_NUMBER_OF_ENTRIES} is out of range`
      )
    })

    test('fails when the status list has fewer entries than the minimum, which can be lowered', async () => {
      const url = await publishV2JwtStatusList({ encodedList: encodedListWith({ 1: 1 }, { numberOfEntries: 1024 }) })

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1)),
        'unverifiable',
        `The status list credential '${url}' has 1024 entries, fewer than the minimum of 131072`
      )

      useConfig({ minimumNumberOfEntries: 1024 })
      expectStatusError(await verifyCredentialStatus(statusEntry(url, 1)), 'revoked', 'The credential is revoked')
    })

    test('counts the entries of a status list in statuses, not bits', async () => {
      const url = await publishV2JwtStatusList({ encodedList: encodedListWith({}, { numberOfEntries: 65536 * 2 }) })
      const statusMessage = [
        { status: '0x0', message: 'valid' },
        { status: '0x1', message: 'revoked' },
        { status: '0x2', message: 'revoked' },
        { status: '0x3', message: 'revoked' },
      ]

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1, 'revocation', { statusSize: 2, statusMessage })),
        'unverifiable',
        'has 65536 entries, fewer than the minimum of 131072'
      )
    })

    test('fails when the status list is issued by another issuer, unless that is allowed', async () => {
      const url = await publishV2JwtStatusList({ issuer: otherIssuer })
      const trustBothIssuers = vi.fn(async () =>
        [issuer.did, otherIssuer.did].map((issuance) => ({ method: 'did' as const, issuance }))
      )

      // Rejected before the list is verified, so the callback isn't called for it
      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1), issuer.did, trustBothIssuers),
        'unverifiable',
        `The status list credential '${url}' names '${otherIssuer.did}' as its issuer, not the credential issuer '${issuer.did}'`
      )
      expect(trustBothIssuers).not.toHaveBeenCalled()

      useConfig({ requireSameIssuer: false })
      expect(await verifyCredentialStatus(statusEntry(url, 1), issuer.did, trustBothIssuers)).toEqual({ isValid: true })
      expect(trustBothIssuers).toHaveBeenCalled()

      // The other issuer still has to be trusted
      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1), issuer.did, [{ method: 'did', issuance: issuer.did }]),
        'unverifiable',
        `Signer did ${otherIssuer.did} is not trusted`
      )
    })

    test('trusts a status list of the credential issuer without calling a trustedIssuers callback', async () => {
      const url = await publishLdpStatusList({ encodedList: encodedListWith({ 1: 1 }) })
      const trustNoIssuers = vi.fn(async () => [])

      expect(await verifyCredentialStatus(statusEntry(url, 0), issuer.did, trustNoIssuers)).toEqual({ isValid: true })
      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1), issuer.did, trustNoIssuers),
        'revoked',
        'The credential is revoked'
      )
      expect(trustNoIssuers).not.toHaveBeenCalled()

      // A list of trusted issuers applies as given
      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 0), issuer.did, []),
        'unverifiable',
        `Signer did ${issuer.did} is not trusted`
      )
    })

    test.each([
      ['ldp_vc', publishLdpStatusList, () => `does not match the credential issuer did '${issuer.did}'`],
      ['jwt_vc', publishJwtStatusList, () => `JWT is signed by '${otherIssuer.did}', but its 'iss' is '${issuer.did}'`],
      [
        'VCDM 2.0 jwt',
        publishV2JwtStatusList,
        () => `JWT is signed by '${otherIssuer.did}', but its 'iss' is '${issuer.did}'`,
      ],
    ])(
      'fails when a %s status list names the credential issuer but is signed by another did',
      async (_, publishStatusList, reason) => {
        const url = await publishStatusList({ signer: otherIssuer })

        expectStatusError(await verifyCredentialStatus(statusEntry(url, 1)), 'unverifiable', reason())

        useConfig({ requireSameIssuer: false })
        expectStatusError(await verifyCredentialStatus(statusEntry(url, 1)), 'unverifiable', reason())
      }
    )

    test('fails when the status list credential is not a BitstringStatusListCredential', async () => {
      const url = await publishV2JwtStatusList({ type: ['VerifiableCredential'] })

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1)),
        'unverifiable',
        `The credential at '${url}' is not a BitstringStatusListCredential`
      )
    })

    test('fails when the proof of the status list credential is not valid', async () => {
      const url = await publishLdpStatusList({ encodedList: encodedListWith({ 1: 1 }) })

      // Unrevokes the credential without signing the status list again
      const tampered = JSON.parse(statusListCredentials.get(url) as string)
      tampered.credentialSubject.encodedList = encodedListWith()
      statusListCredentials.set(url, JSON.stringify(tampered))

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1)),
        'unverifiable',
        `The status list credential '${url}' is not valid.`
      )
    })

    test.each([
      ['ldp_vc', publishLdpStatusList],
      ['jwt_vc', publishJwtStatusList],
      ['VCDM 2.0 jwt', publishV2JwtStatusList],
    ])('fails when the %s status list credential has expired', async (_, publishStatusList) => {
      // Further in the past than the clock skew the agent allows
      const url = await publishStatusList({ validUntil: w3cDate(Date.now() - 60 * 60 * 1000) })

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1)),
        'unverifiable',
        `The status list credential '${url}' is not valid.`
      )
    })

    test('fails when the status list credential cannot be parsed', async () => {
      const url = newStatusListUrl()
      statusListCredentials.set(url, JSON.stringify({ '@context': ['https://example.com/context'] }))

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1)),
        'unverifiable',
        `Unable to parse the status list credential '${url}'. The @context must start with`
      )
    })

    test('fails when the status list credential cannot be fetched', async () => {
      const url = newStatusListUrl()
      nock('https://status.example.com').get(new URL(url).pathname).reply(404)

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1)),
        'unverifiable',
        `Unable to fetch the status list credential '${url}'. Received a response with status 404`
      )
    })
  })

  describe('default fetcher', () => {
    test('fetches the status list credential over https', async () => {
      const url = await publishV2JwtStatusList({ encodedList: encodedListWith({ 1: 1 }) })
      const statusListCredential = statusListCredentials.get(url) as string
      statusListCredentials.delete(url)

      const scope = nock('https://status.example.com', {
        reqheaders: { accept: (accept) => accept?.startsWith('application/vc, application/vc+jwt') === true },
      })
        .get(new URL(url).pathname)
        .reply(200, statusListCredential, { 'Content-Type': 'application/vc+jwt' })

      expectStatusError(await verifyCredentialStatus(statusEntry(url, 1)), 'revoked', 'The credential is revoked')
      expect(scope.isDone()).toBe(true)
    })

    test('fails for a url that is not https', async () => {
      expectStatusError(
        await verifyCredentialStatus(statusEntry('http://status.example.com/lists/1', 1)),
        'unverifiable',
        "Unable to fetch the status list credential 'http://status.example.com/lists/1'. Only https urls are supported"
      )
    })

    test('does not follow redirects', async () => {
      const url = newStatusListUrl()
      nock('https://status.example.com')
        .get(new URL(url).pathname)
        .reply(302, '', { Location: 'https://status.example.com/other' })
      const redirectTarget = nock('https://status.example.com').get('/other').reply(200, '{}')

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1)),
        'unverifiable',
        `Unable to fetch the status list credential '${url}'. fetch failed`
      )
      expect(redirectTarget.isDone()).toBe(false)
    })

    test('rejects a response from a fetch that followed a redirect', async () => {
      const url = newStatusListUrl()
      const response = new Response('{}')
      Object.defineProperties(response, {
        redirected: { value: true },
        url: { value: 'https://status.example.com/other' },
      })
      const fetchSpy = vi.spyOn(agent.context.config, 'fetch').mockResolvedValueOnce(response)

      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1)),
        'unverifiable',
        `Unable to fetch the status list credential '${url}'. Redirects are not followed, and the response came from 'https://status.example.com/other'`
      )
      expect(fetchSpy).toHaveBeenCalledWith(url, expect.objectContaining({ redirect: 'error' }))
      fetchSpy.mockRestore()
    })

    test('fails when the status list credential is larger than the limit', async () => {
      const url = newStatusListUrl()
      nock('https://status.example.com').get(new URL(url).pathname).reply(200, 'a'.repeat(2048))

      useConfig({ maxStatusListBytes: 1024 })
      expectStatusError(
        await verifyCredentialStatus(statusEntry(url, 1)),
        'unverifiable',
        `Unable to fetch the status list credential '${url}'. Response exceeded limit of 1024 bytes`
      )
    })
  })

  describe('verifying credentials', () => {
    async function issueLdpCredential(credentialStatus: W3cCredentialStatusOptions | W3cCredentialStatusOptions[]) {
      return agent.w3cCredentials.signCredential<ClaimFormat.LdpVc>({
        format: ClaimFormat.LdpVc,
        proofType: 'Ed25519Signature2018',
        verificationMethod: issuer.kid,
        credential: new W3cCredential({
          context: [CREDENTIALS_CONTEXT_V1_URL, STATUS_CONTEXT_V1_URL],
          type: ['VerifiableCredential'],
          issuer: issuer.did,
          issuanceDate: w3cDate(Date.now() - 60_000),
          credentialSubject: new W3cCredentialSubject({ id: holder.did }),
          credentialStatus,
        }),
      })
    }

    async function issueV2JwtCredential(credentialStatus: W3cCredentialStatusOptions) {
      return agent.w3cV2Credentials.signCredential<ClaimFormat.JwtW3cVc>({
        format: ClaimFormat.JwtW3cVc,
        alg: KnownJwaSignatureAlgorithms.EdDSA,
        verificationMethod: issuer.kid,
        credential: new W3cV2Credential({
          type: ['VerifiableCredential'],
          issuer: issuer.did,
          validFrom: w3cDate(Date.now() - 60_000),
          credentialSubject: { id: holder.did },
          credentialStatus,
        }),
      })
    }

    test('verifies the status of an ldp_vc credential by default', async () => {
      const url = await publishLdpStatusList({ encodedList: encodedListWith({ 2: 1 }) })

      const credential = await issueLdpCredential(statusEntry(url, 1))
      expect(await agent.w3cCredentials.verifyCredential({ credential })).toEqual({
        isValid: true,
        validations: { vcJs: expect.objectContaining({ isValid: true }), credentialStatus: { isValid: true } },
      })

      const revokedCredential = await issueLdpCredential(statusEntry(url, 2))
      const result = await agent.w3cCredentials.verifyCredential({ credential: revokedCredential })
      expect(result.isValid).toBe(false)
      expect(result.validations.vcJs?.isValid).toBe(true)
      expectStatusError(
        result.validations.credentialStatus ?? { isValid: true },
        'revoked',
        'The credential is revoked'
      )
      expect(result.error).toBe(result.validations.credentialStatus?.error)

      expect(
        await agent.w3cCredentials.verifyCredential({ credential: revokedCredential, verifyCredentialStatus: false })
      ).toMatchObject({ isValid: true, validations: { vcJs: { isValid: true } } })
    })

    test('asks a trustedIssuers callback about the credential, not about its status list', async () => {
      const url = await publishLdpStatusList()
      const credential = await issueLdpCredential(statusEntry(url, 1))
      const trustedIssuers = vi.fn(async () => [{ method: 'did' as const, issuance: issuer.did }])

      expect(await agent.w3cCredentials.verifyCredential({ credential, trustedIssuers })).toMatchObject({
        isValid: true,
        validations: { credentialStatus: { isValid: true } },
      })
      expect(trustedIssuers).toHaveBeenCalledTimes(1)
      expect(trustedIssuers).toHaveBeenCalledWith(
        expect.objectContaining({ verification: { type: 'credential', credential } })
      )
    })

    test('does not verify the status of an ldp_vc credential whose proof is not valid', async () => {
      const url = await publishLdpStatusList()
      const credential = await issueLdpCredential(statusEntry(url, 1))
      credential.credentialSubject = new W3cCredentialSubject({ id: issuer.did })
      fetchedUrls.length = 0

      const result = await agent.w3cCredentials.verifyCredential({ credential })

      expect(result.isValid).toBe(false)
      expect(result.validations.credentialStatus).toBeUndefined()
      expect(fetchedUrls).toEqual([])
    })

    test('verifies the status of the credentials in an ldp_vp presentation', async () => {
      const url = await publishLdpStatusList({ encodedList: encodedListWith({ 2: 1 }) })
      const signPresentation = async (credentialStatus: W3cCredentialStatusOptions) =>
        agent.w3cCredentials.signPresentation<ClaimFormat.LdpVp>({
          format: ClaimFormat.LdpVp,
          proofType: 'Ed25519Signature2018',
          verificationMethod: holder.kid,
          proofPurpose: new purposes.AuthenticationProofPurpose({ challenge: 'challenge' }),
          challenge: 'challenge',
          presentation: new W3cPresentation({
            holder: holder.did,
            verifiableCredential: [await issueLdpCredential(credentialStatus)],
          }),
        })

      const result = await agent.w3cCredentials.verifyPresentation({
        presentation: await signPresentation(statusEntry(url, 1)),
        challenge: 'challenge',
      })
      expect(result.isValid).toBe(true)
      expect(result.validations.credentials).toEqual([
        {
          isValid: true,
          validations: { credentialSubjectAuthentication: { isValid: true }, credentialStatus: { isValid: true } },
        },
      ])

      const revokedResult = await agent.w3cCredentials.verifyPresentation({
        presentation: await signPresentation(statusEntry(url, 2)),
        challenge: 'challenge',
      })
      expect(revokedResult.isValid).toBe(false)
      expect(revokedResult.validations.credentials?.[0].isValid).toBe(false)
      expectStatusError(
        revokedResult.validations.credentials?.[0].validations.credentialStatus ?? { isValid: true },
        'revoked',
        'The credential is revoked'
      )
      expect(revokedResult.error?.message).toBe('The credential is revoked')
    })

    test('verifies the status of a jwt_vc credential by default', async () => {
      const url = await publishJwtStatusList({ encodedList: encodedListWith({ 2: 1 }) })
      const issueJwtCredential = (credentialStatus: W3cCredentialStatusOptions) =>
        agent.w3cCredentials.signCredential<ClaimFormat.JwtVc>({
          format: ClaimFormat.JwtVc,
          alg: KnownJwaSignatureAlgorithms.EdDSA,
          verificationMethod: issuer.kid,
          credential: new W3cCredential({
            context: [CREDENTIALS_CONTEXT_V1_URL, STATUS_CONTEXT_V1_URL],
            type: ['VerifiableCredential'],
            issuer: issuer.did,
            issuanceDate: w3cDate(Date.now() - 60_000),
            credentialSubject: new W3cCredentialSubject({ id: holder.did }),
            credentialStatus,
          }),
        })

      const result = await agent.w3cCredentials.verifyCredential({
        credential: await issueJwtCredential(statusEntry(url, 1)),
      })
      expect(result.isValid).toBe(true)
      expect(result.validations.credentialStatus).toEqual({ isValid: true })

      const revokedResult = await agent.w3cCredentials.verifyCredential({
        credential: await issueJwtCredential(statusEntry(url, 2)),
      })
      expect(revokedResult.isValid).toBe(false)
      expectStatusError(
        revokedResult.validations.credentialStatus ?? { isValid: true },
        'revoked',
        'The credential is revoked'
      )
    })

    test('verifies the status of a VCDM 2.0 credential when verifyCredentialStatus is enabled', async () => {
      const url = await publishV2JwtStatusList({ encodedList: encodedListWith({ 2: 1 }) })
      const credential = await issueV2JwtCredential(statusEntry(url, 2))

      expect(await agent.w3cV2Credentials.verifyCredential({ credential })).toMatchObject({
        isValid: true,
        validations: { credentialStatus: { isValid: true } },
      })
      expect(fetchedUrls).toEqual([])

      const result = await agent.w3cV2Credentials.verifyCredential({ credential, verifyCredentialStatus: true })
      expect(result.isValid).toBe(false)
      expectStatusError(
        result.validations.credentialStatus ?? { isValid: true },
        'revoked',
        'The credential is revoked'
      )
    })

    test('verifies the status of the credentials in a VCDM 2.0 presentation when verifyCredentialStatus is enabled', async () => {
      const url = await publishV2JwtStatusList({ encodedList: encodedListWith({ 2: 1 }) })
      const presentation = await agent.w3cV2Credentials.signPresentation<ClaimFormat.JwtW3cVp>({
        format: ClaimFormat.JwtW3cVp,
        challenge: 'challenge',
        domain: 'example.com',
        presentation: new W3cV2Presentation({
          holder: holder.did,
          verifiableCredential: [
            W3cV2EnvelopedVerifiableCredential.fromVerifiableCredential(
              await issueV2JwtCredential(statusEntry(url, 2))
            ),
          ],
        }),
      })

      const verifyOptions = { presentation, challenge: 'challenge', domain: 'example.com' }
      expect((await agent.w3cV2Credentials.verifyPresentation(verifyOptions)).isValid).toBe(true)

      const result = await agent.w3cV2Credentials.verifyPresentation({ ...verifyOptions, verifyCredentialStatus: true })
      expect(result.isValid).toBe(false)
      expect(result.credentialEntries).toHaveLength(1)
      expectStatusError(
        result.credentialEntries?.[0].validations.credentialStatus ?? { isValid: true },
        'revoked',
        'The credential is revoked'
      )
    })
  })
})
