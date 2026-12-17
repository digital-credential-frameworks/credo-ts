import { Optionality } from '@sphereon/pex-models'

import { getAgentOptions } from '../../../../tests'
import { Agent } from '../../../agent/Agent'
import { PublicJwk } from '../../kms'
import { X509Certificate, X509Service } from '../../x509'
import { Mdoc } from '../Mdoc'
import { MdocDeviceResponse } from '../MdocDeviceResponse'

const getNextMonth = () => {
  const now = new Date()
  let nextMonth = new Date(now.getFullYear(), now.getMonth() + 1, 1)
  if (now.getMonth() === 11) {
    nextMonth = new Date(now.getFullYear() + 1, 0, 1)
  }
  return nextMonth
}

describe('mdoc device-response test', () => {
  const agent = new Agent(getAgentOptions('mdoc-test-agent', {}))
  beforeAll(async () => {
    await agent.initialize()
  })

  test('can limit the disclosure', async () => {
    const holderKey = await agent.kms.createKey({
      type: {
        kty: 'EC',
        crv: 'P-256',
      },
    })

    const issuerKey = await agent.kms.createKey({
      type: {
        kty: 'EC',
        crv: 'P-256',
      },
    })

    const currentDate = new Date()
    currentDate.setDate(currentDate.getDate() - 1)
    const nextDay = new Date(currentDate)
    nextDay.setDate(currentDate.getDate() + 2)

    const certificate = await X509Service.createCertificate(agent.context, {
      issuer: 'CN=credo',
      authorityKey: PublicJwk.fromPublicJwk(issuerKey.publicJwk),
      validity: {
        notBefore: currentDate,
        notAfter: nextDay,
      },
    })

    const mdoc = await Mdoc.sign(agent.context, {
      docType: 'org.iso.18013.5.1.mDL',
      validityInfo: { validUntil: getNextMonth() },
      holderKey: PublicJwk.fromPublicJwk(holderKey.publicJwk),
      namespaces: {
        hello: {
          world: 'from-mdoc',
          secret: 'value',
          nicer: 'dicer',
        },
      },
      issuerCertificate: certificate,
    })

    const limitedDisclosedPayload = await MdocDeviceResponse.limitDisclosureToInputDescriptor(agent.context, {
      mdoc,
      inputDescriptor: {
        id: mdoc.docType,
        format: {
          mso_mdoc: {
            alg: ['ES256'],
          },
        },
        constraints: {
          limit_disclosure: Optionality.Required,
          fields: [
            {
              path: ["$['hello']['world']"],
              intent_to_retain: true,
            },
            {
              path: ["$['hello']['nicer']"],
              intent_to_retain: false,
            },
          ],
        },
      },
    })

    expect(limitedDisclosedPayload).toStrictEqual({
      hello: {
        world: 'from-mdoc',
        nicer: 'dicer',
      },
    })
  })

  describe('verify with getTrustedIssuersForVerification', () => {
    const createIssuerCertificate = async () => {
      const issuerKey = await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
      const notBefore = new Date()
      notBefore.setDate(notBefore.getDate() - 1)
      const notAfter = new Date()
      notAfter.setDate(notAfter.getDate() + 1)

      return X509Service.createCertificate(agent.context, {
        issuer: {
          countryName: 'DE',
          commonName: 'Credo',
        },
        authorityKey: PublicJwk.fromPublicJwk(issuerKey.publicJwk),
        validity: { notBefore, notAfter },
      })
    }

    const signMdoc = async (issuerCertificate: X509Certificate) => {
      const holderKey = await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
      return Mdoc.sign(agent.context, {
        docType: 'org.iso.18013.5.1.mDL',
        validityInfo: { validUntil: getNextMonth() },
        holderKey: PublicJwk.fromPublicJwk(holderKey.publicJwk),
        namespaces: { hello: { world: 'from-mdoc' } },
        issuerCertificate,
      })
    }

    afterEach(() => {
      agent.context.config.setTrustedIssuersForVerification(undefined)
    })

    test('accepts an mdoc whose issuer certificate is returned as a trusted issuer', async () => {
      const certificate = await createIssuerCertificate()
      const mdoc = await signMdoc(certificate)

      agent.context.config.setTrustedIssuersForVerification(async () => ({
        trustedIssuers: [{ method: 'x509', issuance: [certificate.toString('base64')] }],
      }))

      const result = await mdoc.verify(agent.context)
      expect(result.isValid).toBe(true)
    })

    test('rejects an mdoc when a different certificate is trusted', async () => {
      const certificate = await createIssuerCertificate()
      const otherCertificate = await createIssuerCertificate()
      const mdoc = await signMdoc(certificate)

      agent.context.config.setTrustedIssuersForVerification(async () => ({
        trustedIssuers: [{ method: 'x509', issuance: [otherCertificate.toString('base64')] }],
      }))

      const result = await mdoc.verify(agent.context)
      expect(result).toEqual({
        isValid: false,
        error: 'No trusted certificate was found while validating the X.509 chain',
      })
    })

    test('returning an empty trusted issuers array hard-rejects the mdoc', async () => {
      const certificate = await createIssuerCertificate()
      const mdoc = await signMdoc(certificate)

      agent.context.config.setTrustedIssuersForVerification(async () => ({ trustedIssuers: [] }))

      const result = await mdoc.verify(agent.context)
      expect(result).toEqual({
        isValid: false,
        error: 'No trusted certificates found. Cannot verify issuer signature.',
      })
    })
  })
})
