import type { Checked, PresentationSignCallBackParams, Validated } from '@animo-id/pex'
import { PEX, PresentationSubmissionLocation, Status } from '@animo-id/pex'
import { PEVersion } from '@animo-id/pex/dist/main/lib/index.js'
import type {
  OriginalVerifiableCredential as SphereonOriginalVerifiableCredential,
  OriginalVerifiablePresentation as SphereonOriginalVerifiablePresentation,
} from '@animo-id/pex/dist/main/lib/types/PexCredentialMapper'
import type { InputDescriptorV2 } from '@sphereon/pex-models'
import type {
  W3CVerifiablePresentation as SphereonW3cVerifiablePresentation,
  W3CVerifiablePresentation,
} from '@sphereon/ssi-types'
import type { AgentContext } from '../../agent'
import { CredoError } from '../../error'
import type { Query } from '../../storage/StorageService'
import { JsonTransformer } from '../../utils'
import type { VerificationMethod } from '../dids'
import { DidsApi, getPublicJwkFromVerificationMethod } from '../dids'
import { getJwkHumanDescription } from '../kms'
import type { W3cCredentialRecord, W3cVerifiablePresentation } from '../vc'
import {
  ClaimFormat,
  SignatureSuiteRegistry,
  W3cCredentialRepository,
  W3cCredentialService,
  W3cJsonLdVerifiablePresentation,
  W3cJwtVerifiablePresentation,
  W3cPresentation,
} from '../vc'
import { ANONCREDS_W3C_CREDENTIAL_CRYPTOSUITE } from '../vc/anoncreds-w3c-credential'
import { purposes } from '../vc/linked-data-proofs/adapters/jsonld-signatures-adapter'
import { DifPresentationExchangeError } from './DifPresentationExchangeError'
import type { IAnonCredsW3cCredentialService } from './IAnonCredsW3cCredentialService'
import type {
  DifPexCredentialsForRequest,
  DifPexInputDescriptorToCredentials,
  DifPresentationExchangeDefinition,
  DifPresentationExchangeDefinitionV1,
  DifPresentationExchangeDefinitionV2,
  DifPresentationExchangeSubmission,
} from './models'
import { getCredentialsForRequest } from './utils/credentialSelection'

interface PresentationToCreate {
  claimFormat: ClaimFormat.JwtVp | ClaimFormat.LdpVp
  // Signs the presentation. AnonCreds credentials can have no subject id.
  subjectId?: string
  verifiableCredentials: Array<{ credential: W3cCredentialRecord; inputDescriptorId: string }>
}

export interface DifPresentationExchangeServiceOptions {
  /**
   * Presents and verifies AnonCreds credentials as W3C presentations. Without it, stored AnonCreds credentials are
   * not offered for a presentation definition and cannot be presented.
   */
  anonCreds?: IAnonCredsW3cCredentialService
}

/**
 * @todo create a public api for using dif presentation exchange
 */
export class DifPresentationExchangeService {
  private pex = new PEX()

  public constructor(private options: DifPresentationExchangeServiceOptions = {}) {}

  public async getCredentialsForRequest(
    agentContext: AgentContext,
    presentationDefinition: DifPresentationExchangeDefinition
  ): Promise<DifPexCredentialsForRequest> {
    const credentialRecords = await this.queryCredentialForPresentationDefinition(agentContext, presentationDefinition)
    const presentableCredentialRecords = this.options.anonCreds
      ? credentialRecords
      : credentialRecords.filter(({ firstCredential }) => {
          if (firstCredential.claimFormat !== ClaimFormat.LdpVc) return true
          return !firstCredential.anonCredsW3cCredentialCryptosuites.includes(ANONCREDS_W3C_CREDENTIAL_CRYPTOSUITE)
        })
    return getCredentialsForRequest(this.pex, presentationDefinition, presentableCredentialRecords)
  }

  /**
   * Selects the credentials to use based on the output from `getCredentialsForRequest`
   * Use this method if you don't want to manually select the credentials yourself.
   */
  public selectCredentialsForRequest(
    credentialsForRequest: DifPexCredentialsForRequest
  ): DifPexInputDescriptorToCredentials {
    if (!credentialsForRequest.areRequirementsSatisfied) {
      throw new CredoError('Could not find the required credentials for the presentation submission')
    }

    const credentials: DifPexInputDescriptorToCredentials = {}

    for (const requirement of credentialsForRequest.requirements) {
      // Take needsCount entries from the submission entry
      for (const submission of requirement.submissionEntry.slice(0, requirement.needsCount)) {
        if (!credentials[submission.inputDescriptorId]) {
          credentials[submission.inputDescriptorId] = []
        }

        // We pick the first matching VC if we are auto-selecting
        credentials[submission.inputDescriptorId].push(submission.verifiableCredentials[0])
      }
    }

    return credentials
  }

  public validatePresentationDefinition(presentationDefinition: DifPresentationExchangeDefinition) {
    const validation = PEX.validateDefinition(presentationDefinition)
    const errorMessages = this.formatValidated(validation)

    if (errorMessages.length > 0) {
      throw new DifPresentationExchangeError('Invalid presentation definition', { additionalMessages: errorMessages })
    }
  }

  public validatePresentationSubmission(presentationSubmission: DifPresentationExchangeSubmission) {
    const validation = PEX.validateSubmission(presentationSubmission)
    const errorMessages = this.formatValidated(validation)
    if (errorMessages.length > 0) {
      throw new DifPresentationExchangeError('Invalid presentation submission', { additionalMessages: errorMessages })
    }
  }

  /**
   * Validates a presentation against the presentation definition, using the presentation submission it contains.
   */
  public validatePresentation(
    presentationDefinition: DifPresentationExchangeDefinition,
    presentation: W3cVerifiablePresentation
  ) {
    // pex only finds a submission at the top level of a JWT payload, but a jwt_vp carries it in the vp claim.
    // Pass it in with the vp prefix that pex adds to the paths of a submission it finds itself.
    const jwtVpSubmission =
      presentation.claimFormat === ClaimFormat.JwtVp
        ? presentation.presentation.toJSON().presentation_submission
        : undefined

    const result = this.pex.evaluatePresentation(
      presentationDefinition,
      presentation.encoded as SphereonOriginalVerifiablePresentation,
      {
        ...(this.options.anonCreds && {
          limitDisclosureSignatureSuites: [`DataIntegrityProof.${ANONCREDS_W3C_CREDENTIAL_CRYPTOSUITE}`],
        }),
        ...(jwtVpSubmission && {
          presentationSubmission: {
            ...jwtVpSubmission,
            descriptor_map: jwtVpSubmission.descriptor_map.map((descriptor) => ({
              ...descriptor,
              path: descriptor.path.startsWith('$.vp') ? descriptor.path : descriptor.path.replace('$.', '$.vp.'),
            })),
          },
          presentationSubmissionLocation: PresentationSubmissionLocation.PRESENTATION,
        }),
      }
    )

    if (result.areRequiredCredentialsPresent === Status.ERROR) {
      const errorMessages = this.formatValidated(result.errors)
      throw new DifPresentationExchangeError('Invalid presentation', { additionalMessages: errorMessages })
    }
  }

  private formatValidated(v?: Checked[] | Validated) {
    const validated = Array.isArray(v) ? v : v ? [v] : []
    return validated
      .filter((r) => r.status === Status.ERROR)
      .map((r) => r.message)
      .filter((r): r is string => Boolean(r))
  }

  /**
   * Creates one presentation with the selected credentials, and the presentation submission inside it.
   */
  public async createPresentation(
    agentContext: AgentContext,
    options: {
      credentialsForInputDescriptor: DifPexInputDescriptorToCredentials
      presentationDefinition: DifPresentationExchangeDefinition
      /**
       * Also known as `nonce`
       */
      challenge: string

      /**
       * Also known as `audience`
       */
      domain?: string
    }
  ): Promise<{
    verifiablePresentation: W3cVerifiablePresentation
    presentationSubmission: DifPresentationExchangeSubmission
  }> {
    const { presentationDefinition, domain, challenge } = options

    const verifiableCredentials = Object.entries(options.credentialsForInputDescriptor).flatMap(
      ([inputDescriptorId, credentials]) =>
        credentials.map(({ credentialRecord }) => ({ inputDescriptorId, credential: credentialRecord }))
    )
    if (verifiableCredentials.length === 0) {
      throw new DifPresentationExchangeError('No verifiable presentations created')
    }

    // One presentation holds credentials of one format, signed by one subject
    const { claimFormat, credentialSubjectIds } = verifiableCredentials[0].credential.firstCredential
    const subjectId = credentialSubjectIds[0]
    if (
      verifiableCredentials.some(
        ({ credential }) =>
          credential.firstCredential.claimFormat !== claimFormat ||
          credential.firstCredential.credentialSubjectIds[0] !== subjectId
      )
    ) {
      throw new DifPresentationExchangeError('Invalid amount of verifiable presentations. Only one is allowed.')
    }
    const presentationToCreate: PresentationToCreate = {
      claimFormat: claimFormat === ClaimFormat.LdpVc ? ClaimFormat.LdpVp : ClaimFormat.JwtVp,
      subjectId,
      verifiableCredentials,
    }

    const inputDescriptorIds = presentationToCreate.verifiableCredentials.map((c) => c.inputDescriptorId)
    const inputDescriptorsForPresentation = (
      presentationDefinition as DifPresentationExchangeDefinitionV1
    ).input_descriptors.filter((inputDescriptor) => inputDescriptorIds.includes(inputDescriptor.id))

    const presentationDefinitionForPresentation: DifPresentationExchangeDefinition = {
      ...presentationDefinition,
      input_descriptors: inputDescriptorsForPresentation,

      // We remove the submission requirements, as it will otherwise fail to create the VP
      submission_requirements: undefined,
    }

    const credentialsForPresentation = verifiableCredentials.map(
      ({ credential }) => credential.encoded as SphereonOriginalVerifiableCredential
    )

    const signWithAnonCreds = this.shouldSignWithAnonCredsW3cService(presentationToCreate)
    if (signWithAnonCreds && !this.options.anonCreds) {
      throw new DifPresentationExchangeError(
        'AnonCreds credentials can only be presented with the anonCreds option of DIF Presentation Exchange'
      )
    }

    const extraProofOptions = signWithAnonCreds
      ? {
          typeSupportsSelectiveDisclosure: true,
          type: `DataIntegrityProof.${ANONCREDS_W3C_CREDENTIAL_CRYPTOSUITE}`,
        }
      : {}

    const verifiablePresentationResult = await this.pex.verifiablePresentationFrom(
      presentationDefinitionForPresentation,
      credentialsForPresentation,
      this.getPresentationSignCallback(agentContext, presentationToCreate),
      {
        proofOptions: {
          challenge,
          domain,

          ...extraProofOptions,
        },
        presentationSubmissionLocation: PresentationSubmissionLocation.PRESENTATION,
      }
    )

    const [encodedVerifiablePresentation] = verifiablePresentationResult.verifiablePresentations
    return {
      verifiablePresentation:
        typeof encodedVerifiablePresentation === 'string'
          ? W3cJwtVerifiablePresentation.fromSerializedJwt(encodedVerifiablePresentation)
          : JsonTransformer.fromJSON(encodedVerifiablePresentation, W3cJsonLdVerifiablePresentation),
      presentationSubmission: verifiablePresentationResult.presentationSubmission,
    }
  }

  private getSigningAlgorithmFromVerificationMethod(
    verificationMethod: VerificationMethod,
    suitableAlgorithms?: Array<string>
  ) {
    const publicJwk = getPublicJwkFromVerificationMethod(verificationMethod)

    if (suitableAlgorithms) {
      const possibleAlgorithms = publicJwk.supportedSignatureAlgorithms.filter((alg) =>
        suitableAlgorithms?.includes(alg)
      )
      if (!possibleAlgorithms || possibleAlgorithms.length === 0) {
        throw new DifPresentationExchangeError(
          [
            'Found no suitable signing algorithm.',
            `Algorithms supported by Verification method: ${publicJwk.supportedSignatureAlgorithms.join(', ')}`,
            `Suitable algorithms: ${suitableAlgorithms.join(', ')}`,
          ].join('\n')
        )
      }

      return possibleAlgorithms[0]
    }

    return publicJwk.signatureAlgorithm
  }

  private getSigningAlgorithmsForPresentationDefinitionAndInputDescriptors(
    algorithmsSatisfyingDefinition: Array<string>,
    inputDescriptorAlgorithms: Array<Array<string>>
  ) {
    const allDescriptorAlgorithms = inputDescriptorAlgorithms.flat()
    const algorithmsSatisfyingDescriptors = allDescriptorAlgorithms.filter((alg) =>
      inputDescriptorAlgorithms.every((descriptorAlgorithmSet) => descriptorAlgorithmSet.includes(alg))
    )

    const algorithmsSatisfyingPdAndDescriptorRestrictions = algorithmsSatisfyingDefinition.filter((alg) =>
      algorithmsSatisfyingDescriptors.includes(alg)
    )

    if (
      algorithmsSatisfyingDefinition.length > 0 &&
      algorithmsSatisfyingDescriptors.length > 0 &&
      algorithmsSatisfyingPdAndDescriptorRestrictions.length === 0
    ) {
      throw new DifPresentationExchangeError(
        'No signature algorithm found for satisfying restrictions of the presentation definition and input descriptors'
      )
    }

    if (allDescriptorAlgorithms.length > 0 && algorithmsSatisfyingDescriptors.length === 0) {
      throw new DifPresentationExchangeError(
        'No signature algorithm found for satisfying restrictions of the input descriptors'
      )
    }

    let suitableAlgorithms: Array<string> | undefined
    if (algorithmsSatisfyingPdAndDescriptorRestrictions.length > 0) {
      suitableAlgorithms = algorithmsSatisfyingPdAndDescriptorRestrictions
    } else if (algorithmsSatisfyingDescriptors.length > 0) {
      suitableAlgorithms = algorithmsSatisfyingDescriptors
    } else if (algorithmsSatisfyingDefinition.length > 0) {
      suitableAlgorithms = algorithmsSatisfyingDefinition
    }

    return suitableAlgorithms
  }

  private getSigningAlgorithmForJwtVc(
    presentationDefinition: DifPresentationExchangeDefinitionV1 | DifPresentationExchangeDefinitionV2,
    verificationMethod: VerificationMethod
  ) {
    const algorithmsSatisfyingDefinition = presentationDefinition.format?.jwt_vc?.alg ?? []

    const inputDescriptorAlgorithms: Array<Array<string>> = presentationDefinition.input_descriptors
      .map((descriptor) => (descriptor as InputDescriptorV2).format?.jwt_vc?.alg ?? [])
      .filter((alg) => alg.length > 0)

    const suitableAlgorithms = this.getSigningAlgorithmsForPresentationDefinitionAndInputDescriptors(
      algorithmsSatisfyingDefinition,
      inputDescriptorAlgorithms
    )

    return this.getSigningAlgorithmFromVerificationMethod(verificationMethod, suitableAlgorithms)
  }

  private getProofTypeForLdpVc(
    agentContext: AgentContext,
    presentationDefinition: DifPresentationExchangeDefinitionV1 | DifPresentationExchangeDefinitionV2,
    verificationMethod: VerificationMethod
  ) {
    const algorithmsSatisfyingDefinition = presentationDefinition.format?.ldp_vc?.proof_type ?? []

    const inputDescriptorAlgorithms: Array<Array<string>> = presentationDefinition.input_descriptors
      .map((descriptor) => (descriptor as InputDescriptorV2).format?.ldp_vc?.proof_type ?? [])
      .filter((alg) => alg.length > 0)

    const suitableSignatureSuites = this.getSigningAlgorithmsForPresentationDefinitionAndInputDescriptors(
      algorithmsSatisfyingDefinition,
      inputDescriptorAlgorithms
    )

    const signatureSuiteRegistry = agentContext.dependencyManager.resolve(SignatureSuiteRegistry)

    const supportedSignatureSuites = signatureSuiteRegistry.getAllByVerificationMethod(verificationMethod)
    if (supportedSignatureSuites.length === 0) {
      throw new DifPresentationExchangeError(
        `No signature suite supports the verification method type '${verificationMethod.type}'`
      )
    }

    if (suitableSignatureSuites) {
      const foundSignatureSuite = supportedSignatureSuites.find((suite) =>
        suitableSignatureSuites.includes(suite.proofType)
      )

      if (!foundSignatureSuite) {
        const publicJwk = getPublicJwkFromVerificationMethod(verificationMethod)
        throw new DifPresentationExchangeError(
          [
            'No possible signature suite found for the given verification method.',
            `Verification method type: ${verificationMethod.type}`,
            `jwk type: ${getJwkHumanDescription(publicJwk.toJson())}`,
            `SupportedSignatureSuites: '${supportedSignatureSuites.map((s) => s.proofType).join(', ')}'`,
            `SuitableSignatureSuites: ${suitableSignatureSuites.join(', ')}`,
          ].join('\n')
        )
      }

      return foundSignatureSuite.proofType
    }

    return supportedSignatureSuites[0].proofType
  }

  /**
   * if all submission descriptors have a format of di | ldp,
   * and all credentials have an anoncreds W3C credential proof we default to
   * signing the presentation using the ANONCREDS_W3C_CREDENTIAL_CRYPTOSUITE
   */
  private shouldSignWithAnonCredsW3cService(
    presentationToCreate: PresentationToCreate,
    presentationSubmission?: DifPresentationExchangeSubmission
  ) {
    if (presentationToCreate.claimFormat !== ClaimFormat.LdpVp) return undefined

    const validDescriptorFormat =
      !presentationSubmission ||
      presentationSubmission.descriptor_map.every((descriptor) =>
        [ClaimFormat.DiVc, ClaimFormat.DiVp, ClaimFormat.LdpVc, ClaimFormat.LdpVp].includes(
          descriptor.format as ClaimFormat
        )
      )

    const credentialsAreSignedWithAnonCredsW3c = presentationToCreate.verifiableCredentials.every(({ credential }) => {
      const firstCredential = credential.firstCredential
      if (firstCredential.claimFormat !== ClaimFormat.LdpVc) return false
      return firstCredential.anonCredsW3cCredentialCryptosuites.includes(ANONCREDS_W3C_CREDENTIAL_CRYPTOSUITE)
    })

    return validDescriptorFormat && credentialsAreSignedWithAnonCredsW3c
  }

  private getPresentationSignCallback(agentContext: AgentContext, presentationToCreate: PresentationToCreate) {
    return async (callBackParams: PresentationSignCallBackParams) => {
      // The created partial proof and presentation, as well as original supplied options
      const {
        presentation: presentationInput,
        options,
        presentationDefinition,
        presentationSubmission,
      } = callBackParams
      const { challenge, domain } = options.proofOptions ?? {}

      if (!challenge) {
        throw new CredoError('challenge MUST be provided when signing a Verifiable Presentation')
      }

      const anonCreds = this.options.anonCreds
      if (
        anonCreds &&
        presentationToCreate.claimFormat === ClaimFormat.LdpVp &&
        this.shouldSignWithAnonCredsW3cService(presentationToCreate, presentationSubmission)
      ) {
        // make sure the descriptors format properties are set correctly
        presentationSubmission.descriptor_map = presentationSubmission.descriptor_map.map((descriptor) => ({
          ...descriptor,
          format: 'di_vp',
        }))
        const presentation = await anonCreds.createPresentation(agentContext, {
          presentationDefinition,
          presentationSubmission,
          selectedCredentialRecords: presentationToCreate.verifiableCredentials.map((vc) => vc.credential),
          challenge,
        })
        return {
          ...presentation.toJSON(),
          presentation_submission: presentationSubmission,
        } as unknown as SphereonW3cVerifiablePresentation
      }

      if (!presentationToCreate.subjectId) {
        throw new DifPresentationExchangeError('Cannot create presentation for credentials without subject id')
      }

      // Determine a suitable verification method for the presentation
      const verificationMethod = await this.getVerificationMethodForSubjectId(
        agentContext,
        presentationToCreate.subjectId
      )
      const w3cPresentation = JsonTransformer.fromJSON(presentationInput, W3cPresentation)
      w3cPresentation.holder = verificationMethod.controller

      const w3cCredentialService = agentContext.dependencyManager.resolve(W3cCredentialService)
      if (presentationToCreate.claimFormat === ClaimFormat.JwtVp) {
        const signedPresentation = await w3cCredentialService.signPresentation<ClaimFormat.JwtVp>(agentContext, {
          format: ClaimFormat.JwtVp,
          alg: this.getSigningAlgorithmForJwtVc(presentationDefinition, verificationMethod),
          verificationMethod: verificationMethod.id,
          presentation: w3cPresentation,
          challenge,
          domain,
        })

        return signedPresentation.encoded as W3CVerifiablePresentation
      }

      const signedPresentation = await w3cCredentialService.signPresentation(agentContext, {
        format: ClaimFormat.LdpVp,
        // TODO: we should move the check for which proof to use for a presentation to earlier
        // as then we know when determining which VPs to submit already if the proof types are supported
        // by the verifier, and we can then just add this to the vpToCreate interface
        proofType: this.getProofTypeForLdpVc(agentContext, presentationDefinition, verificationMethod),
        proofPurpose: new purposes.AuthenticationProofPurpose({ challenge, domain }),
        verificationMethod: verificationMethod.id,
        presentation: w3cPresentation,
        challenge,
        domain,
      })

      return signedPresentation.encoded as W3CVerifiablePresentation
    }
  }

  private async getVerificationMethodForSubjectId(agentContext: AgentContext, subjectId: string) {
    const didsApi = agentContext.dependencyManager.resolve(DidsApi)

    if (!subjectId.startsWith('did:')) {
      throw new DifPresentationExchangeError(
        `Only dids are supported as credentialSubject id. ${subjectId} is not a valid did`
      )
    }

    const didDocument = await didsApi.resolveDidDocument(subjectId)

    if (!didDocument.authentication || didDocument.authentication.length === 0) {
      throw new DifPresentationExchangeError(
        `No authentication verificationMethods found for did ${subjectId} in did document`
      )
    }

    // the signature suite to use for the presentation is dependant on the credentials we share.
    // 1. Get the verification method for this given proof purpose in this DID document
    const [verificationMethod] = didDocument.findVerificationMethodsByPurpose(['authentication'])
    return verificationMethod
  }

  /**
   * Queries the wallet for credentials that match the given presentation definition. This only does an initial query based on the
   * schema of the input descriptors. It does not do any further filtering based on the constraints in the input descriptors.
   */
  private async queryCredentialForPresentationDefinition(
    agentContext: AgentContext,
    presentationDefinition: DifPresentationExchangeDefinition
  ): Promise<Array<W3cCredentialRecord>> {
    const w3cCredentialRepository = agentContext.dependencyManager.resolve(W3cCredentialRepository)
    const w3cQuery: Array<Query<W3cCredentialRecord>> = []

    const presentationDefinitionVersion = PEX.definitionVersionDiscovery(presentationDefinition)

    if (!presentationDefinitionVersion.version) {
      throw new DifPresentationExchangeError(
        'Unable to determine the Presentation Exchange version from the presentation definition',
        presentationDefinitionVersion.error ? { additionalMessages: [presentationDefinitionVersion.error] } : {}
      )
    }

    // FIXME: in the query we should take into account the supported proof types of the verifier
    // this could help enormously in the amount of credentials we have to retrieve from storage.
    if (presentationDefinitionVersion.version === PEVersion.v1) {
      const pd = presentationDefinition as DifPresentationExchangeDefinitionV1

      // The schema.uri can contain either an expanded type, or a context uri
      for (const inputDescriptor of pd.input_descriptors) {
        for (const schema of inputDescriptor.schema) {
          w3cQuery.push({
            $or: [{ expandedTypes: [schema.uri] }, { contexts: [schema.uri] }, { types: [schema.uri] }],
          })
        }
      }
    } else if (presentationDefinitionVersion.version === PEVersion.v2) {
      // FIXME: As PE version 2 does not have the `schema` anymore, we can't query by schema anymore.
      // We probably need
      // to find some way to do initial filtering, hopefully if there's a filter on the `type` field or something.
    } else {
      throw new DifPresentationExchangeError(
        `Unsupported presentation definition version ${presentationDefinitionVersion.version as unknown as string}`
      )
    }

    // query the wallet ourselves first to avoid the need to query the pex library for all
    // credentials for every proof request
    return w3cQuery.length > 0
      ? await w3cCredentialRepository.findByQuery(agentContext, { $or: w3cQuery })
      : await w3cCredentialRepository.getAll(agentContext)
  }
}
