import type { AgentContext, DidDocument, DidDocumentKey } from '@credo-ts/core'
import {
  CredoError,
  DidResolverService,
  EventEmitter,
  getDidDocumentKeyForVerificationMethod,
  getShortFormDidPeer4,
  injectable,
  Kms,
} from '@credo-ts/core'
import { DidCommModuleConfig } from '../../../DidCommModuleConfig'
import type { DidCommRouting } from '../../../models'
import { recordFormDid } from '../../../util/recordForm'
import type { DidCommV2KeyAgreementJwk } from '../../../v2/types'
import { keyTypeForCurve } from '../../../v2/types'
import type { DidCommRecipientDidAddedEvent, DidCommRoutingCreatedEvent } from '../DidCommRoutingEvents'
import { DidCommRoutingEventTypes } from '../DidCommRoutingEvents'
import { KeylistUpdateActionV2 } from '../protocol/v2/messages'

import { DidCommMediationRecipientService } from './DidCommMediationRecipientService'

@injectable()
export class DidCommRoutingService {
  private mediationRecipientService: DidCommMediationRecipientService

  private eventEmitter: EventEmitter

  public constructor(mediationRecipientService: DidCommMediationRecipientService, eventEmitter: EventEmitter) {
    this.mediationRecipientService = mediationRecipientService

    this.eventEmitter = eventEmitter
  }

  public async getRouting(
    agentContext: AgentContext,
    { mediatorId, useDefaultMediator = true }: GetRoutingOptions = {}
  ): Promise<DidCommRouting> {
    const kms = agentContext.resolve(Kms.KeyManagementApi)
    const didcommConfig = agentContext.resolve(DidCommModuleConfig)

    // Create Ed25519 key for authentication/signing (used by V1 and V2).
    const createdKey = await kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
    const recipientKey = Kms.PublicJwk.fromKmsKey(createdKey)

    // Create separate keyAgreement key for V2 (ECDH-ES / ECDH-1PU) only when the agent
    // supports DIDComm V2. V1-only agents derive X25519 from Ed25519 at runtime via Askar's
    // birational map, so no separate key is needed. Curve selected via
    // DidCommModuleConfig.v2KeyAgreementCurve (X25519 default; P-256 and P-384 supported).
    let keyAgreementKey: DidCommV2KeyAgreementJwk | undefined
    if (didcommConfig.isSupported('v2')) {
      const createdKeyAgreementKey = await kms.createKey({
        type: keyTypeForCurve(didcommConfig.v2KeyAgreementCurve),
      })
      keyAgreementKey = Kms.PublicJwk.fromKmsKey(createdKeyAgreementKey) as DidCommV2KeyAgreementJwk
    }

    let routing: DidCommRouting = {
      endpoints: didcommConfig.endpoints,
      routingKeys: [],
      recipientKey,
      keyAgreementKey,
    }

    // Extend routing with mediator keys (if applicable)
    routing = await this.mediationRecipientService.addMediationRouting(agentContext, routing, {
      mediatorId,
      useDefaultMediator,
    })

    // Emit event so other parts of the framework can react on keys created
    this.eventEmitter.emit<DidCommRoutingCreatedEvent>(agentContext, {
      type: DidCommRoutingEventTypes.RoutingCreatedEvent,
      payload: {
        routing,
      },
    })

    return routing
  }

  private announceRecipientDidForV2Routing(agentContext: AgentContext, did: string): void {
    this.eventEmitter.emit<DidCommRecipientDidAddedEvent>(agentContext, {
      type: DidCommRoutingEventTypes.RecipientDidAdded,
      payload: { recipientDid: did },
    })
  }

  /**
   * Whether the KMS holds a key agreement key of the document. A DID that was imported without its keys is not ours to
   * announce.
   */
  private async holdsKeyAgreementKey(
    agentContext: AgentContext,
    didDocument: DidDocument,
    keys?: DidDocumentKey[]
  ): Promise<boolean> {
    const kms = agentContext.resolve(Kms.KeyManagementApi)

    for (const { verificationMethod, publicJwk } of didDocument.findPublicKeysByPurpose(['keyAgreement'])) {
      const key = getDidDocumentKeyForVerificationMethod(didDocument, verificationMethod, keys)
      const kmsKey = await kms
        .getPublicKey({ keyId: key?.kmsKeyId ?? publicJwk.legacyKeyId, backend: key?.kmsBackend })
        .catch((error) => {
          if (error instanceof Kms.KeyManagementKeyNotFoundError) return null
          throw error
        })

      if (
        kmsKey &&
        Kms.isJwkAsymmetric(kmsKey.publicKey) &&
        Kms.PublicJwk.fromPublicJwk(kmsKey.publicKey).equals(publicJwk)
      ) {
        return true
      }
    }

    return false
  }

  /**
   * Announce a created DID that can get a first DIDComm v2 message without an invitation, such as a public DID. The
   * KMS must hold a key agreement key of the DID.
   */
  public async registerCreatedRecipientDidForV2Routing(agentContext: AgentContext, did: string): Promise<void> {
    const { didDocument, keys } = await agentContext
      .resolve(DidResolverService)
      .resolveCreatedDidDocumentWithKeys(agentContext, did)

    if (!(await this.holdsKeyAgreementKey(agentContext, didDocument, keys))) {
      throw new CredoError(`Cannot register recipient did '${did}', the agent holds no key agreement key of it`)
    }
    this.announceRecipientDidForV2Routing(agentContext, recordFormDid(didDocument, did))
  }

  /**
   * Announce a created DID that is used again, as `ourDid` or as `toDid`, when the KMS holds a key agreement key of it.
   * It does not throw, as the DID could be used before it was announced.
   */
  public async announceReusedRecipientDidForV2Routing(
    agentContext: AgentContext,
    did: string,
    resolved?: { didDocument: DidDocument; keys?: DidDocumentKey[] }
  ): Promise<void> {
    try {
      const { didDocument, keys } =
        resolved ??
        (await agentContext.resolve(DidResolverService).resolveCreatedDidDocumentWithKeys(agentContext, did))

      if (await this.holdsKeyAgreementKey(agentContext, didDocument, keys)) {
        this.announceRecipientDidForV2Routing(agentContext, recordFormDid(didDocument, did))
        return
      }
      agentContext.config.logger.warn(
        `Not announcing recipient did '${did}' for DIDComm v2 routing, the agent holds no key agreement key of it`
      )
    } catch (error) {
      agentContext.config.logger.warn(`Could not announce recipient did '${did}' for DIDComm v2 routing`, { error })
    }
  }

  /**
   * Register a newly created v2 connection did:peer with the CM 2.0 mediator keylist so
   * routing/2.0 Forwards carrying that DID as `next` match by string equality.
   * Without a v2 mediator it only announces the DID.
   */
  public async registerRecipientDidForV2Routing(
    agentContext: AgentContext,
    routing: DidCommRouting,
    did: string
  ): Promise<void> {
    this.announceRecipientDidForV2Routing(agentContext, did)

    if (!routing.mediatorId) return

    const mediationRecord = await this.mediationRecipientService.getById(agentContext, routing.mediatorId)
    if (mediationRecord.protocolVersion !== 'v2') return

    const recipientDid = getShortFormDidPeer4(did)
    const updatedRecord = await this.mediationRecipientService.keylistUpdateAndAwaitV2(agentContext, mediationRecord, [
      { recipientDid, action: KeylistUpdateActionV2.add },
    ])
    if (!updatedRecord.recipientDids?.includes(recipientDid)) {
      throw new CredoError(`Mediator did not confirm keylist registration of recipient did '${recipientDid}'`)
    }
  }

  public async removeRouting(agentContext: AgentContext, options: RemoveRoutingOptions) {
    await this.mediationRecipientService.removeMediationRouting(agentContext, options)
  }
}

export interface GetRoutingOptions {
  /**
   * Identifier of the mediator to use when setting up routing
   */
  mediatorId?: string

  /**
   * Whether to use the default mediator if available and `mediatorId` has not been provided
   * @default true
   */
  useDefaultMediator?: boolean
}

export interface RemoveRoutingOptions {
  /**
   * Recipient keys to remove routing from. May include both Ed25519 and X25519 keys.
   * V1 mediators only use Ed25519 keys; V2 mediators use both directly (as did:key).
   * X25519 keys are passed through as-is without birational derivation.
   */
  recipientKeys: (Kms.PublicJwk<Kms.Ed25519PublicJwk> | Kms.PublicJwk<Kms.X25519PublicJwk>)[]

  /**
   * Identifier of the mediator used when routing has been set up
   */
  mediatorId: string

  /**
   * The did whose routing is removed. A Coordinate Mediation 2.0 mediator holds the did itself in its
   * keylist (see {@link DidCommRoutingService.registerRecipientDidForV2Routing}), next to the did:key of
   * each recipient key, so the did is removed as well. A 1.0 mediator only holds keys and ignores it.
   */
  did?: string
}
