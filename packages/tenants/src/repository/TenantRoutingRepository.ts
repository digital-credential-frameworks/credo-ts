import type { AgentContext, Kms } from '@credo-ts/core'

import { EventEmitter, InjectionSymbols, inject, injectable, Repository, type StorageService } from '@credo-ts/core'

import { TenantRoutingRecord } from './TenantRoutingRecord'

@injectable()
export class TenantRoutingRepository extends Repository<TenantRoutingRecord> {
  public constructor(
    @inject(InjectionSymbols.StorageService) storageService: StorageService<TenantRoutingRecord>,
    eventEmitter: EventEmitter
  ) {
    super(TenantRoutingRecord, storageService, eventEmitter)
  }

  public findByRecipientKey(agentContext: AgentContext, publicJwk: Kms.PublicJwk) {
    return this.findByRecipientKeyFingerprint(agentContext, publicJwk.fingerprint)
  }

  public findByRecipientKeyFingerprint(agentContext: AgentContext, recipientKeyFingerprint: string) {
    return this.findSingleByQuery(agentContext, { recipientKeyFingerprint })
  }

  public async findByRecipientDid(agentContext: AgentContext, recipientDid: string) {
    // Two tenants can announce the same DID at the same time, and a duplicate must not block the inbound message
    const [tenantRoutingRecord] = await this.findByQuery(agentContext, { recipientDid }, { limit: 1 })
    return tenantRoutingRecord ?? null
  }
}
