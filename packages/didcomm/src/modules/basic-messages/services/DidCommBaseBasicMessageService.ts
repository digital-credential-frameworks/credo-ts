import type { AgentContext, EventEmitter, Query, QueryOptions } from '@credo-ts/core'
import type { DidCommFeatureRegistry } from '../../../DidCommFeatureRegistry'
import type { DidCommMessageHandlerRegistry } from '../../../DidCommMessageHandlerRegistry'
import type { DidCommConnectionRecord } from '../../connections'
import type { DidCommBasicMessageStateChangedEvent } from '../DidCommBasicMessageEvents'
import { DidCommBasicMessageEventTypes } from '../DidCommBasicMessageEvents'
import type { DidCommBasicMessageRecord, DidCommBasicMessageRepository } from '../repository'

export interface CreateBasicMessageOptions {
  content: string
  connectionRecord: DidCommConnectionRecord
  parentThreadId?: string
  lang?: string
}

export abstract class DidCommBaseBasicMessageService {
  protected basicMessageRepository: DidCommBasicMessageRepository
  protected eventEmitter: EventEmitter

  public constructor(basicMessageRepository: DidCommBasicMessageRepository, eventEmitter: EventEmitter) {
    this.basicMessageRepository = basicMessageRepository
    this.eventEmitter = eventEmitter
  }

  public abstract readonly version: string

  public abstract register(
    messageHandlerRegistry: DidCommMessageHandlerRegistry,
    featureRegistry: DidCommFeatureRegistry
  ): void

  public async getAll(agentContext: AgentContext) {
    return this.basicMessageRepository.getAll(agentContext)
  }

  public async findAllByQuery(
    agentContext: AgentContext,
    query: Query<DidCommBasicMessageRecord>,
    queryOptions?: QueryOptions
  ) {
    return this.basicMessageRepository.findByQuery(agentContext, query, queryOptions)
  }

  public async getById(agentContext: AgentContext, basicMessageRecordId: string) {
    return this.basicMessageRepository.getById(agentContext, basicMessageRecordId)
  }

  public async findById(agentContext: AgentContext, basicMessageRecordId: string) {
    return this.basicMessageRepository.findById(agentContext, basicMessageRecordId)
  }

  public async getByThreadId(agentContext: AgentContext, threadId: string) {
    return this.basicMessageRepository.getSingleByQuery(agentContext, { threadId })
  }

  public async findAllByParentThreadId(agentContext: AgentContext, parentThreadId: string) {
    return this.basicMessageRepository.findByQuery(agentContext, { parentThreadId })
  }

  public async deleteById(agentContext: AgentContext, basicMessageRecordId: string) {
    const basicMessageRecord = await this.getById(agentContext, basicMessageRecordId)
    return this.basicMessageRepository.delete(agentContext, basicMessageRecord)
  }

  protected emitStateChangedEvent(agentContext: AgentContext, basicMessageRecord: DidCommBasicMessageRecord) {
    this.eventEmitter.emit<DidCommBasicMessageStateChangedEvent>(agentContext, {
      type: DidCommBasicMessageEventTypes.DidCommBasicMessageStateChanged,
      payload: { basicMessageRecord: basicMessageRecord.clone() },
    })
  }
}
