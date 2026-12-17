import type { Query, QueryOptions } from '@credo-ts/core'
import { AgentContext, CredoError, injectable } from '@credo-ts/core'
import { DidCommMessageSender } from '../../DidCommMessageSender'
import { DidCommModuleConfig } from '../../DidCommModuleConfig'
import { DidCommOutboundMessageContext } from '../../models'
import { DidCommConnectionService } from '../connections/services'
import type { SendBasicMessageOptions } from './DidCommBasicMessagesApiOptions'
import type { DidCommBasicMessageProtocolVersion } from './DidCommBasicMessagesModuleConfig'
import { DidCommBasicMessagesModuleConfig } from './DidCommBasicMessagesModuleConfig'
import { DidCommBasicMessageV2Service } from './protocol/v2'
import type { DidCommBasicMessageRecord } from './repository/DidCommBasicMessageRecord'
import { DidCommBasicMessageService } from './services'

@injectable()
export class DidCommBasicMessagesApi {
  private basicMessageService: DidCommBasicMessageService
  private basicMessageV2Service: DidCommBasicMessageV2Service
  private messageSender: DidCommMessageSender
  private connectionService: DidCommConnectionService
  private agentContext: AgentContext
  private config: DidCommBasicMessagesModuleConfig
  private didcommModuleConfig: DidCommModuleConfig

  public constructor(
    basicMessageService: DidCommBasicMessageService,
    basicMessageV2Service: DidCommBasicMessageV2Service,
    messageSender: DidCommMessageSender,
    connectionService: DidCommConnectionService,
    agentContext: AgentContext,
    config: DidCommBasicMessagesModuleConfig,
    didcommModuleConfig: DidCommModuleConfig
  ) {
    this.basicMessageService = basicMessageService
    this.basicMessageV2Service = basicMessageV2Service
    this.messageSender = messageSender
    this.connectionService = connectionService
    this.agentContext = agentContext
    this.config = config
    this.didcommModuleConfig = didcommModuleConfig
  }

  /**
   * Send a basic message to an active connection
   *
   * @throws {RecordNotFoundError} If connection is not found
   * @throws {MessageSendingError} If message is undeliverable
   * @returns the created record
   */
  public async sendMessage(options: SendBasicMessageOptions): Promise<DidCommBasicMessageRecord> {
    const { connectionId, content, parentThreadId, lang } = options
    const connectionRecord = await this.connectionService.getById(this.agentContext, connectionId)

    const protocolVersion =
      options.protocolVersion ??
      (connectionRecord.didcommVersion === 'v2' && this.isProtocolEnabled('v2') ? 'v2' : 'v1')
    // Basic Message 1.0 only supports the DIDComm v1 envelope, so this is checked before the record is stored
    if (protocolVersion === 'v1' && connectionRecord.didcommVersion === 'v2') {
      throw new CredoError('Basic Message 1.0 cannot be sent over a DIDComm v2 connection')
    }
    const basicMessageService = this.getService(protocolVersion)

    const { message, record } = await basicMessageService.createMessage(this.agentContext, {
      content,
      connectionRecord,
      parentThreadId,
      lang,
    })

    const outboundMessageContext = new DidCommOutboundMessageContext(message, {
      agentContext: this.agentContext,
      connection: connectionRecord,
      associatedRecord: record,
    })

    await this.messageSender.sendMessage(outboundMessageContext)
    return record
  }

  /**
   * Retrieve all basic message records
   *
   * @returns List containing all basic message records
   */
  public getAll(): Promise<DidCommBasicMessageRecord[]> {
    return this.basicMessageService.getAll(this.agentContext)
  }

  /**
   * Retrieve all basic message records matching a given query
   *
   * @returns List containing all basic message records matching the query
   */
  public findAllByQuery(
    query: Query<DidCommBasicMessageRecord>,
    queryOptions?: QueryOptions
  ): Promise<DidCommBasicMessageRecord[]> {
    return this.basicMessageService.findAllByQuery(this.agentContext, query, queryOptions)
  }

  /**
   * Retrieve a basic message record by id
   *
   * @param basicMessageRecordId The basic message record id
   * @throws {RecordNotFoundError} If no record is found
   * @returns The basic message record
   */
  public getById(basicMessageRecordId: string): Promise<DidCommBasicMessageRecord> {
    return this.basicMessageService.getById(this.agentContext, basicMessageRecordId)
  }

  /**
   * Find a basic message record by id
   *
   * @param basicMessageRecordId The basic message record id
   * @returns The basic message record or null if not found
   */
  public findById(basicMessageRecordId: string): Promise<DidCommBasicMessageRecord | null> {
    return this.basicMessageService.findById(this.agentContext, basicMessageRecordId)
  }

  /**
   * Retrieve a basic message record by thread id
   *
   * @param threadId The thread id
   * @throws {RecordNotFoundError} If no record is found
   * @throws {RecordDuplicateError} If multiple records are found
   * @returns The basic message record
   */
  public getByThreadId(threadId: string): Promise<DidCommBasicMessageRecord> {
    return this.basicMessageService.getByThreadId(this.agentContext, threadId)
  }

  /**
   * Delete a basic message record by id
   *
   * @param basicMessageRecordId The basic message record id
   * @throws {RecordNotFoundError} If no record is found
   */
  public async deleteById(basicMessageRecordId: string): Promise<void> {
    await this.basicMessageService.deleteById(this.agentContext, basicMessageRecordId)
  }

  // A protocol version is registered only when the DIDComm version of the same name is enabled
  private isProtocolEnabled(protocolVersion: DidCommBasicMessageProtocolVersion) {
    return (
      this.config.protocols.includes(protocolVersion) &&
      this.didcommModuleConfig.didcommVersions.includes(protocolVersion)
    )
  }

  private getService(protocolVersion: DidCommBasicMessageProtocolVersion) {
    if (!this.isProtocolEnabled(protocolVersion)) {
      throw new CredoError(`No basic message protocol registered for protocol version ${protocolVersion}`)
    }

    return protocolVersion === 'v2' ? this.basicMessageV2Service : this.basicMessageService
  }
}
