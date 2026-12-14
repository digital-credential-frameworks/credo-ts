import type { DidCommBasicMessageProtocolVersion } from './DidCommBasicMessagesModuleConfig'

/**
 * Interface for BasicMessagesApi.sendMessage. Will send a basic message.
 */
export interface SendBasicMessageOptions {
  connectionId: string
  content: string
  parentThreadId?: string

  /**
   * Language of the content, such as `en`. The message gives no language when omitted.
   */
  lang?: string

  /**
   * Basic message protocol version to use. When omitted, a DIDComm v2 connection uses `v2` if it is enabled,
   * and any other connection uses `v1`.
   */
  protocolVersion?: DidCommBasicMessageProtocolVersion
}
