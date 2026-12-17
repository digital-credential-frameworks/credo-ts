import type { DidCommBasicMessageProtocolVersion } from './DidCommBasicMessagesModuleConfig'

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
   * and any other connection uses `v1`. `v2` over a DIDComm v1 connection only works when the other agent
   * supports Basic Message 2.0. `v1` can't be used over a DIDComm v2 connection.
   */
  protocolVersion?: DidCommBasicMessageProtocolVersion
}
