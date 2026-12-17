import { getAgentContext, getMockConnection } from '../../../../../core/tests/helpers'
import type { DidCommMessageSender } from '../../../DidCommMessageSender'
import type { DidCommModuleConfig } from '../../../DidCommModuleConfig'
import type { DidCommVersion } from '../../../util/didcommVersion'
import type { DidCommConnectionService } from '../../connections/services'
import { DidCommBasicMessageRole } from '../DidCommBasicMessageRole'
import { DidCommBasicMessagesApi } from '../DidCommBasicMessagesApi'
import type { DidCommBasicMessageProtocolVersion } from '../DidCommBasicMessagesModuleConfig'
import { DidCommBasicMessagesModuleConfig } from '../DidCommBasicMessagesModuleConfig'
import { DidCommBasicMessage } from '../protocol/v1'
import type { DidCommBasicMessageV2Service } from '../protocol/v2'
import { DidCommBasicMessageRecord } from '../repository'
import type { DidCommBasicMessageService } from '../services'

function setup(options: {
  protocols: DidCommBasicMessageProtocolVersion[]
  didcommVersions: DidCommVersion[]
  connectionDidcommVersion: DidCommVersion
}) {
  const createMessage = (protocolVersion: DidCommBasicMessageProtocolVersion) =>
    vi.fn(async () => ({
      message: new DidCommBasicMessage({ content: 'hello' }),
      record: new DidCommBasicMessageRecord({
        connectionId: 'connection-id',
        role: DidCommBasicMessageRole.Sender,
        content: 'hello',
        sentTime: new Date().toISOString(),
        protocolVersion,
      }),
    }))
  const basicMessageService = { createMessage: createMessage('v1') }
  const basicMessageV2Service = { createMessage: createMessage('v2') }
  const connectionRecord = getMockConnection({ id: 'connection-id' })
  connectionRecord.didcommVersion = options.connectionDidcommVersion

  const api = new DidCommBasicMessagesApi(
    basicMessageService as unknown as DidCommBasicMessageService,
    basicMessageV2Service as unknown as DidCommBasicMessageV2Service,
    { sendMessage: vi.fn() } as unknown as DidCommMessageSender,
    { getById: vi.fn(async () => connectionRecord) } as unknown as DidCommConnectionService,
    getAgentContext(),
    new DidCommBasicMessagesModuleConfig({ protocols: options.protocols }),
    { didcommVersions: options.didcommVersions } as DidCommModuleConfig
  )

  return { api, basicMessageService, basicMessageV2Service }
}

const send = { connectionId: 'connection-id', content: 'hello' }

describe('DidCommBasicMessagesApi', () => {
  describe('sendMessage protocol version', () => {
    test.each([
      { connectionDidcommVersion: 'v1', protocols: ['v1', 'v2'], expected: 'v1' },
      { connectionDidcommVersion: 'v2', protocols: ['v1', 'v2'], expected: 'v2' },
    ] as const)(
      'uses $expected by default on a DIDComm $connectionDidcommVersion connection with protocols $protocols',
      async ({ connectionDidcommVersion, protocols, expected }) => {
        const { api } = setup({ protocols: [...protocols], didcommVersions: ['v1', 'v2'], connectionDidcommVersion })

        const record = await api.sendMessage(send)

        expect(record.protocolVersion).toBe(expected)
      }
    )

    test('uses the given protocol version and passes the options to the service', async () => {
      const { api, basicMessageService, basicMessageV2Service } = setup({
        protocols: ['v1', 'v2'],
        didcommVersions: ['v1', 'v2'],
        connectionDidcommVersion: 'v1',
      })

      const record = await api.sendMessage({
        ...send,
        parentThreadId: 'parent-thread-id',
        lang: 'en',
        protocolVersion: 'v2',
      })

      expect(record.protocolVersion).toBe('v2')
      expect(basicMessageService.createMessage).not.toHaveBeenCalled()
      expect(basicMessageV2Service.createMessage).toHaveBeenCalledWith(expect.anything(), {
        content: 'hello',
        connectionRecord: expect.objectContaining({ id: 'connection-id' }),
        parentThreadId: 'parent-thread-id',
        lang: 'en',
      })
    })

    test.each([
      { protocols: ['v1'], didcommVersions: ['v1', 'v2'] },
      { protocols: ['v1', 'v2'], didcommVersions: ['v1'] },
    ] as const)(
      'throws for protocol version v2 with protocols $protocols and DIDComm versions $didcommVersions',
      async ({ protocols, didcommVersions }) => {
        const { api, basicMessageV2Service } = setup({
          protocols: [...protocols],
          didcommVersions: [...didcommVersions],
          connectionDidcommVersion: 'v1',
        })

        await expect(api.sendMessage({ ...send, protocolVersion: 'v2' })).rejects.toThrow(
          'No basic message protocol registered for protocol version v2'
        )
        expect(basicMessageV2Service.createMessage).not.toHaveBeenCalled()
      }
    )

    test.each([
      { when: 'when it is given', protocols: ['v1', 'v2'], protocolVersion: 'v1' },
      { when: 'by default', protocols: ['v1'], protocolVersion: undefined },
    ] as const)(
      'throws for protocol version v1 on a DIDComm v2 connection $when',
      async ({ protocols, protocolVersion }) => {
        const { api, basicMessageService } = setup({
          protocols: [...protocols],
          didcommVersions: ['v1', 'v2'],
          connectionDidcommVersion: 'v2',
        })

        await expect(api.sendMessage({ ...send, protocolVersion })).rejects.toThrow(
          'Basic Message 1.0 cannot be sent over a DIDComm v2 connection'
        )
        expect(basicMessageService.createMessage).not.toHaveBeenCalled()
      }
    )
  })
})
