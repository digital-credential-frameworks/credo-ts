import {
  DidCommConnectionRecord,
  DidCommConnectionRepository,
  DidCommDidExchangeRole,
  DidCommDidExchangeState,
  DidCommPickupInboxRecord,
  DidCommPickupInboxRepository,
  DidCommPickupInboxState,
} from '@credo-ts/didcomm'
import { type DrizzleRecordTest, setupDrizzleRecordTest } from '../../../../tests/testDatabase'
import { didcommConnectionDrizzleRecord } from '../../connection-record'
import { didcommPickupInboxDrizzleRecord } from '../index'

describe.each(['postgres', 'sqlite'] as const)('PickupInboxRecord with %s', (type) => {
  let recordTest: DrizzleRecordTest

  beforeAll(async () => {
    recordTest = await setupDrizzleRecordTest(type, didcommPickupInboxDrizzleRecord, [didcommConnectionDrizzleRecord])
  })

  afterAll(async () => {
    await recordTest.teardown()
  })

  test('create, retrieve, update, query and delete pickup inbox record', async () => {
    const connectionRecord = new DidCommConnectionRecord({
      id: '1eb24dc2-1d81-4249-baf9-783e03176fd3',
      role: DidCommDidExchangeRole.Requester,
      state: DidCommDidExchangeState.Completed,
    })
    await recordTest.agent.context.resolve(DidCommConnectionRepository).save(recordTest.agent.context, connectionRecord)

    const inboxRecord = new DidCommPickupInboxRecord({
      connectionId: '1eb24dc2-1d81-4249-baf9-783e03176fd3',
      messageId: 'a7d1b2c3-0d6c-4f5e-9b1a-6c2e3f4d5a6b',
      message: { protected: 'protected', iv: 'iv', ciphertext: 'ciphertext', tag: 'tag' },
      receivedAt: new Date('2026-12-11T10:00:00.000Z'),
      state: DidCommPickupInboxState.Pending,
    })
    const inboxRepository = recordTest.agent.context.resolve(DidCommPickupInboxRepository)

    await inboxRepository.save(recordTest.agent.context, inboxRecord)

    const inboxRecord2 = await inboxRepository.findById(recordTest.agent.context, inboxRecord.id)
    expect(inboxRecord2?.toJSON()).toEqual(inboxRecord.toJSON())
    expect(inboxRecord2?.attempts).toBe(0)

    inboxRecord.state = DidCommPickupInboxState.Dead
    inboxRecord.attempts = 3
    inboxRecord.lastError = 'Unable to decrypt message'
    await inboxRepository.update(recordTest.agent.context, inboxRecord)

    const [inboxRecord3] = await inboxRepository.findByQuery(recordTest.agent.context, {
      connectionId: '1eb24dc2-1d81-4249-baf9-783e03176fd3',
      messageId: 'a7d1b2c3-0d6c-4f5e-9b1a-6c2e3f4d5a6b',
      state: DidCommPickupInboxState.Dead,
    })
    expect(inboxRecord3.toJSON()).toEqual(inboxRecord.toJSON())

    expect(
      await inboxRepository.findByQuery(recordTest.agent.context, { state: DidCommPickupInboxState.Pending })
    ).toHaveLength(0)

    await inboxRepository.deleteById(recordTest.agent.context, inboxRecord.id)

    expect(await inboxRepository.findByQuery(recordTest.agent.context, {})).toHaveLength(0)
  })
})
