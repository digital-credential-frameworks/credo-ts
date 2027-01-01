import { AskarErrorCode } from '@askar-ts/core'
import { Agent } from '@credo-ts/core'
import { Subject } from 'rxjs'
import type { SubjectMessage } from '../../../tests/transport/SubjectInboundTransport'

import { SubjectInboundTransport } from '../../../tests/transport/SubjectInboundTransport'
import { SubjectOutboundTransport } from '../../../tests/transport/SubjectOutboundTransport'
import { AskarStoreManager } from '../src/AskarStoreManager'
import { AskarStoreError } from '../src/error'
import { askarPostgresStorageConfig, e2eTest, getAskarPostgresAgentOptions } from './helpers'

const alicePostgresAgentOptions = getAskarPostgresAgentOptions(
  'AgentsAlice',
  { endpoints: ['rxjs:alice'] },
  askarPostgresStorageConfig
)
const bobPostgresAgentOptions = getAskarPostgresAgentOptions(
  'AgentsBob',
  {
    endpoints: ['rxjs:bob'],
  },
  askarPostgresStorageConfig
)

describe('Askar Postgres agents', () => {
  let aliceAgent: Agent<(typeof alicePostgresAgentOptions)['modules']>
  let bobAgent: Agent<(typeof bobPostgresAgentOptions)['modules']>

  test('Postgres Askar wallets E2E test', async () => {
    const aliceMessages = new Subject<SubjectMessage>()
    const bobMessages = new Subject<SubjectMessage>()

    const subjectMap = {
      'rxjs:alice': aliceMessages,
      'rxjs:bob': bobMessages,
    }

    aliceAgent = new Agent(alicePostgresAgentOptions)
    aliceAgent.didcomm.registerInboundTransport(new SubjectInboundTransport(aliceMessages))
    aliceAgent.didcomm.registerOutboundTransport(new SubjectOutboundTransport(subjectMap))
    await aliceAgent.initialize()

    bobAgent = new Agent(bobPostgresAgentOptions)
    bobAgent.didcomm.registerInboundTransport(new SubjectInboundTransport(bobMessages))
    bobAgent.didcomm.registerOutboundTransport(new SubjectOutboundTransport(subjectMap))
    await bobAgent.initialize()

    await e2eTest(aliceAgent, bobAgent)
  })

  test('sets the database credentials for the open store and the stores opened later', async () => {
    const agent = new Agent(getAskarPostgresAgentOptions('DatabaseCredentials', {}, askarPostgresStorageConfig))
    await agent.initialize()
    // A reopened store has one pooled connection, so holding a session forces the next operation to connect
    await agent.modules.askar.closeStore()
    await agent.modules.askar.openStore()
    const storeManager = agent.dependencyManager.resolve(AskarStoreManager)

    await storeManager.withSession(agent.context, async () => {
      // The held session keeps the pooled connection, so the next session needs a new one
      await agent.modules.askar.setDatabaseCredentials({ account: 'unknown-user', password: 'postgres' })
      await expect(storeManager.withSession(agent.context, () => undefined)).rejects.toMatchObject({
        code: AskarErrorCode.Unauthorized,
      })

      await agent.modules.askar.setDatabaseCredentials({ account: 'postgres', password: 'postgres' })
      await storeManager.withSession(agent.context, () => undefined)
    })

    await agent.modules.askar.setDatabaseCredentials({ account: 'postgres', password: 'wrong-password' })
    await agent.modules.askar.closeStore()
    await expect(agent.modules.askar.openStore()).rejects.toThrow(AskarStoreError)

    await agent.modules.askar.setDatabaseCredentials({ account: 'postgres', password: 'postgres' })
    await agent.modules.askar.openStore()

    await agent.shutdown()
    await agent.modules.askar.deleteStore()
  })

  test('refreshes the credentials with the credentials callback when postgres rejects them', async () => {
    const credentialsCallback = vi.fn(async () => ({ account: 'postgres', password: 'postgres' }))
    const agent = new Agent(
      getAskarPostgresAgentOptions(
        'CredentialsCallback',
        {},
        { ...askarPostgresStorageConfig, credentials: credentialsCallback }
      )
    )
    await agent.initialize()
    expect(credentialsCallback).toHaveBeenCalledOnce()

    // A reopened store has one pooled connection, so holding a session forces the next operation to connect
    await agent.modules.askar.closeStore()
    await agent.modules.askar.openStore()
    const storeManager = agent.dependencyManager.resolve(AskarStoreManager)

    await storeManager.withSession(agent.context, async () => {
      // The held session keeps the pooled connection, so these operations need new ones
      await agent.modules.askar.setDatabaseCredentials({ account: 'postgres', password: 'wrong-password' })
      await Promise.all([
        agent.genericRecords.save({ content: { name: 'first' } }),
        agent.genericRecords.save({ content: { name: 'second' } }),
        agent.genericRecords.findAllByQuery({}),
      ])
    })
    expect(credentialsCallback).toHaveBeenCalledTimes(2)

    // Opening a store needs a new connection too
    await agent.modules.askar.setDatabaseCredentials({ account: 'postgres', password: 'wrong-password' })
    await agent.modules.askar.closeStore()
    await agent.modules.askar.openStore()
    expect(credentialsCallback).toHaveBeenCalledTimes(3)
    expect(await agent.genericRecords.getAll()).toHaveLength(2)

    await agent.shutdown()
    await agent.modules.askar.deleteStore()
  })
})
