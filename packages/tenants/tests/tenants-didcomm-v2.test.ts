import {
  Agent,
  CacheModule,
  DidDocumentBuilder,
  type DidDocumentKey,
  DidsModule,
  getEd25519VerificationKey2018,
  getX25519KeyAgreementKey2019,
  InMemoryLruCache,
  Kms,
  NewDidCommV2Service,
  NewDidCommV2ServiceEndpoint,
} from '@credo-ts/core'
import type { DidCommBasicMessageStateChangedEvent, DidCommRoutingCreatedEvent } from '@credo-ts/didcomm'
import {
  DidCommBasicMessageEventTypes,
  DidCommBasicMessageRole,
  DidCommModule,
  DidCommRoutingEventTypes,
} from '@credo-ts/didcomm'
import { agentDependencies } from '@credo-ts/node'
import { NativeAskar } from '@openwallet-foundation/askar-nodejs'
import { filter, firstValueFrom, map, timeout } from 'rxjs'
import { InMemoryWalletModule } from '../../../tests/InMemoryWalletModule'
import { SubjectInboundTransport } from '../../../tests/transport/SubjectInboundTransport'
import { SubjectOutboundTransport } from '../../../tests/transport/SubjectOutboundTransport'
import { AskarModule } from '../../askar/src'
import { getAskarStoreConfig, testLogger } from '../../core/tests'
import { InMemoryDidRegistry } from '../../didcomm/src/modules/connections/__tests__/InMemoryDidRegistry'
import { TenantsModule } from '../src'
import type { TenantAgent } from '../src/TenantAgent'

// Stands in for a public DID method, both agents resolve from it
const inMemoryDidRegistry = new InMemoryDidRegistry()

const getTenantsAgentModules = (endpoint: string) =>
  ({
    dids: new DidsModule({ resolvers: [inMemoryDidRegistry], registrars: [inMemoryDidRegistry] }),
    didcomm: new DidCommModule({
      endpoints: [endpoint],
      didcommVersions: ['v1', 'v2'],
      basicMessages: { protocols: ['v1', 'v2'] },
      connections: { autoAcceptConnections: true, autoCreateConnectionOnFirstMessage: true },
    }),
    tenants: new TenantsModule(),
    inMemory: new InMemoryWalletModule({ enableKms: false }),
    cache: new CacheModule({ cache: new InMemoryLruCache({ limit: 500 }) }),
  }) as const

type TenantsAgentModules = ReturnType<typeof getTenantsAgentModules>

const createAgent = (endpoint: string) =>
  new Agent({
    config: { logger: testLogger },
    modules: {
      ...getTenantsAgentModules(endpoint),
      tenants: new TenantsModule<TenantsAgentModules>(),
      askar: new AskarModule({
        enableStorage: false,
        askar: NativeAskar,
        store: getAskarStoreConfig('tenants-didcomm-v2.test.ts', { inMemory: false }),
      }),
    },
    dependencies: agentDependencies,
  })

const agent1 = createAgent('rxjs:tenant-v2-agent1')
const agent2 = createAgent('rxjs:tenant-v2-agent2')

const agent1InboundTransport = new SubjectInboundTransport()
const agent2InboundTransport = new SubjectInboundTransport()
const subjectMap = {
  'rxjs:tenant-v2-agent1': agent1InboundTransport.ourSubject,
  'rxjs:tenant-v2-agent2': agent2InboundTransport.ourSubject,
}

agent1.didcomm.registerInboundTransport(agent1InboundTransport)
agent2.didcomm.registerInboundTransport(agent2InboundTransport)
agent1.didcomm.registerOutboundTransport(new SubjectOutboundTransport(subjectMap))
agent2.didcomm.registerOutboundTransport(new SubjectOutboundTransport(subjectMap))

async function createTenantAgent(agent: typeof agent1, label: string) {
  const tenantRecord = await agent.modules.tenants.createTenant({ config: { label } })
  return (await agent.modules.tenants.getTenantAgent({ tenantId: tenantRecord.id })) as TenantAgent<TenantsAgentModules>
}

// The events of a tenant are emitted on the event emitter of the root agent
function waitForReceivedBasicMessage(
  agent: typeof agent1,
  tenantAgent: TenantAgent<TenantsAgentModules>,
  content: string
) {
  return firstValueFrom(
    agent.events
      .observable<DidCommBasicMessageStateChangedEvent>(DidCommBasicMessageEventTypes.DidCommBasicMessageStateChanged)
      .pipe(
        filter((event) => event.metadata.contextCorrelationId === tenantAgent.context.contextCorrelationId),
        map((event) => event.payload.basicMessageRecord),
        filter((record) => record.role === DidCommBasicMessageRole.Receiver && record.content === content),
        timeout(5000)
      )
  )
}

async function createPublicDid(tenantAgent: TenantAgent<TenantsAgentModules>, endpoint: string) {
  const ed25519Key = await tenantAgent.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
  const x25519Key = await tenantAgent.kms.createKey({ type: { kty: 'OKP', crv: 'X25519' } })
  const publicJwk = Kms.PublicJwk.fromPublicJwk(ed25519Key.publicJwk)

  const did = `did:inmemory:${publicJwk.fingerprint}`
  const verificationMethod = getEd25519VerificationKey2018({
    publicJwk,
    id: `${did}#${publicJwk.fingerprint}`,
    controller: did,
  })
  const didDocument = new DidDocumentBuilder(did)
    .addVerificationMethod(verificationMethod)
    .addAuthentication(verificationMethod.id)
    .addKeyAgreement(
      getX25519KeyAgreementKey2019({
        id: `${did}#key-agreement-1`,
        controller: did,
        publicJwk: Kms.PublicJwk.fromPublicJwk(x25519Key.publicJwk),
      })
    )
    .addService(
      new NewDidCommV2Service({
        id: `${did}#didcomm-messaging-1`,
        serviceEndpoint: new NewDidCommV2ServiceEndpoint({ accept: ['didcomm/v2'], routingKeys: [], uri: endpoint }),
      })
    )
    .build()

  const { didState } = await tenantAgent.dids.create({
    did,
    didDocument,
    options: {
      keys: [
        { didDocumentRelativeKeyId: `#${publicJwk.fingerprint}`, kmsKeyId: ed25519Key.keyId },
        { didDocumentRelativeKeyId: '#key-agreement-1', kmsKeyId: x25519Key.keyId },
      ] satisfies DidDocumentKey[],
    },
  })
  if (didState.state !== 'finished') throw new Error('Could not create the public DID')

  return did
}

describe('Tenants DIDComm v2 E2E', () => {
  beforeAll(async () => {
    await agent1.initialize()
    await agent2.initialize()
  })

  afterAll(async () => {
    await agent1.shutdown()
    await agent2.shutdown()
  })

  test('exchange messages between two tenants within different agents', async () => {
    const tenantAgent1 = await createTenantAgent(agent1, 'Agent 1 Tenant 1')
    const tenantAgent2 = await createTenantAgent(agent2, 'Agent 2 Tenant 1')

    const outOfBandRecord = await tenantAgent1.didcomm.oob.createInvitation({ didCommVersion: 'v2' })
    const { connectionRecord: tenant2Connection } = await tenantAgent2.didcomm.oob.receiveInvitation(
      outOfBandRecord.outOfBandInvitation,
      { label: 'Agent 2 Tenant 1' }
    )
    if (!tenant2Connection) throw new Error('Receive invitation did not return connection record')
    expect(tenant2Connection.didcommVersion).toBe('v2')

    // The first message makes the connection of the inviter
    const tenant1Received = waitForReceivedBasicMessage(agent1, tenantAgent1, 'Hello tenant 1')
    await tenantAgent2.didcomm.basicMessages.sendMessage({
      connectionId: tenant2Connection.id,
      content: 'Hello tenant 1',
    })
    const { connectionId: tenant1ConnectionId } = await tenant1Received
    if (!tenant1ConnectionId) throw new Error('Received basic message has no connection')

    const tenant2Received = waitForReceivedBasicMessage(agent2, tenantAgent2, 'Hello tenant 2')
    await tenantAgent1.didcomm.basicMessages.sendMessage({
      connectionId: tenant1ConnectionId,
      content: 'Hello tenant 2',
    })
    await tenant2Received

    // Only the tenants have records
    expect(await agent1.didcomm.connections.getAll()).toHaveLength(0)
    expect(await agent2.didcomm.connections.getAll()).toHaveLength(0)

    await tenantAgent1.endSession()
    await tenantAgent2.endSession()
    await agent1.modules.tenants.deleteTenantById(tenantAgent1.context.contextCorrelationId.replace('tenant-', ''))
    await agent2.modules.tenants.deleteTenantById(tenantAgent2.context.contextCorrelationId.replace('tenant-', ''))
  })

  test('a tenant gets a first message at a public DID that it registered', async () => {
    const tenantAgent1 = await createTenantAgent(agent1, 'Agent 1 Tenant 1')
    const tenantAgent2 = await createTenantAgent(agent2, 'Agent 2 Tenant 1')

    // Tenant 2 does not use its public DID before the first message arrives
    const publicDid = await createPublicDid(tenantAgent2, 'rxjs:tenant-v2-agent2')
    await tenantAgent2.didcomm.registerRecipientDidForRouting(publicDid)
    // Registering again changes nothing
    await tenantAgent2.didcomm.registerRecipientDidForRouting(publicDid)

    const { connectionRecord: tenant1Connection } = await tenantAgent1.didcomm.oob.receiveImplicitInvitation({
      did: publicDid,
      didCommVersion: 'v2',
      label: 'Agent 1 Tenant 1',
    })
    if (!tenant1Connection) throw new Error('Receive implicit invitation did not return connection record')

    const tenant2Received = waitForReceivedBasicMessage(agent2, tenantAgent2, 'Hello tenant 2')
    await tenantAgent1.didcomm.basicMessages.sendMessage({
      connectionId: tenant1Connection.id,
      content: 'Hello tenant 2',
    })
    const { connectionId: tenant2ConnectionId } = await tenant2Received
    if (!tenant2ConnectionId) throw new Error('Received basic message has no connection')

    const tenant1Received = waitForReceivedBasicMessage(agent1, tenantAgent1, 'Hello tenant 1')
    await tenantAgent2.didcomm.basicMessages.sendMessage({
      connectionId: tenant2ConnectionId,
      content: 'Hello tenant 1',
    })
    await tenant1Received

    // A tenant that only imported the DID holds none of its keys, so it cannot take the DID over
    await tenantAgent1.dids.import({ did: publicDid })
    await expect(tenantAgent1.didcomm.registerRecipientDidForRouting(publicDid)).rejects.toThrow(
      'the agent holds no key agreement key of it'
    )

    const routingCreated = vi.fn()
    agent1.events.on<DidCommRoutingCreatedEvent>(DidCommRoutingEventTypes.RoutingCreatedEvent, routingCreated)
    await tenantAgent1.didcomm.oob.createInvitation({ didCommVersion: 'v2', ourDid: publicDid })
    agent1.events.off<DidCommRoutingCreatedEvent>(DidCommRoutingEventTypes.RoutingCreatedEvent, routingCreated)
    // The invitation still creates routing keys, so only an event with the DID is a failure
    expect(routingCreated).not.toHaveBeenCalledWith(
      expect.objectContaining({ payload: expect.objectContaining({ recipientDid: expect.any(String) }) })
    )

    await tenantAgent1.endSession()
    await tenantAgent2.endSession()
    await agent1.modules.tenants.deleteTenantById(tenantAgent1.context.contextCorrelationId.replace('tenant-', ''))
    await agent2.modules.tenants.deleteTenantById(tenantAgent2.context.contextCorrelationId.replace('tenant-', ''))
  })

  test('exchange messages between two tenants within the same agent that use a DID again', async () => {
    const tenantAgent1 = await createTenantAgent(agent1, 'Tenant 1')
    const tenantAgent2 = await createTenantAgent(agent1, 'Tenant 2')

    // Tenant 2 invites, then tenant 1 invites with the DIDs of the first invitation
    const invitation2 = await tenantAgent2.didcomm.oob.createInvitation({ didCommVersion: 'v2' })
    const { connectionRecord: tenant1Connection } = await tenantAgent1.didcomm.oob.receiveInvitation(
      invitation2.outOfBandInvitation,
      { label: 'Tenant 1' }
    )
    if (!tenant1Connection?.did) throw new Error('Receive invitation did not return connection record')

    const invitation1 = await tenantAgent1.didcomm.oob.createInvitation({
      didCommVersion: 'v2',
      ourDid: tenant1Connection.did,
    })
    const { connectionRecord: tenant2Connection } = await tenantAgent2.didcomm.oob.receiveInvitation(
      invitation1.outOfBandInvitation,
      { label: 'Tenant 2', ourDid: invitation2.outOfBandInvitation.v2Invitation?.from }
    )
    if (!tenant2Connection) throw new Error('Receive invitation did not return connection record')

    const tenant2Received = waitForReceivedBasicMessage(agent1, tenantAgent2, 'Hello tenant 2')
    await tenantAgent1.didcomm.basicMessages.sendMessage({
      connectionId: tenant1Connection.id,
      content: 'Hello tenant 2',
    })
    expect((await tenant2Received).connectionId).toBe(tenant2Connection.id)

    const tenant1Received = waitForReceivedBasicMessage(agent1, tenantAgent1, 'Hello tenant 1')
    await tenantAgent2.didcomm.basicMessages.sendMessage({
      connectionId: tenant2Connection.id,
      content: 'Hello tenant 1',
    })
    expect((await tenant1Received).connectionId).toBe(tenant1Connection.id)

    await tenantAgent1.endSession()
    await tenantAgent2.endSession()
    await agent1.modules.tenants.deleteTenantById(tenantAgent1.context.contextCorrelationId.replace('tenant-', ''))
    await agent1.modules.tenants.deleteTenantById(tenantAgent2.context.contextCorrelationId.replace('tenant-', ''))
  })
})
