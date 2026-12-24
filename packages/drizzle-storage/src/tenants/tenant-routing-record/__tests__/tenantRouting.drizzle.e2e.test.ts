import type { AgentContext } from '@credo-ts/core'
import { TenantRoutingRecord } from '@credo-ts/tenants'
import { insertRow, migrate } from '../../../../tests/migrations'
import {
  createDrizzlePostgresTestDatabase,
  type DrizzlePostgresTestDatabase,
  inMemoryDrizzleSqliteDatabase,
} from '../../../../tests/testDatabase'
import { coreBundle } from '../../../core/bundle'
import type { AnyDrizzleDatabase } from '../../../DrizzleStorageModuleConfig'
import { tenantsBundle } from '../../bundle'
import { tenantRoutingDrizzleRecord } from '../index'

const agentContext = { contextCorrelationId: 'default' } as AgentContext

describe.each(['postgres', 'sqlite'] as const)('TenantRoutingRecord with %s', (type) => {
  let database: AnyDrizzleDatabase
  let postgresDatabase: DrizzlePostgresTestDatabase | undefined

  beforeAll(async () => {
    postgresDatabase = type === 'postgres' ? await createDrizzlePostgresTestDatabase() : undefined
    database = postgresDatabase?.drizzle ?? (await inMemoryDrizzleSqliteDatabase())
  })

  afterAll(async () => {
    await postgresDatabase?.teardown()
  })

  test('loads routing stored before the 0002 migration, and stores routing for a recipient DID', async () => {
    await migrate(database, coreBundle)
    await migrate(database, tenantsBundle, { untilTag: '0001_add-tenant-status' })

    const date = type === 'postgres' ? new Date('2026-01-01T00:00:00.000Z') : Date.parse('2026-01-01T00:00:00.000Z')
    const row = { context_correlation_id: 'default', created_at: date, updated_at: date }
    const recipientKeyFingerprint = 'z6MkhngxtGfzTvGVbFjVVqBHvniY1f2XrTMZLM5BZvPh31Dc'
    await insertRow(database, 'Context', { context_correlation_id: 'default' })
    await insertRow(database, 'Tenant', { ...row, id: 'tenant-id', config: '{"label":"Tenant"}', label: 'Tenant' })
    await insertRow(database, 'TenantRouting', {
      ...row,
      id: 'old-routing',
      tenant_id: 'tenant-id',
      recipient_key_fingerprint: recipientKeyFingerprint,
    })

    await migrate(database, tenantsBundle)

    const adapter = new tenantRoutingDrizzleRecord.adapter(database as never)

    const oldRecord = await adapter.getById(agentContext, 'old-routing')
    expect(oldRecord.getTags()).toEqual({ tenantId: 'tenant-id', recipientKeyFingerprint, recipientDid: undefined })

    const recipientDid = 'did:peer:4zQmXU3HDFaMvdiuUh7eC2hUzFxZHgaKUJpiCAkSDfRE6qSn'
    const record = new TenantRoutingRecord({ tenantId: 'tenant-id', recipientDid })
    record.updatedAt = new Date()
    await adapter.insert(agentContext, record)

    expect((await adapter.query(agentContext, { recipientDid })).map(({ id }) => id)).toEqual([record.id])
    expect((await adapter.query(agentContext, { recipientKeyFingerprint })).map(({ id }) => id)).toEqual([
      'old-routing',
    ])
  })
})
