import { CacheModuleConfig, type EventEmitter, InMemoryLruCache, Kms, type StorageService } from '@credo-ts/core'

import { getAgentContext, mockFunction } from '../../../../core/tests/helpers'
import { TenantRoutingRecord } from '../TenantRoutingRecord'
import { TenantRoutingRepository } from '../TenantRoutingRepository'

const storageServiceMock = {
  findByQuery: vi.fn(),
} as unknown as StorageService<TenantRoutingRecord>
const eventEmitter = vi.fn() as unknown as EventEmitter
const agentContext = getAgentContext({
  registerInstances: [
    [
      CacheModuleConfig,
      new CacheModuleConfig({
        cache: new InMemoryLruCache({ limit: 500 }),
      }),
    ],
  ],
})

const tenantRoutingRepository = new TenantRoutingRepository(storageServiceMock, eventEmitter)

describe('TenantRoutingRepository', () => {
  afterEach(() => {
    vi.clearAllMocks()
  })

  describe('findByRecipientKey', () => {
    test('it should correctly transform the key to a fingerprint and return the routing record', async () => {
      const key = Kms.PublicJwk.fromFingerprint('z6Mkk7yqnGF3YwTrLpqrW6PGsKci7dNqh1CjnvMbzrMerSeL')
      const tenantRoutingRecord = new TenantRoutingRecord({
        recipientKeyFingerprint: key.fingerprint,
        tenantId: 'tenant-id',
      })

      mockFunction(storageServiceMock.findByQuery).mockResolvedValue([tenantRoutingRecord])
      const returnedRecord = await tenantRoutingRepository.findByRecipientKey(agentContext, key)

      expect(storageServiceMock.findByQuery).toHaveBeenCalledWith(
        agentContext,
        TenantRoutingRecord,
        {
          recipientKeyFingerprint: 'z6Mkk7yqnGF3YwTrLpqrW6PGsKci7dNqh1CjnvMbzrMerSeL',
        },
        { limit: 2 }
      )
      expect(returnedRecord).toBe(tenantRoutingRecord)
    })
  })

  describe('findByRecipientDid', () => {
    const recipientDid = 'did:peer:4zQmXU3HDFaMvdiuUh7eC2hUzFxZHgaKUJpiCAkSDfRE6qSn'

    test('it should return the first routing record, also when there is a duplicate', async () => {
      const tenantRoutingRecord = new TenantRoutingRecord({ recipientDid, tenantId: 'tenant-id' })
      const duplicate = new TenantRoutingRecord({ recipientDid, tenantId: 'other-tenant-id' })

      mockFunction(storageServiceMock.findByQuery).mockResolvedValue([tenantRoutingRecord, duplicate])
      const returnedRecord = await tenantRoutingRepository.findByRecipientDid(agentContext, recipientDid)

      expect(storageServiceMock.findByQuery).toHaveBeenCalledWith(
        agentContext,
        TenantRoutingRecord,
        { recipientDid },
        { limit: 1 }
      )
      expect(returnedRecord).toBe(tenantRoutingRecord)
    })

    test('it should return null when there is no routing record', async () => {
      mockFunction(storageServiceMock.findByQuery).mockResolvedValue([])

      expect(await tenantRoutingRepository.findByRecipientDid(agentContext, recipientDid)).toBeNull()
    })
  })
})
