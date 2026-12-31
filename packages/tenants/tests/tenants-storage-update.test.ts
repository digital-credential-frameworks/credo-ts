import type { FileSystem, InitConfig } from '@credo-ts/core'
import { Agent, CacheModule, InjectionSymbols, InMemoryLruCache, UpdateAssistant } from '@credo-ts/core'
import { DidCommModule } from '@credo-ts/didcomm'
import { agentDependencies } from '@credo-ts/node'
import { TenantsModule } from '@credo-ts/tenants'
import path from 'path'
import { AskarModule, AskarMultiWalletDatabaseScheme } from '../../askar/src'
import { NativeAskar } from '../../askar/tests/helpers'
import { testLogger } from '../../core/tests'
import { TenantSessionCoordinator } from '../src/context/TenantSessionCoordinator'

const agentConfig = {
  logger: testLogger,
} satisfies InitConfig

const modules = {
  didcomm: new DidCommModule({
    connections: {
      autoAcceptConnections: true,
    },
  }),
  tenants: new TenantsModule(),
  askar: new AskarModule({
    askar: NativeAskar,
    multiWalletDatabaseScheme: AskarMultiWalletDatabaseScheme.ProfilePerWallet,
    store: {
      id: 'tenants-agent-04',
      key: 'tenants-agent-04',
    },
  }),
  cache: new CacheModule({
    cache: new InMemoryLruCache({ limit: 500 }),
  }),
} as const

describe('Tenants Storage Update', () => {
  test('auto update storage', async () => {
    // Create multi-tenant agents
    const agent = new Agent({
      config: {
        ...agentConfig,
        autoUpdateStorageOnStartup: true,
      },
      modules,
      dependencies: agentDependencies,
    })

    // Delete existing wallet at this path
    const fileSystem = agent.dependencyManager.resolve<FileSystem>(InjectionSymbols.FileSystem)
    await fileSystem.delete(path.join(fileSystem.dataPath, 'wallet', modules.askar.config.store.id))

    const askarStoreConfig = agent.modules.askar.config.store
    await agent.modules.askar.importStore({
      importFromStore: {
        id: askarStoreConfig.id,
        key: askarStoreConfig.key,
        keyDerivationMethod: askarStoreConfig.keyDerivationMethod,
        database: { type: 'sqlite', config: { path: path.join(__dirname, 'tenants-04.db') } },
      },
    })
    await agent.initialize()

    // Expect tenant storage version to be still 0.4
    const tenant = await agent.modules.tenants.getTenantById('1d45d3c2-3480-4375-ac6f-47c322f091b0')
    expect(tenant.storageVersion).toBe('0.4')

    // Open/close tenant agent so that the storage is updated
    await (
      await agent.modules.tenants.getTenantAgent({ tenantId: '1d45d3c2-3480-4375-ac6f-47c322f091b0' })
    ).endSession()

    const updatedTenant = await agent.modules.tenants.getTenantById('1d45d3c2-3480-4375-ac6f-47c322f091b0')
    expect(updatedTenant.storageVersion).toBe(UpdateAssistant.frameworkStorageVersion)

    await agent.shutdown()
  })

  test('error when trying to open session for tenant when autoUpdateStorageOnStartup is disabled', async () => {
    // Create multi-tenant agents
    const agent = new Agent({
      config: agentConfig,
      modules,
      dependencies: agentDependencies,
    })

    // Delete existing wallet at this path
    const fileSystem = agent.dependencyManager.resolve<FileSystem>(InjectionSymbols.FileSystem)
    await fileSystem.delete(path.join(fileSystem.dataPath, 'wallet', modules.askar.config.store.id))

    const askarStoreConfig = agent.modules.askar.config.store
    await agent.modules.askar.importStore({
      importFromStore: {
        id: askarStoreConfig.id,
        key: askarStoreConfig.key,
        keyDerivationMethod: askarStoreConfig.keyDerivationMethod,
        database: { type: 'sqlite', config: { path: path.join(__dirname, 'tenants-04.db') } },
      },
    })

    // Update root agent (but not tenants)
    const updateAssistant = new UpdateAssistant(agent)
    await updateAssistant.initialize()
    await updateAssistant.update()

    // Initialize agent
    await agent.initialize()

    // Expect tenant storage version to be still 0.4
    const tenant = await agent.modules.tenants.getTenantById('1d45d3c2-3480-4375-ac6f-47c322f091b0')
    expect(tenant.storageVersion).toBe('0.4')

    // Should throw error because not up to date and autoUpdateStorageOnStartup is not true
    await expect(
      agent.modules.tenants.getTenantAgent({ tenantId: '1d45d3c2-3480-4375-ac6f-47c322f091b0' })
    ).rejects.toThrow(
      /Storage for tenant 1d45d3c2-3480-4375-ac6f-47c322f091b0 is at version 0.4, which is too old for this version of Credo/
    )

    await agent.shutdown()
  })

  test('update tenant agent manually using update assistant', async () => {
    // Create multi-tenant agents
    const agent = new Agent({
      config: agentConfig,
      modules,
      dependencies: agentDependencies,
    })

    // Delete existing wallet at this path
    const fileSystem = agent.dependencyManager.resolve<FileSystem>(InjectionSymbols.FileSystem)
    await fileSystem.delete(path.join(fileSystem.dataPath, 'wallet', modules.askar.config.store.id))

    const askarStoreConfig = agent.modules.askar.config.store
    await agent.modules.askar.importStore({
      importFromStore: {
        id: askarStoreConfig.id,
        key: askarStoreConfig.key,
        keyDerivationMethod: askarStoreConfig.keyDerivationMethod,
        database: { type: 'sqlite', config: { path: path.join(__dirname, 'tenants-04.db') } },
      },
    })

    // Update root agent (but not tenants)
    const updateAssistant = new UpdateAssistant(agent)
    await updateAssistant.initialize()
    await updateAssistant.update()

    // Initialize agent
    await agent.initialize()

    // Expect tenant storage version to be still 0.4
    const tenant = await agent.modules.tenants.getTenantById('1d45d3c2-3480-4375-ac6f-47c322f091b0')
    expect(tenant.storageVersion).toBe('0.4')

    // Getting tenant should now throw error because not up to date
    await expect(
      agent.modules.tenants.getTenantAgent({ tenantId: '1d45d3c2-3480-4375-ac6f-47c322f091b0' })
    ).rejects.toThrow(
      /Storage for tenant 1d45d3c2-3480-4375-ac6f-47c322f091b0 is at version 0.4, which is too old for this version of Credo/
    )

    const tenantSessionCoordinator = agent.dependencyManager.resolve(TenantSessionCoordinator)
    expect(tenantSessionCoordinator.getSessionCountForTenant(tenant.id)).toBe(0)

    // Update tenant to the previous storage version, which this version of Credo runs on without updating
    const { minimumSupportedStorageVersion, frameworkStorageVersion } = UpdateAssistant
    await agent.modules.tenants.updateTenantStorage({
      tenantId: tenant.id,
      updateOptions: { updateToVersion: minimumSupportedStorageVersion },
    })

    // Should have closed session after upgrade
    expect(tenantSessionCoordinator.getSessionCountForTenant(tenant.id)).toBe(0)

    // Expect the tenant to be on the previous storage version, while the root agent is on the framework storage version
    expect((await agent.modules.tenants.getTenantById(tenant.id)).storageVersion).toBe(minimumSupportedStorageVersion)
    expect(await updateAssistant.getCurrentAgentStorageVersion()).toBe(frameworkStorageVersion)

    // Getting tenant should now work, without updating its storage
    await expect(
      agent.modules.tenants.withTenantAgent({ tenantId: '1d45d3c2-3480-4375-ac6f-47c322f091b0' }, async () => {
        /* no-op */
      })
    ).resolves.toBeUndefined()
    expect((await agent.modules.tenants.getTenantById(tenant.id)).storageVersion).toBe(minimumSupportedStorageVersion)

    // The tenant on the previous storage version is still reported as outdated
    const outdatedTenants = await agent.modules.tenants.getTenantsWithOutdatedStorage()
    expect(outdatedTenants).toHaveLength(3)
    expect(outdatedTenants.map((outdatedTenant) => outdatedTenant.id)).toContain(tenant.id)

    // Update tenants in parallel
    const updatePromises = outdatedTenants.map((tenant) =>
      agent.modules.tenants.updateTenantStorage({
        tenantId: tenant.id,
      })
    )

    await Promise.all(updatePromises)

    // Expect tenant storage version to be the framework storage version
    expect((await agent.modules.tenants.getTenantById(tenant.id)).storageVersion).toBe(frameworkStorageVersion)

    // Now there should be no outdated tenants
    const outdatedTenantsAfterUpdate = await agent.modules.tenants.getTenantsWithOutdatedStorage()
    expect(outdatedTenantsAfterUpdate).toHaveLength(0)

    await agent.shutdown()
  })
})
