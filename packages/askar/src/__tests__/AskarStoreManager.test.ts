import { rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { AskarError, AskarErrorCode, KdfMethod, OpenSession, Store, StoreKeyMethod } from '@askar-ts/core'
import { NativeAskar } from '@askar-ts/nodejs'
import { InjectionSymbols, utils } from '@credo-ts/core'
import { getAgentConfig, getAgentContext } from '../../../core/tests'
import { NodeFileSystem } from '../../../node/src/NodeFileSystem'
import { AskarModuleConfig, type AskarModuleConfigStoreOptions } from '../AskarModuleConfig'
import type { AskarPostgresCredentials, AskarPostgresStorageConfig } from '../AskarStorageConfig'
import { AskarStoreManager } from '../AskarStoreManager'
import { AskarStoreAlreadyRegisteredError, AskarStoreError } from '../error'

function getPostgresStoreConfig(
  id: string,
  credentials: AskarPostgresStorageConfig['credentials']
): AskarModuleConfigStoreOptions {
  return {
    id,
    key: 'CwNJroKHTSSj3XvE7ZAnuKiTn2C4QkFvxEqfm5rzhNrb',
    keyDerivationMethod: 'raw',
    database: { type: 'postgres', config: { host: 'localhost:5432' }, credentials },
  }
}

// An in-memory store stands in for the postgres store, so the tests don't need a database
async function getPostgresStandInStore() {
  const store = await Store.provision({
    uri: 'sqlite://:memory:',
    keyMethod: new StoreKeyMethod(KdfMethod.Raw),
    passKey: 'CwNJroKHTSSj3XvE7ZAnuKiTn2C4QkFvxEqfm5rzhNrb',
    recreate: true,
  })
  const setDatabaseCredentialsSpy = vi.spyOn(store, 'setDatabaseCredentials').mockResolvedValue()

  return { store, setDatabaseCredentialsSpy }
}

function getStoreManagerAndContext(store: AskarModuleConfigStoreOptions) {
  const config = new AskarModuleConfig({ askar: NativeAskar, store })
  const agentContext = getAgentContext({
    agentConfig: getAgentConfig('AskarStoreManager'),
    registerInstances: [
      [InjectionSymbols.FileSystem, new NodeFileSystem()],
      [AskarModuleConfig, config],
    ],
  })

  return { agentContext, config, storeManager: new AskarStoreManager(new NodeFileSystem(), config) }
}

describe('AskarStoreManager', () => {
  const storeDirectory = path.join(tmpdir(), 'credo-askar-store-manager', utils.uuid())

  afterEach(() => {
    vi.restoreAllMocks()
  })

  afterAll(async () => {
    await rm(storeDirectory, { recursive: true, force: true })
  })

  it('opens the store once when sessions are opened concurrently', async () => {
    const { agentContext, storeManager } = getStoreManagerAndContext({
      id: 'concurrent-sessions',
      key: 'CwNJroKHTSSj3XvE7ZAnuKiTn2C4QkFvxEqfm5rzhNrb',
      keyDerivationMethod: 'raw',
      database: { type: 'sqlite', config: { inMemory: true } },
    })

    const openSpy = vi.spyOn(Store, 'open')
    const provisionSpy = vi.spyOn(Store, 'provision')

    await Promise.all([
      storeManager.withSession(agentContext, () => undefined),
      storeManager.withSession(agentContext, () => undefined),
    ])

    expect(openSpy).toHaveBeenCalledTimes(1)
    expect(provisionSpy).toHaveBeenCalledTimes(1)

    await storeManager.closeStore(agentContext)
  })

  it('closes the store that loses a concurrent open', async () => {
    const { agentContext, storeManager } = getStoreManagerAndContext({
      id: 'concurrent-open',
      key: 'CwNJroKHTSSj3XvE7ZAnuKiTn2C4QkFvxEqfm5rzhNrb',
      keyDerivationMethod: 'raw',
      database: {
        type: 'sqlite',
        config: { path: path.join(storeDirectory, utils.uuid(), 'sqlite.db') },
      },
    })

    await storeManager.provisionStore(agentContext)
    await storeManager.closeStore(agentContext)

    const closeSpy = vi.spyOn(Store.prototype, 'close')
    const results = await Promise.allSettled([
      storeManager.openStore(agentContext),
      storeManager.openStore(agentContext),
    ])

    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1)
    expect(results.find((result) => result.status === 'rejected')).toEqual({
      status: 'rejected',
      reason: expect.any(AskarStoreAlreadyRegisteredError),
    })
    expect(closeSpy).toHaveBeenCalledTimes(1)
    expect(storeManager.isStoreOpen(agentContext)).toBe(true)

    await storeManager.deleteStore(agentContext)
  })

  it('uses the store opened by openStore while a session is opening the store', async () => {
    const { agentContext, storeManager } = getStoreManagerAndContext({
      id: 'concurrent-session-and-open',
      key: 'CwNJroKHTSSj3XvE7ZAnuKiTn2C4QkFvxEqfm5rzhNrb',
      keyDerivationMethod: 'raw',
      database: {
        type: 'sqlite',
        config: { path: path.join(storeDirectory, utils.uuid(), 'sqlite.db') },
      },
    })

    await storeManager.provisionStore(agentContext)
    await storeManager.closeStore(agentContext)

    // Hold the open started by the session until openStore has registered its store
    const openStore = Store.open.bind(Store)
    let onSessionOpenStarted!: () => void
    const sessionOpenStarted = new Promise<void>((resolve) => {
      onSessionOpenStarted = resolve
    })
    let onReleaseSessionOpen!: () => void
    const releaseSessionOpen = new Promise<void>((resolve) => {
      onReleaseSessionOpen = resolve
    })
    vi.spyOn(Store, 'open').mockImplementationOnce(async (options) => {
      onSessionOpenStarted()
      await releaseSessionOpen
      return openStore(options)
    })
    const closeSpy = vi.spyOn(Store.prototype, 'close')

    const session = storeManager.withSession(agentContext, () => 'session result')
    await sessionOpenStarted
    const store = await storeManager.openStore(agentContext)
    onReleaseSessionOpen()

    await expect(session).resolves.toBe('session result')
    expect(closeSpy).toHaveBeenCalledTimes(1)
    expect(closeSpy.mock.contexts[0]).not.toBe(store)
    expect(storeManager.isStoreOpen(agentContext)).toBe(true)

    await storeManager.deleteStore(agentContext)
  })

  it('throws the error from losing a concurrent provision without wrapping it', async () => {
    const { agentContext, storeManager } = getStoreManagerAndContext({
      id: 'concurrent-provision',
      key: 'CwNJroKHTSSj3XvE7ZAnuKiTn2C4QkFvxEqfm5rzhNrb',
      keyDerivationMethod: 'raw',
      database: { type: 'sqlite', config: { inMemory: true } },
    })

    // Hold the first provision until the second one has registered its store
    const provisionStore = Store.provision.bind(Store)
    let onReleaseFirstProvision!: () => void
    const releaseFirstProvision = new Promise<void>((resolve) => {
      onReleaseFirstProvision = resolve
    })
    vi.spyOn(Store, 'provision').mockImplementationOnce(async (options) => {
      await releaseFirstProvision
      return provisionStore(options)
    })

    const firstProvision = storeManager.provisionStore(agentContext)
    await storeManager.provisionStore(agentContext)
    onReleaseFirstProvision()

    await expect(firstProvision).rejects.toBeInstanceOf(AskarStoreAlreadyRegisteredError)

    await storeManager.closeStore(agentContext)
  })

  it('throws AskarStoreAlreadyRegisteredError when closing the store that loses a concurrent provision fails', async () => {
    const { agentContext, storeManager } = getStoreManagerAndContext({
      id: 'concurrent-provision-close-error',
      key: 'CwNJroKHTSSj3XvE7ZAnuKiTn2C4QkFvxEqfm5rzhNrb',
      keyDerivationMethod: 'raw',
      database: { type: 'sqlite', config: { inMemory: true } },
    })

    // Hold the first provision until the second one has registered its store
    const provisionStore = Store.provision.bind(Store)
    let onReleaseFirstProvision!: () => void
    const releaseFirstProvision = new Promise<void>((resolve) => {
      onReleaseFirstProvision = resolve
    })
    vi.spyOn(Store, 'provision').mockImplementationOnce(async (options) => {
      await releaseFirstProvision
      return provisionStore(options)
    })

    const firstProvision = storeManager.provisionStore(agentContext)
    await storeManager.provisionStore(agentContext)

    const closeStore = Store.prototype.close
    vi.spyOn(Store.prototype, 'close').mockImplementationOnce(async function (this: Store) {
      await closeStore.call(this)
      throw new Error('close failed')
    })
    onReleaseFirstProvision()

    await expect(firstProvision).rejects.toBeInstanceOf(AskarStoreAlreadyRegisteredError)
    expect(storeManager.isStoreOpen(agentContext)).toBe(true)

    await storeManager.closeStore(agentContext)
  })

  it('sets the database credentials on the config and the open store', async () => {
    const { agentContext, config, storeManager } = getStoreManagerAndContext(
      getPostgresStoreConfig('database-credentials', { account: 'postgres', password: 'old-password' })
    )
    const { store, setDatabaseCredentialsSpy } = await getPostgresStandInStore()
    vi.spyOn(Store, 'open').mockResolvedValueOnce(store)

    await storeManager.openStore(agentContext)
    await storeManager.setDatabaseCredentials(agentContext, { account: 'other-user', password: 'new-password' })

    expect(setDatabaseCredentialsSpy).toHaveBeenCalledExactlyOnceWith({
      username: 'other-user',
      password: 'new-password',
    })
    expect(config.store.database).toMatchObject({ credentials: { account: 'other-user', password: 'new-password' } })

    await storeManager.closeStore(agentContext)
    await storeManager.setDatabaseCredentials(agentContext, { account: 'postgres', password: 'newer-password' })

    expect(setDatabaseCredentialsSpy).toHaveBeenCalledOnce()
    expect(config.store.database).toMatchObject({ credentials: { account: 'postgres', password: 'newer-password' } })
  })

  it('throws when setting the database credentials of a sqlite store', async () => {
    const { agentContext, storeManager } = getStoreManagerAndContext({
      id: 'database-credentials-sqlite',
      key: 'CwNJroKHTSSj3XvE7ZAnuKiTn2C4QkFvxEqfm5rzhNrb',
      keyDerivationMethod: 'raw',
      database: { type: 'sqlite', config: { inMemory: true } },
    })

    await expect(
      storeManager.setDatabaseCredentials(agentContext, { account: 'postgres', password: 'new-password' })
    ).rejects.toThrow(new AskarStoreError('Setting the database credentials is only supported for postgres'))
  })

  describe('credentials callback', () => {
    const unauthorizedError = new AskarError({ code: AskarErrorCode.Unauthorized, message: 'Unauthorized' })

    it('calls the callback on the first open and refreshes the credentials when postgres rejects them', async () => {
      const credentialsCallback = vi
        .fn<() => Promise<AskarPostgresCredentials>>()
        .mockResolvedValueOnce({ account: 'postgres', password: 'first-password' })
        .mockResolvedValueOnce({ account: 'postgres', password: 'second-password' })
      const { agentContext, config, storeManager } = getStoreManagerAndContext(
        getPostgresStoreConfig('credentials-callback', credentialsCallback)
      )
      const { store, setDatabaseCredentialsSpy } = await getPostgresStandInStore()
      const openSpy = vi.spyOn(Store, 'open').mockRejectedValueOnce(unauthorizedError).mockResolvedValueOnce(store)

      await storeManager.openStore(agentContext)

      expect(credentialsCallback).toHaveBeenCalledTimes(2)
      expect(openSpy.mock.calls[0][0].uri).toContain('postgres:first-password@')
      expect(openSpy.mock.calls[1][0].uri).toContain('postgres:second-password@')

      // A push replaces the credentials until the next refresh
      await storeManager.setDatabaseCredentials(agentContext, { account: 'postgres', password: 'pushed-password' })
      expect(config.store.database).toMatchObject({ credentials: { password: 'pushed-password' } })
      expect(credentialsCallback).toHaveBeenCalledTimes(2)

      credentialsCallback.mockResolvedValueOnce({ account: 'other-user', password: 'third-password' })
      vi.spyOn(OpenSession.prototype, 'open').mockRejectedValueOnce(unauthorizedError)

      await expect(storeManager.withSession(agentContext, () => 'session result')).resolves.toBe('session result')
      expect(credentialsCallback).toHaveBeenCalledTimes(3)
      expect(setDatabaseCredentialsSpy).toHaveBeenLastCalledWith({ username: 'other-user', password: 'third-password' })
      expect(config.store.database).toMatchObject({
        credentials: { account: 'other-user', password: 'third-password' },
      })

      await storeManager.closeStore(agentContext)
    })

    it('uses credentials pushed before the first open without calling the callback', async () => {
      const credentialsCallback = vi.fn(async () => ({ account: 'postgres', password: 'password' }))
      const { agentContext, storeManager } = getStoreManagerAndContext(
        getPostgresStoreConfig('credentials-callback-pushed', credentialsCallback)
      )
      const { store } = await getPostgresStandInStore()
      const openSpy = vi.spyOn(Store, 'open').mockResolvedValueOnce(store)

      await storeManager.setDatabaseCredentials(agentContext, { account: 'postgres', password: 'pushed-password' })
      await storeManager.openStore(agentContext)

      expect(credentialsCallback).not.toHaveBeenCalled()
      expect(openSpy.mock.calls[0][0].uri).toContain('postgres:pushed-password@')

      await storeManager.closeStore(agentContext)
    })

    it('calls the callback once for concurrent failures', async () => {
      const credentialsCallback = vi.fn(async () => ({ account: 'postgres', password: 'password' }))
      const { agentContext, storeManager } = getStoreManagerAndContext(
        getPostgresStoreConfig('credentials-callback-concurrent', credentialsCallback)
      )
      const { store } = await getPostgresStandInStore()
      vi.spyOn(Store, 'open').mockResolvedValueOnce(store)
      await storeManager.openStore(agentContext)

      const openSessionSpy = vi
        .spyOn(OpenSession.prototype, 'open')
        .mockRejectedValueOnce(unauthorizedError)
        .mockRejectedValueOnce(unauthorizedError)
        .mockRejectedValueOnce(unauthorizedError)

      await Promise.all([
        storeManager.withSession(agentContext, () => undefined),
        storeManager.withSession(agentContext, () => undefined),
        storeManager.withTransaction(agentContext, () => undefined),
      ])

      expect(openSessionSpy).toHaveBeenCalledTimes(6)
      expect(credentialsCallback).toHaveBeenCalledTimes(2)

      await storeManager.closeStore(agentContext)
    })

    it('throws when the refreshed credentials are rejected too', async () => {
      const credentialsCallback = vi.fn(async () => ({ account: 'postgres', password: 'password' }))
      const { agentContext, storeManager } = getStoreManagerAndContext(
        getPostgresStoreConfig('credentials-callback-rejected', credentialsCallback)
      )
      const { store } = await getPostgresStandInStore()
      vi.spyOn(Store, 'open').mockResolvedValueOnce(store)
      await storeManager.openStore(agentContext)

      const callback = vi.fn()
      vi.spyOn(OpenSession.prototype, 'open')
        .mockRejectedValueOnce(unauthorizedError)
        .mockRejectedValueOnce(unauthorizedError)

      await expect(storeManager.withSession(agentContext, callback)).rejects.toBe(unauthorizedError)
      expect(credentialsCallback).toHaveBeenCalledTimes(2)
      expect(callback).not.toHaveBeenCalled()

      await storeManager.closeStore(agentContext)
    })
  })

  it('throws an unauthorized error without a credentials callback', async () => {
    const { agentContext, storeManager } = getStoreManagerAndContext(
      getPostgresStoreConfig('credentials-object-rejected', { account: 'postgres', password: 'password' })
    )
    const { store, setDatabaseCredentialsSpy } = await getPostgresStandInStore()
    vi.spyOn(Store, 'open').mockResolvedValueOnce(store)
    await storeManager.openStore(agentContext)

    const openSessionSpy = vi
      .spyOn(OpenSession.prototype, 'open')
      .mockRejectedValueOnce(new AskarError({ code: AskarErrorCode.Unauthorized, message: 'Unauthorized' }))

    await expect(storeManager.withSession(agentContext, () => undefined)).rejects.toMatchObject({
      code: AskarErrorCode.Unauthorized,
    })
    expect(openSessionSpy).toHaveBeenCalledOnce()
    expect(setDatabaseCredentialsSpy).not.toHaveBeenCalled()

    await storeManager.closeStore(agentContext)
  })
})
