import type { Askar, KdfMethod } from '@askar-ts/core'
import {
  type AskarPostgresCredentials,
  type AskarPostgresStorageConfig,
  type AskarSqliteStorageConfig,
  isAskarPostgresStorageConfig,
} from './AskarStorageConfig'
import { AskarStoreError } from './error'

export enum AskarMultiWalletDatabaseScheme {
  /**
   * Each wallet get its own database and uses a separate store.
   */
  DatabasePerWallet = 'DatabasePerWallet',

  /**
   * All wallets are stored in a single database, but each wallet uses a separate profile.
   */
  ProfilePerWallet = 'ProfilePerWallet',
}

/**
 * The `NativeAskar` class exported from `@askar-ts/core` (and re-exported by the platform packages).
 */
export interface NativeAskarLike {
  readonly instance: Askar
}

export interface AskarModuleConfigStoreOptions {
  /**
   * The id of the store, and also the default profile that will be used for the root agent instance.
   *
   * - When SQLite is used that is not in-memory this will influence the path where the SQLite database is stored.
   * - When Postgres is used, this determines the database.
   */
  id: string

  /**
   * The key to open the store
   */
  key: string

  /**
   * Key derivation method to use for opening the store.
   *
   * - `kdf:argon2i:mod` - most secure
   * - `kdf:argon2i:int` - faster, less secure
   * - `raw` - no key derivation. Useful if key is stored in e.g. the keychain on-device backed by biometrics.
   *
   * @default 'kdf:argon2i:mod'
   */
  keyDerivationMethod?: `${KdfMethod.Argon2IInt}` | `${KdfMethod.Argon2IMod}` | `${KdfMethod.Raw}`

  /**
   * The backend to use with backend specific configuraiton options.
   *
   * If not provided SQLite will be used by default
   */
  database?: AskarSqliteStorageConfig | AskarPostgresStorageConfig
}

export interface AskarModuleConfigOptions {
  /**
   * Store configuration used for askar.
   *
   * If `multiWalletDatabaseScheme` is set to `AskarMultiWalletDatabaseScheme.DatabasePerWallet` a new store will be created
   * for each tenant. For performance reasons it is recommended to use `AskarMultiWalletDatabaseScheme.ProfilePerWallet`.
   */
  store: AskarModuleConfigStoreOptions

  /**
   * The askar instance to use. You can pass either the `NativeAskar` class, which resolves the registered
   * native binding lazily on each access, or an `Askar` instance directly (e.g. the deprecated `askar` export).
   *
   * Passing `NativeAskar` is recommended, as the deprecated `askar` export is only populated after the platform package
   * has been imported, which can result in `undefined` depending on import order (e.g. with ESM or bundlers).
   *
   * ## Node.JS
   *
   * ```ts
   * import { NativeAskar } from '@askar-ts/nodejs'
   *
   * const agent = new Agent({
   *  config: {},
   *  dependencies: agentDependencies,
   *  modules: {
   *   askar: new AskarModule({
   *      askar: NativeAskar,
   *   })
   *  }
   * })
   * ```
   *
   * ## React Native
   *
   * ```ts
   * import { NativeAskar } from '@askar-ts/react-native'
   *
   * const agent = new Agent({
   *  config: {},
   *  dependencies: agentDependencies,
   *  modules: {
   *   askar: new AskarModule({
   *      askar: NativeAskar,
   *   })
   *  }
   * })
   * ```
   */
  askar: Askar | NativeAskarLike

  /**
   * Determine the strategy for storing wallets if multiple wallets are used in a single agent.
   * This is mostly the case in multi-tenancy, and determines whether each tenant will get a separate
   * database, or whether all wallets will be stored in a single database, using a different profile
   * for each wallet.
   *
   * @default {@link AskarMultiWalletDatabaseScheme.DatabasePerWallet} (for backwards compatibility)
   */
  multiWalletDatabaseScheme?: AskarMultiWalletDatabaseScheme

  /**
   * Whether to enable and register the `AskarKeyManagementService` for key management and cryptographic operations.
   *
   * @default true
   */
  enableKms?: boolean

  /**
   * Whether to enable and register the `AskarStorageService` for storage
   *
   * @default true
   */
  enableStorage?: boolean
}

/**
 * @public
 */
export class AskarModuleConfig {
  private options: AskarModuleConfigOptions

  /**
   * The optional callback from the postgres store config that returns the credentials. When Askar returns an
   * unauthorized error, Credo calls it and retries once with the new credentials. To update the credentials before
   * that happens, call `setDatabaseCredentials` on the Askar API. Together they handle password rotation, rotation that
   * alternates between two users (AWS) and AWS IAM tokens, which expire after 15 minutes.
   *
   * It stays after the credentials replaced it in the store config.
   */
  public readonly databaseCredentialsCallback?: () => Promise<AskarPostgresCredentials>

  public constructor(options: AskarModuleConfigOptions) {
    this.options = options

    const { database } = options.store
    if (isAskarPostgresStorageConfig(database) && typeof database.credentials === 'function') {
      this.databaseCredentialsCallback = database.credentials
    }
  }

  /** See {@link AskarModuleConfigOptions.askar} */
  public get askar(): Askar {
    const askar = this.options.askar

    // NativeAskar resolves the registered native binding on each access
    return 'instance' in askar ? askar.instance : askar
  }

  /** See {@link AskarModuleConfigOptions.multiWalletDatabaseScheme} */
  public get multiWalletDatabaseScheme() {
    return this.options.multiWalletDatabaseScheme ?? AskarMultiWalletDatabaseScheme.DatabasePerWallet
  }

  public get store() {
    return this.options.store
  }

  /**
   * Replaces the postgres credentials of the store config.
   *
   * @throws {AskarStoreError} if the store doesn't use postgres
   */
  public setDatabaseCredentials(credentials: AskarPostgresCredentials) {
    const { store } = this.options
    if (!isAskarPostgresStorageConfig(store.database)) {
      throw new AskarStoreError('Setting the database credentials is only supported for postgres')
    }

    this.options = { ...this.options, store: { ...store, database: { ...store.database, credentials } } }
  }

  public get enableKms() {
    return this.options.enableKms ?? true
  }

  public get enableStorage() {
    return this.options.enableStorage ?? true
  }
}
