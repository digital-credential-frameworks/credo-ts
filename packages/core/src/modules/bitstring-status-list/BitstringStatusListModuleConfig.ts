export type CustomBitstringStatusListFetcherOptions = {
  /**
   * The default fetcher: an HTTPS GET of the url through the `fetch` of the agent, which rejects redirects.
   */
  defaultFetcher: () => Promise<string>
}

/**
 * Custom fetcher for the status list credential that the `statusListCredential` of a `BitstringStatusListEntry`
 * references. Use it to apply a network policy to the fetch, or to serve the status list credential from a cache.
 * It returns the status list credential as JSON text, or as a JWT. The status list credential is verified AFTER it is
 * returned.
 */
export type CustomBitstringStatusListFetcher = (
  url: string,
  options: CustomBitstringStatusListFetcherOptions
) => Promise<string>

export interface BitstringStatusListModuleConfigOptions {
  /**
   * @see {@link CustomBitstringStatusListFetcher}
   */
  customStatusListFetcher?: CustomBitstringStatusListFetcher

  /**
   * Maximum size in bytes of a fetched status list credential.
   *
   * @default the `maxResponseBytes` of the agent's `fetchLimits`
   */
  maxStatusListBytes?: number

  /**
   * The minimum number of statuses in a status list. Shorter lists are rejected, as they give the holders less herd
   * privacy. An ecosystem specification can set a lower bound.
   *
   * @default 131072
   */
  minimumNumberOfEntries?: number

  /**
   * Whether the status list credential must be issued by the issuer of the credential. Bitstring Status List allows
   * them to differ. When disabled, a status list credential from another issuer must be trusted like a credential, so
   * trust callbacks get it as the credential.
   *
   * @default true
   */
  requireSameIssuer?: boolean
}

/**
 * @public
 */
export class BitstringStatusListModuleConfig {
  private options: BitstringStatusListModuleConfigOptions

  public constructor(options?: BitstringStatusListModuleConfigOptions) {
    this.options = options ?? {}
  }

  public get customStatusListFetcher() {
    return this.options.customStatusListFetcher
  }

  public get maxStatusListBytes() {
    return this.options.maxStatusListBytes
  }

  public get minimumNumberOfEntries() {
    return this.options.minimumNumberOfEntries ?? 131072
  }

  public get requireSameIssuer() {
    return this.options.requireSameIssuer ?? true
  }
}
