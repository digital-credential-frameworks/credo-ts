import type { DependencyManager } from '../../../plugins'
import { Ed25519PublicJwk } from '../../kms'
import { EddsaRdfc2022Cryptosuite } from '../cryptosuites/eddsa-rdfc-2022/EddsaRdfc2022Cryptosuite'
import { W3cDataIntegrityCryptosuiteToken } from '../cryptosuites/types'
import { W3cDataIntegrityApi } from '../W3cDataIntegrityApi'
import { W3cDataIntegrityCryptosuiteRegistry } from '../W3cDataIntegrityCryptosuiteRegistry'
import { W3cDataIntegrityModule } from '../W3cDataIntegrityModule'
import { W3cDataIntegrityProofService } from '../W3cDataIntegrityProofService'

const dependencyManager = {
  registerInstance: vi.fn(),
  registerSingleton: vi.fn(),
  registerContextScoped: vi.fn(),
  resolve: vi.fn().mockReturnValue({ logger: { warn: vi.fn() } }),
} as unknown as DependencyManager

describe('W3cDataIntegrityModule wiring', () => {
  afterEach(() => {
    vi.clearAllMocks()
  })

  test('registers W3cDataIntegrityProofService and W3cDataIntegrityCryptosuiteRegistry', () => {
    const module = new W3cDataIntegrityModule()

    module.register(dependencyManager)

    expect(dependencyManager.registerSingleton).toHaveBeenCalledWith(W3cDataIntegrityProofService)
    expect(dependencyManager.registerSingleton).toHaveBeenCalledWith(W3cDataIntegrityCryptosuiteRegistry)
  })

  test('registers eddsa-rdfc-2022 for Ed25519 keys after eddsa-jcs-2022, so it is not the default', () => {
    const module = new W3cDataIntegrityModule()

    module.register(dependencyManager)

    const registeredCryptosuites = vi
      .mocked(dependencyManager.registerInstance)
      .mock.calls.filter(([token]) => token === W3cDataIntegrityCryptosuiteToken)
      .map(([, info]) => info as { cryptosuite: string; supportedPublicJwkTypes: unknown[] })

    expect(registeredCryptosuites).toContainEqual({
      cryptosuiteClass: EddsaRdfc2022Cryptosuite,
      cryptosuite: 'eddsa-rdfc-2022',
      supportedPublicJwkTypes: [Ed25519PublicJwk],
    })
    expect(
      registeredCryptosuites
        .filter((info) => info.supportedPublicJwkTypes.includes(Ed25519PublicJwk))
        .map((info) => info.cryptosuite)
    ).toEqual(['eddsa-jcs-2022', 'eddsa-rdfc-2022'])
  })

  test('exposes W3cDataIntegrityApi', () => {
    const module = new W3cDataIntegrityModule()

    expect(module.api).toBe(W3cDataIntegrityApi)
  })
})
