import type { DependencyManager, Module } from '../../plugins'
import { W3cCredentialStatusVerifierToken } from '../vc/W3cCredentialStatusVerifier'
import {
  BitstringStatusListModuleConfig,
  type BitstringStatusListModuleConfigOptions,
} from './BitstringStatusListModuleConfig'
import { BitstringStatusListService } from './BitstringStatusListService'

/**
 * @public
 */
export class BitstringStatusListModule implements Module {
  public readonly config: BitstringStatusListModuleConfig

  public constructor(options?: BitstringStatusListModuleConfigOptions) {
    this.config = new BitstringStatusListModuleConfig(options)
  }

  public register(dependencyManager: DependencyManager) {
    dependencyManager.registerInstance(BitstringStatusListModuleConfig, this.config)
    dependencyManager.registerSingleton(BitstringStatusListService)

    // The W3C credential services verify the credentialStatus through this token
    dependencyManager.registerSingleton(W3cCredentialStatusVerifierToken, BitstringStatusListService)
  }
}
