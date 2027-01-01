import type { DependencyManager, Module } from '../../plugins'

import { DifPresentationExchangeService } from './DifPresentationExchangeService'

/**
 * @public
 * @deprecated Presentation Exchange moves to the `@credo-ts/didcomm-presentation-exchange` package in 0.8, which needs no module.
 */
export class DifPresentationExchangeModule implements Module {
  /**
   * Registers the dependencies of the presentation-exchange module on the dependency manager.
   */
  public register(dependencyManager: DependencyManager) {
    // service
    dependencyManager.registerSingleton(DifPresentationExchangeService)
  }
}
