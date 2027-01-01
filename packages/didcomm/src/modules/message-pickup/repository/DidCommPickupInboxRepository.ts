import { EventEmitter, InjectionSymbols, inject, injectable, Repository, type StorageService } from '@credo-ts/core'

import { DidCommPickupInboxRecord } from './DidCommPickupInboxRecord'

@injectable()
export class DidCommPickupInboxRepository extends Repository<DidCommPickupInboxRecord> {
  public constructor(
    @inject(InjectionSymbols.StorageService) storageService: StorageService<DidCommPickupInboxRecord>,
    eventEmitter: EventEmitter
  ) {
    super(DidCommPickupInboxRecord, storageService, eventEmitter)
  }
}
