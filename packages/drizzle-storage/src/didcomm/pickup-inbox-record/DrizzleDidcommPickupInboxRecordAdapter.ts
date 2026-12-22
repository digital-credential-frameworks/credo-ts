import { DidCommPickupInboxRecord } from '@credo-ts/didcomm'
import { BaseDrizzleRecordAdapter } from '../../adapter/BaseDrizzleRecordAdapter'
import type { DrizzleDatabase } from '../../DrizzleDatabase'
import * as postgres from './postgres'
import * as sqlite from './sqlite'

export class DrizzleDidcommPickupInboxRecordAdapter extends BaseDrizzleRecordAdapter<
  DidCommPickupInboxRecord,
  typeof postgres.didcommPickupInbox,
  typeof postgres,
  typeof sqlite.didcommPickupInbox,
  typeof sqlite
> {
  public constructor(database: DrizzleDatabase<typeof postgres, typeof sqlite>) {
    super(
      database,
      { postgres: postgres.didcommPickupInbox, sqlite: sqlite.didcommPickupInbox },
      DidCommPickupInboxRecord
    )
  }
}
