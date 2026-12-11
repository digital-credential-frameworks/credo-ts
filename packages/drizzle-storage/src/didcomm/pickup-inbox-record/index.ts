import type { DrizzleRecord } from '../../DrizzleRecord'
import { DrizzleDidcommPickupInboxRecordAdapter } from './DrizzleDidcommPickupInboxRecordAdapter'
import * as postgres from './postgres'
import * as sqlite from './sqlite'

export const didcommPickupInboxDrizzleRecord = {
  adapter: DrizzleDidcommPickupInboxRecordAdapter,
  postgres,
  sqlite,
} satisfies DrizzleRecord
