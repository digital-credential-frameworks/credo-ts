import type { DidCommEncryptedMessage, DidCommPickupInboxState } from '@credo-ts/didcomm'
import { foreignKey, index, integer, jsonb, pgEnum, pgTable, text, timestamp, unique } from 'drizzle-orm/pg-core'
import { getPostgresBaseRecordTable, postgresBaseRecordIndexes } from '../../postgres/baseRecord'
import { exhaustiveArray } from '../../util'
import { didcommConnection } from '../connection-record/postgres'

export const didcommPickupInboxStates = exhaustiveArray(
  {} as DidCommPickupInboxState,
  ['pending', 'processed', 'dead'] as const
)
export const didcommPickupInboxStateEnum = pgEnum('DidcommPickupInboxState', didcommPickupInboxStates)

export const didcommPickupInbox = pgTable(
  'DidcommPickupInbox',
  {
    ...getPostgresBaseRecordTable(),

    connectionId: text('connection_id').notNull(),
    messageId: text('message_id').notNull(),
    message: jsonb().$type<DidCommEncryptedMessage>().notNull(),
    receivedAt: timestamp('received_at', { withTimezone: true, precision: 3 }),
    state: didcommPickupInboxStateEnum().notNull(),
    attempts: integer().notNull(),
    lastError: text('last_error'),
  },
  (table) => [
    ...postgresBaseRecordIndexes(table, 'didcommPickupInbox'),
    unique().on(table.contextCorrelationId, table.connectionId, table.messageId),
    index('didcommPickupInbox_state_idx').on(table.contextCorrelationId, table.state),
    foreignKey({
      columns: [table.connectionId, table.contextCorrelationId],
      foreignColumns: [didcommConnection.id, didcommConnection.contextCorrelationId],
    }).onDelete('cascade'),
  ]
)
