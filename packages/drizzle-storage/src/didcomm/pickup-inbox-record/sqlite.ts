import type { DidCommEncryptedMessage, DidCommPickupInboxState } from '@credo-ts/didcomm'
import { foreignKey, index, integer, sqliteTable, text, unique } from 'drizzle-orm/sqlite-core'
import { getSqliteBaseRecordTable, sqliteBaseRecordIndexes } from '../../sqlite/baseRecord'
import { didcommConnection } from '../connection-record/sqlite'

export const didcommPickupInbox = sqliteTable(
  'DidcommPickupInbox',
  {
    ...getSqliteBaseRecordTable(),

    connectionId: text('connection_id').notNull(),
    messageId: text('message_id').notNull(),
    message: text({ mode: 'json' }).$type<DidCommEncryptedMessage>().notNull(),
    receivedAt: integer('received_at', { mode: 'timestamp_ms' }),
    state: text().$type<DidCommPickupInboxState>().notNull(),
    attempts: integer().notNull(),
    lastError: text('last_error'),
  },
  (table) => [
    ...sqliteBaseRecordIndexes(table, 'didcommPickupInbox'),
    unique().on(table.contextCorrelationId, table.connectionId, table.messageId),
    index('didcommPickupInbox_state_idx').on(table.contextCorrelationId, table.state),
    foreignKey({
      columns: [table.connectionId, table.contextCorrelationId],
      foreignColumns: [didcommConnection.id, didcommConnection.contextCorrelationId],
    }).onDelete('cascade'),
  ]
)
