import { AskarError, type AskarErrorCode } from '@askar-ts/core'

export const isAskarError = (error: Error, askarErrorCode?: AskarErrorCode): error is AskarError =>
  error instanceof AskarError && (askarErrorCode === undefined || error.code === askarErrorCode)
