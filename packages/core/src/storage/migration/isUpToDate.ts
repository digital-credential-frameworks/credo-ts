import type { VersionString } from '../../utils/version'
import { isFirstVersionEqualToSecond, isFirstVersionHigherThanSecond, parseVersionString } from '../../utils/version'
import type { UpdateToVersion } from './updates'

import { CURRENT_FRAMEWORK_STORAGE_VERSION, MINIMUM_SUPPORTED_STORAGE_VERSION } from './updates'

export function isStorageUpToDate(storageVersion: VersionString, updateToVersion?: UpdateToVersion) {
  const currentStorageVersion = parseVersionString(storageVersion)
  const compareToVersion = parseVersionString(updateToVersion ?? CURRENT_FRAMEWORK_STORAGE_VERSION)

  const isUpToDate =
    isFirstVersionEqualToSecond(currentStorageVersion, compareToVersion) ||
    isFirstVersionHigherThanSecond(currentStorageVersion, compareToVersion)

  return isUpToDate
}

/**
 * Whether the framework runs on storage at this version without updating it.
 */
export function isStorageVersionSupported(storageVersion: VersionString) {
  return (
    isStorageUpToDate(storageVersion, MINIMUM_SUPPORTED_STORAGE_VERSION) &&
    !isStorageVersionNewerThanFramework(storageVersion)
  )
}

export function isStorageVersionNewerThanFramework(storageVersion: VersionString) {
  return isFirstVersionHigherThanSecond(
    parseVersionString(storageVersion),
    parseVersionString(CURRENT_FRAMEWORK_STORAGE_VERSION)
  )
}
