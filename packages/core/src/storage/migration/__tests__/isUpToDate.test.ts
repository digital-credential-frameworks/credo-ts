import type { VersionString } from '../../../utils/version'
import { isStorageVersionNewerThanFramework, isStorageVersionSupported } from '../isUpToDate'

describe('storage version support', () => {
  test.each<[VersionString, boolean, boolean]>([
    ['0.3.1', false, false],
    ['0.4', false, false],
    ['0.5', true, false],
    ['0.5.1', true, false],
    ['0.8', true, false],
    ['0.8.1', false, true],
    ['0.9', false, true],
    ['1.0', false, true],
  ])('storage version %s: supported %s, newer than framework %s', (storageVersion, supported, newer) => {
    expect(isStorageVersionSupported(storageVersion)).toBe(supported)
    expect(isStorageVersionNewerThanFramework(storageVersion)).toBe(newer)
  })
})
