import type { BaseAgent } from '../../agent/BaseAgent'
import type { VersionString } from '../../utils/version'
import { updateV0_3_1ToV0_4 } from './updates/0.3.1-0.4'
import { updateV0_3ToV0_3_1 } from './updates/0.3-0.3.1'
import { updateV0_4ToV0_5 } from './updates/0.4-0.5'
import { updateV0_5ToV0_8 } from './updates/0.5-0.8'

export const INITIAL_STORAGE_VERSION = '0.1'

export interface UpdateConfig {
  v0_1ToV0_2: V0_1ToV0_2UpdateConfig
}

export interface Update {
  fromVersion: VersionString
  toVersion: VersionString
  doUpdate: <Agent extends BaseAgent>(agent: Agent, updateConfig: UpdateConfig) => Promise<void>
}

export interface V0_1ToV0_2UpdateConfig {
  mediationRoleUpdateStrategy: 'allMediator' | 'allRecipient' | 'recipientIfEndpoint' | 'doNotChange'
}

export const DEFAULT_UPDATE_CONFIG: UpdateConfig = {
  v0_1ToV0_2: {
    mediationRoleUpdateStrategy: 'recipientIfEndpoint',
  },
}

export const supportedUpdates = [
  {
    fromVersion: '0.1',
    toVersion: '0.2',
    doUpdate: () => {}, // Nothing to do in Core module
  },
  {
    fromVersion: '0.2',
    toVersion: '0.3',
    doUpdate: () => {}, // Nothing to do in Core module
  },
  {
    fromVersion: '0.3',
    toVersion: '0.3.1',
    doUpdate: updateV0_3ToV0_3_1,
  },
  {
    fromVersion: '0.3.1',
    toVersion: '0.4',
    doUpdate: updateV0_3_1ToV0_4,
  },
  {
    fromVersion: '0.4',
    toVersion: '0.5',
    doUpdate: updateV0_4ToV0_5,
  },
  {
    fromVersion: '0.5',
    toVersion: '0.8',
    doUpdate: updateV0_5ToV0_8,
  },
] as const

// Current version is last toVersion from the supported updates
export const CURRENT_FRAMEWORK_STORAGE_VERSION = supportedUpdates[supportedUpdates.length - 1].toVersion as LastItem<
  typeof supportedUpdates
>['toVersion']

/**
 * The oldest storage version the framework runs on without updating it.
 *
 * TODO: Raise to '0.8' once storage 0.5 is no longer supported. Remove every existing update up to and including
 * 0.5 → 0.8, in core and in module `updates`, and the read-time upgrades for pre-0.8 data. Keeping older
 * updates would leave a gap before the next update, which `getNeededUpdates` rejects.
 */
export const MINIMUM_SUPPORTED_STORAGE_VERSION: UpdateToVersion = '0.5'

export const STORAGE_VERSION_RECORD_ID = 'STORAGE_VERSION_RECORD_ID'

type LastItem<T extends readonly unknown[]> = T extends readonly [...infer _, infer U] ? U : T[0] | undefined
export type UpdateToVersion = (typeof supportedUpdates)[number]['toVersion']
