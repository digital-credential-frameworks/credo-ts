import 'reflect-metadata'

export { ANONCREDS_W3C_CREDENTIAL_CRYPTOSUITE, AnonCredsW3cCredentialProof } from '@credo-ts/core'
export { AnonCredsApi } from './AnonCredsApi'
export * from './AnonCredsApiOptions'
export { AnonCredsModule } from './AnonCredsModule'
export {
  AnonCredsModuleConfig,
  type AnonCredsModuleConfigOptions,
  type NativeAnoncredsLike,
} from './AnonCredsModuleConfig'
export { AnonCredsW3cCredentialService } from './anoncreds-rs/AnonCredsW3cCredentialService'
export { getW3cAnonCredsCredentialMetadata } from './anoncreds-rs/utils'
export * from './error'
export * from './models'
export * from './repository'
export * from './services'
export type { AnonCredsMigrationProvider } from './updates/AnonCredsMigrationProvider'
export { type AnonCredsCredentialMetadata, type AnonCredsCredentialValue, dateToTimestamp } from './utils'
export {
  fetchCredentialDefinition,
  fetchCredentialDefinitions,
  fetchRevocationRegistryDefinition,
  fetchRevocationStatusList,
  fetchSchema,
  fetchSchemas,
} from './utils/anonCredsObjects'
export { getCredentialsForAnonCredsProofRequest } from './utils/getCredentialsForAnonCredsRequest'
export { storeLinkSecret } from './utils/linkSecret'
export { AnonCredsCredentialMetadataKey, W3cAnonCredsCredentialMetadataKey } from './utils/metadata'
export { assertBestPracticeRevocationInterval } from './utils/revocationInterval'
export { type AnonCredsCredentialTags, getAnonCredsTagsFromRecord } from './utils/w3cAnonCredsUtils'
