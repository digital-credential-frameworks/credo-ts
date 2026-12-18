import type { BaseAgent } from '../../../../agent/BaseAgent'

/**
 * Update from storage version 0.5 (Credo 0.5 – 0.7.x) to 0.8. It only changes the storage version for now.
 *
 * Credo 0.8 also runs on storage 0.5 without updating it, so runtime code must keep working on records
 * this update hasn't changed yet: it reads their 0.5 form through the record's encoding schema (`upgrade` /
 * `zWithUpgrade`), and its queries don't depend on tags that older records only get from this update.
 * Mark that compatibility code as removable once storage 0.5 is no longer supported.
 *
 * Steps added here load records through their repository and saves them back, so the result matches what
 * 0.8 reads from storage 0.5, and so they also work on storage that 0.8 has already partly written to.
 *
 * This update is frozen once Credo 0.8.0 is released. Later changes need a new update.
 */
export async function updateV0_5ToV0_8<Agent extends BaseAgent>(_agent: Agent): Promise<void> {
  // No steps yet, the update only changes the storage version
}
