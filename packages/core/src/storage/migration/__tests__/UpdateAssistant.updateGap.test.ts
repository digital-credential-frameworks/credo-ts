import { getAgentOptions } from '../../../../tests/helpers'
import { Agent } from '../../../agent/Agent'
import { StorageUpdateService } from '../StorageUpdateService'
import { UpdateAssistant } from '../UpdateAssistant'

vi.mock('../updates', async (importOriginal) => {
  const updates = await importOriginal<typeof import('../updates')>()
  return {
    ...updates,
    supportedUpdates: updates.supportedUpdates.filter((update) => update.fromVersion !== '0.3.1'),
  }
})

describe('UpdateAssistant with a missing update', () => {
  it('throws when an update between the storage version and the framework storage version is missing', async () => {
    const agent = new Agent(getAgentOptions('UpdateAssistant with a missing update', {}))
    const updateAssistant = new UpdateAssistant(agent)
    await updateAssistant.initialize()
    await agent.dependencyManager.resolve(StorageUpdateService).setCurrentStorageVersion(agent.context, '0.3')

    await expect(updateAssistant.getNeededUpdates()).rejects.toThrow(
      'No update found from version 0.3.1 to version 0.4'
    )

    await agent.shutdown()
  })
})
