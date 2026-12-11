import { DidCommModuleConfig } from '../DidCommModuleConfig'

describe('DidCommModuleConfig', () => {
  describe('maxV1EnvelopeRecipients', () => {
    test('defaults to 8', () => {
      expect(new DidCommModuleConfig().maxV1EnvelopeRecipients).toBe(8)
      expect(new DidCommModuleConfig({ maxV1EnvelopeRecipients: undefined }).maxV1EnvelopeRecipients).toBe(8)
    })

    test('accepts a positive integer', () => {
      expect(new DidCommModuleConfig({ maxV1EnvelopeRecipients: 1 }).maxV1EnvelopeRecipients).toBe(1)
    })

    // NaN is the dangerous value: no recipient count is more than NaN, so the limit would be off
    test.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])('throws for %s', (value) => {
      expect(() => new DidCommModuleConfig({ maxV1EnvelopeRecipients: value })).toThrow(
        'maxV1EnvelopeRecipients must be a positive integer'
      )
    })
  })
})
