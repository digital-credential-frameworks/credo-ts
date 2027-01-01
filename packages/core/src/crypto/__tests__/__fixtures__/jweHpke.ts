// https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22#appendix-A
export const jweHpkeVectors = [
  {
    alg: 'HPKE-0',
    privateJwk: {
      kty: 'EC',
      crv: 'P-256',
      x: 'qy-BxXhaelX9Fqe8muRTu8HhseHYgMMGxyfAnIy0MC0',
      y: 'ctfHN7Y4pkj7vZI-sgJ6BqsYwG-PDnB8j7TsfzHHJOI',
      d: 'aAKxBMAkNm2AZDGv7LN5yodDwahJ5rKbrgiiz3dUIH4',
      alg: 'HPKE-0',
      use: 'enc',
      kid: 'KfvD-eYaynUKba0ow-v9uoEV-twV6mYDyiAOWO6LoPM',
    },
    compact:
      'eyJhbGciOiJIUEtFLTAiLCJraWQiOiJLZnZELWVZYXluVUtiYTBvdy12OXVvRVYtdHdWNm1ZRHlpQU9XTzZMb1BNIn0.BKqUaiyoPbH1jnjApcpjGqswg7npGSSXFcFv1nGaL6YYs3S27c8Yi5V5rsds91bV_UjdqzLlj2zuuAPWetLMab8..fO8VQt1DsdgtijGci90sO8sNvws6im8Yko4NnMWXVAM5GaHbHYRSGnjs6M7GnkcaTrEjy8cxDDLZFKTwMdYGOjYBsbTVVAoIImVd8tXZNjQswaPU8t8OP1jCwo6iw8t4-Hm6hCE61uzhEd_r9XkN4blHjrcAoCICcwqn_5lgJCTPQezJtiTAhrtHpC1quPA3aO2Pyhui5CzOtk967IC8v28jq6K7C3mbu-m10bo0aWqdybibCiiS5A89PXFWurW83HNnJFdoiqZRTtF4d_OAQ2Jq9FCrahrh43Xqp1z3HYjf73_rOHYWXzv8jGorDAKjsPgxYN_9TgGUstjiRIMLj9dJXxqrPkRLQ4VSAzVWCNe5MabAR1sFFB5tx_gA.',
  },
  {
    alg: 'HPKE-3',
    privateJwk: {
      kty: 'OKP',
      crv: 'X25519',
      x: 'Pyv22rGl5uY-24SOA_wda7PO4bIw6bobrD1_5VgF3H4',
      d: 'VtBu3AuB4_RKgDCDqj1j-_Kzf12ekvaGxoAGmMDcDks',
      alg: 'HPKE-3',
      use: 'enc',
      kid: 'n9hjOrhXxsQ_lTMu3PqkjHgwJURHZPF3HY5p-LFEgyg',
    },
    compact:
      'eyJhbGciOiJIUEtFLTMiLCJraWQiOiJuOWhqT3JoWHhzUV9sVE11M1Bxa2pIZ3dKVVJIWlBGM0hZNXAtTEZFZ3lnIn0.UkLR0N2IgxHkSZMhcCfxVO_F12kcq32ccJ8x8M4MfBE..I8Obflj3vInszfr9sC1tnnhaGPSGAL9L1-mURYJqYWWxTlI0OZrFSKiPY7dAuyrITxTiaboZTF2yNo0swzp8S5DTil1KdxCzrMUtz5Lb-rMbR5Q5uNO7NXegJceIQkR8p7iMfNXETCI8Pv36J45yDQDHrjNc6ZuJ8Xn6pHNFFot67L1GI0ULsrS2TCqztg2p76A1nObMGvA-1w5zwU6NN7p9WPCrvIKwO6MIl-LR4MV0-jnlmd5dlw3wGP5DDfqms7lZNbZ5X2d5U0s_7aT4Zar6ixUZrI6bSj4gntrEg8nLz9IlBT6tE6Gic3I2Abxbj1Ewn20WAZetzAQzWNdJk7lIZYAJZLeeBip605kw5DuwSEK_3jlXnPsDO3Zs.',
  },
  {
    alg: 'HPKE-7',
    privateJwk: {
      kty: 'EC',
      crv: 'P-256',
      x: 'z860carZ9CSxTjXo7MK65h_TaZX7ipi2iUh_Bh-VP54',
      y: 'i9X0v8PwcNgbsoMhAz-_W2OPaFU--BQAgWVzJVOfedo',
      d: 'nklFxo0VoD3POieIKD2I_6O4pyuoX1755y_r8My3kL4',
      alg: 'HPKE-7',
      use: 'enc',
      kid: 'YGdLPiZno0vV3kJKu4kEMQEjK3_upFF2D_lFDf1FFwk',
    },
    compact:
      'eyJhbGciOiJIUEtFLTciLCJraWQiOiJZR2RMUGlabm8wdlYza0pLdTRrRU1RRWpLM191cEZGMkRfbEZEZjFGRndrIn0.BL2AEDUZhRslwuzyKdVKVaGwBpFly_SgLlxy2wTg42Vyfob2tCdv0SgN6OMR16kilUZ17jafK0Gzw0plYKGm08Y..0-DVK3WNJxSSX4hn0KgFlV4vRS4iJLiNCmjl9J4QKCYiOzmdHmWXvB4MS56wOmpVhDbboVIC0wOBxsUlWIXIg6N9DSlu-iwlgiqrVj2v61LrX-qjB7MAg0X5DQJSOWg-saAkhf2lEJ4z0meZIdAlY93_vgAUHKoHsSp_EciL28JtLrBU18WHv34eHONzWsVYdj-ycaBqLUAkcfYrlNZrVpCR6OdNXkuOmkhqrIZjFEl67VZVY5NfbvyFRAkkqgd42wvATdGk2gw_jDZe1fvzGNuV-e5UCrHQ-5Es2rmsLe-nfeB_9iUe-2nZswWS2qndvz6ZANF9Kj2QMJXCLN7RRSLLjP58sxoyDZC8nRBdJxsJKXc8G5eYFLJ1Bc4w.',
  },
] as const

export const jweHpkeVectorsPlaintext =
  'You can trust us to stick with you through thick and thin-to the bitter end. And you can trust us to keep any secret of yours-closer than you keep it yourself. But you cannot trust us to let you face trouble alone, and go off without a word. We are your friends, Frodo.'
