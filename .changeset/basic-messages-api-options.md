---
'@credo-ts/didcomm': minor
---

Breaking: `basicMessages.sendMessage` takes an options object instead of positional arguments, as the credentials and proofs APIs do.

```ts
// Before
await agent.didcomm.basicMessages.sendMessage(connectionId, 'Hello', parentThreadId, 'en')

// After
await agent.didcomm.basicMessages.sendMessage({ connectionId, content: 'Hello', parentThreadId, lang: 'en' })
```

`createMessage` of `DidCommBasicMessageService` and `DidCommBasicMessageV2Service` also takes an options object: `{ content, connectionRecord, parentThreadId, lang }`.

Breaking: the payload of `DidCommBasicMessageStateChangedEvent` is only the `basicMessageRecord`, as the credentials and proofs events have only their record. It no longer has the `message`. Basic Message 2.0 uses this event too, and `basicMessageRecord.protocolVersion` tells the two versions apart.

```ts
// Before
event.payload.message.content

// After
event.payload.basicMessageRecord.content
```

To get the full received message, listen to `DidCommMessageProcessed`.

Other changes to the basic messages API:

- `sendMessage` takes an optional `protocolVersion` (`v1` or `v2`). When it is omitted, a DIDComm v2 connection uses `v2` if it is enabled, and any other connection uses `v1`.
- `DidCommBasicMessageRecord` has a `lang` property with the language that the message gives, for sent and received messages.
- The API has `getAll` and `findById`.
