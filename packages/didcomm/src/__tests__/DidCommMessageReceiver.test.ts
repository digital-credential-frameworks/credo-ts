import {
  type BaseRecord,
  getShortFormDidPeer4,
  InjectionSymbols,
  JsonEncoder,
  type StorageService,
  toAbsoluteDidUrl,
  utils,
} from '@credo-ts/core'
import { firstValueFrom } from 'rxjs'
import { Agent } from '../../../core/src/agent/Agent'
import { type EventReplaySubject, setupEventReplaySubjects } from '../../../core/tests'
import {
  getAgentOptions,
  getMockConnection,
  makeConnection,
  waitForDidRotateSubject,
} from '../../../core/tests/helpers'
import { setupSubjectTransports } from '../../../core/tests/transport'
import { DidCommDispatcher } from '../DidCommDispatcher'
import { DidCommMessageReceiver } from '../DidCommMessageReceiver'
import { DidCommMessageSender } from '../DidCommMessageSender'
import { DidCommProblemReportV2Message } from '../messages'
import { DidCommBasicMessageEventTypes } from '../modules/basic-messages/DidCommBasicMessageEvents'
import { DidCommConnectionEventTypes } from '../modules/connections/DidCommConnectionEvents'
import { DidCommDidRotateMessage, DidCommHangupMessage, DidCommTrustPingMessage } from '../modules/connections/messages'
import { DidCommDidExchangeRole, DidCommDidExchangeState } from '../modules/connections/models'
import { DidCommConnectionRecord, DidCommConnectionRepository } from '../modules/connections/repository'
import { DidCommConnectionService } from '../modules/connections/services'
import { DidCommDidRotateV2Service } from '../modules/connections/services/DidCommDidRotateV2Service'
import { findOwnKeyAgreementKey, toDidUrlOfDid } from '../modules/connections/services/helpers'
import { isDidCommV2EncryptedMessage, isDidCommV2SignedMessage } from '../util/didcommVersion'
import { DidCommV2EnvelopeService, type DidCommV2PlaintextMessage } from '../v2'

const signAs = async (
  agent: Agent,
  signerDid: string,
  message: Pick<DidCommV2PlaintextMessage, 'type' | 'to' | 'body' | 'from_prior'>
) => {
  const { didDocument, keys } = await agent.dids.resolveCreatedDidDocumentWithKeys(signerDid)
  const [authentication] = didDocument.findVerificationMethodsByPurpose(['authentication'])
  const signingKeyId = keys?.find((key) => authentication.id.endsWith(key.didDocumentRelativeKeyId))?.kmsKeyId
  if (!signingKeyId) throw new Error(`No authentication key in ${signerDid}`)

  // `from` and `kid` name the signer in the form of `signerDid`, which can be the short form of a did:peer:4
  const kid = toDidUrlOfDid(toAbsoluteDidUrl(didDocument.id, authentication.id), signerDid)
  return agent.dependencyManager
    .resolve(DidCommV2EnvelopeService)
    .signPlaintext(
      agent.context,
      { id: utils.uuid(), from: signerDid, ...message },
      { key: { keyId: signingKeyId }, kid, alg: 'EdDSA' }
    )
}

describe('DidCommMessageReceiver', () => {
  describe('v2 message handling', () => {
    it('throws when receiving v2 encrypted message and v2 is not in didcommVersions', async () => {
      const agent = new Agent(
        getAgentOptions('ReceiverTest', { didcommVersions: ['v1'] }, {}, undefined, { requireDidcomm: true })
      )
      setupSubjectTransports([agent])
      await agent.initialize()

      const v2Protected = JsonEncoder.toBase64Url({
        typ: 'application/didcomm-encrypted+json',
        alg: 'ECDH-1PU+A256KW',
        enc: 'A256GCM',
        skid: 'key-id',
      })

      const v2Message = {
        protected: v2Protected,
        recipients: [{ header: { kid: 'recipient-kid' }, encrypted_key: 'enc' }],
        iv: 'dGVzdC1pdi0xMg',
        ciphertext: 'dGVzdC1jaXBoZXJ0ZXh0',
        tag: 'dGVzdC10YWc',
      }

      expect(isDidCommV2EncryptedMessage(v2Message)).toBe(true)

      const receiver = agent.dependencyManager.resolve(DidCommMessageReceiver)
      await expect(receiver.receiveMessage(v2Message, { contextCorrelationId: 'default' })).rejects.toThrow(
        /v2 is not enabled/
      )

      await agent.shutdown()
    })

    it('throws when receiving v2 signed message and v2 is not in didcommVersions', async () => {
      const agent = new Agent(
        getAgentOptions('ReceiverSignedTest', { didcommVersions: ['v1'] }, {}, undefined, { requireDidcomm: true })
      )
      setupSubjectTransports([agent])
      await agent.initialize()

      const protectedHeader = JsonEncoder.toBase64Url({
        typ: 'application/didcomm-signed+json',
        alg: 'EdDSA',
        kid: 'did:example:alice#key-1',
      })

      const signedMessage = {
        payload: JsonEncoder.toBase64Url({ id: 'm', type: 'test', from: 'did:example:alice' }),
        signatures: [{ protected: protectedHeader, signature: 'AA' }],
      }

      expect(isDidCommV2SignedMessage(signedMessage)).toBe(true)

      const receiver = agent.dependencyManager.resolve(DidCommMessageReceiver)
      await expect(receiver.receiveMessage(signedMessage, { contextCorrelationId: 'default' })).rejects.toThrow(
        /v2 is not enabled/
      )

      await agent.shutdown()
    })

    describe('signed messages', () => {
      let agent: Agent

      beforeAll(async () => {
        agent = new Agent(
          getAgentOptions('ReceiverSignedMessages', { didcommVersions: ['v1', 'v2'] }, {}, undefined, {
            requireDidcomm: true,
          })
        )
        await agent.initialize()
      })

      afterAll(async () => {
        await agent.shutdown()
      })

      afterEach(() => {
        vi.restoreAllMocks()
      })

      const createSignedPing = async () => {
        const { outOfBandInvitation } = await agent.didcomm.oob.createInvitation({ didCommVersion: 'v2' })
        const signerDid = outOfBandInvitation.v2Invitation?.from as string
        const signed = await signAs(agent, signerDid, {
          type: DidCommTrustPingMessage.type.messageTypeUri,
          body: { response_requested: false },
        })
        return { signed, signerDid }
      }

      it('passes the signer DID to the message context as the authenticated sender', async () => {
        const { signed, signerDid } = await createSignedPing()
        const dispatch = vi.spyOn(agent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()

        await agent.dependencyManager.resolve(DidCommMessageReceiver).receiveMessage(signed)

        expect(dispatch).toHaveBeenCalledTimes(1)
        const [messageContext] = dispatch.mock.calls[0]
        expect(messageContext.senderDid).toBe(signerDid)
        expect(messageContext.connection).toBeUndefined()
      })

      it('rejects a signed message under a connection with another peer', async () => {
        const { signed } = await createSignedPing()
        const dispatch = vi.spyOn(agent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()

        await expect(
          agent.dependencyManager
            .resolve(DidCommMessageReceiver)
            .receiveMessage(signed, { connection: getMockConnection({ theirDid: 'did:example:someone-else' }) })
        ).rejects.toThrow(/is not the peer of connection/)

        expect(dispatch).not.toHaveBeenCalled()
      })

      it('accepts a signed message under the connection with the signer', async () => {
        const { signed, signerDid } = await createSignedPing()
        const dispatch = vi.spyOn(agent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()
        const connection = getMockConnection({ theirDid: signerDid })

        await agent.dependencyManager.resolve(DidCommMessageReceiver).receiveMessage(signed, { connection })

        const [messageContext] = dispatch.mock.calls[0]
        expect(messageContext.connection).toBe(connection)
        expect(messageContext.senderDid).toBe(signerDid)
      })
    })

    describe('signed messages from the peer of a v2 connection', () => {
      let aliceAgent: Agent
      let bobAgent: Agent
      let aliceBobConnection: DidCommConnectionRecord
      let bobAliceConnection: DidCommConnectionRecord
      let bobReplay: EventReplaySubject

      const agentOptions = (name: string) =>
        getAgentOptions(
          `ReceiverSignedPeer ${name}`,
          {
            didcommVersions: ['v1', 'v2'],
            endpoints: [`rxjs:signed-peer-${name}`],
            // A message that opens a connection on its first message must not be able to through a signature alone
            connections: { autoCreateConnectionOnFirstMessage: true },
          },
          undefined,
          undefined,
          { requireDidcomm: true }
        )

      beforeEach(async () => {
        aliceAgent = new Agent(agentOptions('alice'))
        bobAgent = new Agent(agentOptions('bob'))
        setupSubjectTransports([aliceAgent, bobAgent])
        await aliceAgent.initialize()
        await bobAgent.initialize()
        ;[bobReplay] = setupEventReplaySubjects([bobAgent], [DidCommConnectionEventTypes.DidCommConnectionDidRotated])
        ;[aliceBobConnection, bobAliceConnection] = await makeConnection(aliceAgent, bobAgent, { didCommVersion: 'v2' })
      })

      afterEach(async () => {
        vi.restoreAllMocks()
        await aliceAgent.shutdown()
        await bobAgent.shutdown()
      })

      const ping = { type: DidCommTrustPingMessage.type.messageTypeUri, body: { response_requested: false } }
      const receive = (signed: unknown) =>
        bobAgent.dependencyManager.resolve(DidCommMessageReceiver).receiveMessage(signed)

      it('goes with the connection when `to` names our DID', async () => {
        const signed = await signAs(aliceAgent, aliceBobConnection.did as string, {
          ...ping,
          to: [bobAliceConnection.did as string],
        })
        const dispatch = vi.spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()

        await receive(signed)

        const [messageContext] = dispatch.mock.calls[0]
        expect(messageContext.connection?.id).toBe(bobAliceConnection.id)
        expect(messageContext.senderDid).toBe(aliceBobConnection.did)
      })

      it.each([
        { name: 'our DID', signerShortForm: false },
        { name: 'our DID and the DID of the signer', signerShortForm: true },
      ])('goes with the connection when it names $name by the did:peer:4 short form', async ({ signerShortForm }) => {
        const aliceDid = aliceBobConnection.did as string
        const bobDid = bobAliceConnection.did as string
        const aliceShortDid = getShortFormDidPeer4(aliceDid)
        const bobShortDid = getShortFormDidPeer4(bobDid)
        expect(aliceShortDid).not.toBe(aliceDid)
        expect(bobShortDid).not.toBe(bobDid)

        // We resolve the short form of the signer from its long form, which we store with its first message
        const firstMessage = firstValueFrom(
          bobAgent.events.observable(DidCommBasicMessageEventTypes.DidCommBasicMessageStateChanged)
        )
        await aliceAgent.didcomm.basicMessages.sendMessage({ connectionId: aliceBobConnection.id, content: 'hello' })
        await firstMessage

        const signed = await signAs(aliceAgent, signerShortForm ? aliceShortDid : aliceDid, {
          ...ping,
          to: [bobShortDid],
        })
        const dispatch = vi.spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()

        await receive(signed)

        const [messageContext] = dispatch.mock.calls[0]
        expect(messageContext.connection?.id).toBe(bobAliceConnection.id)
        // The handlers get the DIDs in the form of the connection record
        expect(messageContext.senderDid).toBe(aliceDid)
        expect(messageContext.message.to).toEqual([bobDid])
      })

      it('does as many storage queries for a long `to` as for a `to` with one DID', async () => {
        const bobDid = bobAliceConnection.did as string
        const storageService = bobAgent.dependencyManager.resolve<StorageService<BaseRecord>>(
          InjectionSymbols.StorageService
        )
        vi.spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()
        const findByQuery = vi.spyOn(storageService, 'findByQuery')
        const queriesToReceive = async (to: string[]) => {
          const signed = await signAs(aliceAgent, aliceBobConnection.did as string, { ...ping, to })
          findByQuery.mockClear()
          await receive(signed)
          return findByQuery.mock.calls.length
        }
        // Short forms of did:peer:4s that the agent does not hold, which a lookup of each entry would query storage for
        const otherShortFormDids = Array.from(
          { length: 20 },
          (_, i) => `did:peer:4zQm${'abcdefghijkmnopqrstuvwxyz'[i]}${'a'.repeat(43)}`
        )

        expect(await queriesToReceive([...otherShortFormDids, bobDid])).toBe(await queriesToReceive([bobDid]))
      })

      it('goes with the connection that `to` names when we have several with the signer and `to` names another party first', async () => {
        const aliceDid = aliceBobConnection.did as string
        const bobDid = bobAliceConnection.did as string
        await bobAgent.dependencyManager.resolve(DidCommConnectionRepository).save(
          bobAgent.context,
          new DidCommConnectionRecord({
            role: DidCommDidExchangeRole.Responder,
            state: DidCommDidExchangeState.Completed,
            did: 'did:example:another-did-of-bob',
            theirDid: aliceDid,
            didcommVersion: 'v2',
          })
        )
        const signed = await signAs(aliceAgent, aliceDid, { ...ping, to: ['did:example:someone-else', bobDid] })
        const dispatch = vi.spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()

        await receive(signed)

        const [messageContext] = dispatch.mock.calls[0]
        expect(messageContext.connection?.id).toBe(bobAliceConnection.id)
      })

      it.each([
        { name: 'the other DID of ours', otherFirst: true },
        { name: 'the DID of our first connection', otherFirst: false },
      ])(
        'goes with the connection of the DID of ours that `to` names first, when that is $name',
        async ({ otherFirst }) => {
          const aliceDid = aliceBobConnection.did as string
          const bobDid = bobAliceConnection.did as string
          const otherConnection = new DidCommConnectionRecord({
            role: DidCommDidExchangeRole.Responder,
            state: DidCommDidExchangeState.Completed,
            did: 'did:example:another-did-of-bob',
            theirDid: aliceDid,
            didcommVersion: 'v2',
          })
          await bobAgent.dependencyManager.resolve(DidCommConnectionRepository).save(bobAgent.context, otherConnection)
          const to = otherFirst ? [otherConnection.did as string, bobDid] : [bobDid, otherConnection.did as string]
          const signed = await signAs(aliceAgent, aliceDid, { ...ping, to })
          const dispatch = vi
            .spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch')
            .mockResolvedValue()

          await receive(signed)

          const [messageContext] = dispatch.mock.calls[0]
          expect(messageContext.connection?.id).toBe(otherFirst ? otherConnection.id : bobAliceConnection.id)
        }
      )

      it('goes with the oldest connection when several have the same DIDs', async () => {
        const aliceDid = aliceBobConnection.did as string
        const bobDid = bobAliceConnection.did as string
        // Saved after the connection of the handshake, but created before it
        const olderConnection = new DidCommConnectionRecord({
          role: DidCommDidExchangeRole.Responder,
          state: DidCommDidExchangeState.Completed,
          did: bobDid,
          theirDid: aliceDid,
          didcommVersion: 'v2',
          createdAt: new Date(bobAliceConnection.createdAt.getTime() - 1000),
        })
        await bobAgent.dependencyManager.resolve(DidCommConnectionRepository).save(bobAgent.context, olderConnection)
        // Storage returns connections in no set order, so here it returns the newest first
        const connectionService = bobAgent.dependencyManager.resolve(DidCommConnectionService)
        const findAllByQuery = connectionService.findAllByQuery.bind(connectionService)
        vi.spyOn(connectionService, 'findAllByQuery').mockImplementation(async (...args) =>
          (await findAllByQuery(...args)).sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
        )
        const signed = await signAs(aliceAgent, aliceDid, { ...ping, to: [bobDid] })
        const dispatch = vi.spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()

        await receive(signed)

        const [messageContext] = dispatch.mock.calls[0]
        expect(messageContext.connection?.id).toBe(olderConnection.id)
      })

      it('gives the handlers our DID in `to` by its long form when the transport gives the connection', async () => {
        const bobDid = bobAliceConnection.did as string
        const signed = await signAs(aliceAgent, aliceBobConnection.did as string, {
          ...ping,
          to: [getShortFormDidPeer4(bobDid)],
        })
        const dispatch = vi.spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()

        await bobAgent.dependencyManager
          .resolve(DidCommMessageReceiver)
          .receiveMessage(signed, { connection: bobAliceConnection })

        const [messageContext] = dispatch.mock.calls[0]
        expect(messageContext.connection?.id).toBe(bobAliceConnection.id)
        expect(messageContext.message.to).toEqual([bobDid])
      })

      it.each([
        { name: 'has no `to`', to: undefined },
        { name: 'has a `to` that names someone else', to: ['did:example:someone-else'] },
      ])('goes without the connection when it $name', async ({ to }) => {
        const signed = await signAs(aliceAgent, aliceBobConnection.did as string, { ...ping, to })
        const dispatch = vi.spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()

        await receive(signed)

        const [messageContext] = dispatch.mock.calls[0]
        expect(messageContext.connection).toBeUndefined()
      })

      it('is ignored when the signer is a DID the peer rotated away from', async () => {
        const oldAliceDid = aliceBobConnection.did as string
        const { newDid } = await aliceAgent.didcomm.connections.rotate({ connectionId: aliceBobConnection.id })
        await waitForDidRotateSubject(bobReplay, {})

        const { outOfBandInvitation } = await aliceAgent.didcomm.oob.createInvitation({ didCommVersion: 'v2' })
        const signed = await signAs(aliceAgent, oldAliceDid, {
          type: DidCommDidRotateMessage.type.messageTypeUri,
          to: [bobAliceConnection.did as string],
          body: { to_did: outOfBandInvitation.v2Invitation?.from },
        })
        const dispatch = vi.spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch')

        await receive(signed)

        expect((await bobAgent.didcomm.connections.getById(bobAliceConnection.id)).theirDid).toBe(newDid)
        expect(dispatch).not.toHaveBeenCalled()
      })

      // A peer that starts again on the same DIDs after a hangup or a loss of state uses the same pair, so the pair
      // of previous DIDs does not select the connection
      it('goes without the connection when it crossed a rotation of each party', async () => {
        const oldAliceDid = aliceBobConnection.did as string
        const oldBobDid = bobAliceConnection.did as string
        await aliceAgent.didcomm.connections.rotate({ connectionId: aliceBobConnection.id })
        await waitForDidRotateSubject(bobReplay, {})
        await bobAgent.didcomm.connections.rotate({ connectionId: bobAliceConnection.id })

        const signed = await signAs(aliceAgent, oldAliceDid, { ...ping, to: [oldBobDid] })
        const dispatch = vi.spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()

        await receive(signed)

        const [messageContext] = dispatch.mock.calls[0]
        expect(messageContext.connection).toBeUndefined()
      })

      it.each([
        { name: 'rotate', type: DidCommDidRotateMessage.type.messageTypeUri, body: { to_did: 'did:example:new' } },
        { name: 'hangup', type: DidCommHangupMessage.type.messageTypeUri, body: {} },
      ])('does not process a did-rotate 1.0 $name', async ({ type, body }) => {
        const signed = await signAs(aliceAgent, aliceBobConnection.did as string, {
          type,
          to: [bobAliceConnection.did as string],
          body,
        })

        await receive(signed)

        const connection = await bobAgent.didcomm.connections.getById(bobAliceConnection.id)
        expect(connection.theirDid).toBe(aliceBobConnection.did)
        expect(connection.state).toBe(DidCommDidExchangeState.Completed)
      })

      // Anyone holding a copy of a signed message can add the anoncrypt layer, so it proves what the signature proves
      describe('anoncrypted', () => {
        const anoncryptTo = async (recipientAgent: Agent, recipientDid: string, signed: unknown) => {
          const { didDocument, keys } = await recipientAgent.dids.resolveCreatedDidDocumentWithKeys(recipientDid)
          const keyAgreement = findOwnKeyAgreementKey(didDocument, keys)
          if (!keyAgreement) throw new Error(`No keyAgreement key in ${recipientDid}`)
          return aliceAgent.dependencyManager
            .resolve(DidCommV2EnvelopeService)
            .packAnoncrypt(aliceAgent.context, JsonEncoder.toUint8Array(signed), {
              recipients: [{ key: keyAgreement.publicJwk, kid: keyAgreement.didUrl }],
            })
        }

        it('goes with the connection with the signer', async () => {
          const bobDid = bobAliceConnection.did as string
          const signed = await signAs(aliceAgent, aliceBobConnection.did as string, { ...ping, to: [bobDid] })
          const dispatch = vi
            .spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch')
            .mockResolvedValue()

          await receive(await anoncryptTo(bobAgent, bobDid, signed))

          const [messageContext] = dispatch.mock.calls[0]
          expect(messageContext.connection?.id).toBe(bobAliceConnection.id)
          expect(messageContext.senderDid).toBe(aliceBobConnection.did)
          expect(messageContext.recipientDid).toBe(bobDid)
          // The envelope names no key of the sender to encrypt a reply to
          expect(messageContext.senderKeyAgreementKey).toBeUndefined()
        })

        it('goes without a connection that is not ready and leaves it as it is', async () => {
          const bobDid = bobAliceConnection.did as string
          const repository = bobAgent.dependencyManager.resolve(DidCommConnectionRepository)
          bobAliceConnection.state = DidCommDidExchangeState.Abandoned
          await repository.update(bobAgent.context, bobAliceConnection)
          const signed = await signAs(aliceAgent, aliceBobConnection.did as string, { ...ping, to: [bobDid] })
          const dispatch = vi
            .spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch')
            .mockResolvedValue()

          await receive(await anoncryptTo(bobAgent, bobDid, signed))

          const [messageContext] = dispatch.mock.calls[0]
          expect(messageContext.connection).toBeUndefined()
          expect((await bobAgent.didcomm.connections.getById(bobAliceConnection.id)).state).toBe(
            DidCommDidExchangeState.Abandoned
          )
        })

        it('opens no connection on a first message to an invitation DID', async () => {
          const { outOfBandInvitation } = await bobAgent.didcomm.oob.createInvitation({ didCommVersion: 'v2' })
          const invitationDid = outOfBandInvitation.v2Invitation?.from as string
          const { outOfBandInvitation: aliceInvitation } = await aliceAgent.didcomm.oob.createInvitation({
            didCommVersion: 'v2',
          })
          const signerDid = aliceInvitation.v2Invitation?.from as string
          const signed = await signAs(aliceAgent, signerDid, { ...ping, to: [invitationDid] })
          const connectionsBefore = await bobAgent.didcomm.connections.getAll()
          const dispatch = vi
            .spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch')
            .mockResolvedValue()

          await receive(await anoncryptTo(bobAgent, invitationDid, signed))

          const [messageContext] = dispatch.mock.calls[0]
          expect(messageContext.connection).toBeUndefined()
          expect(messageContext.senderDid).toBe(signerDid)
          expect(await bobAgent.didcomm.connections.getAll()).toHaveLength(connectionsBefore.length)
        })

        it('does not apply a from_prior', async () => {
          const bobDid = bobAliceConnection.did as string
          const signed = await signAs(aliceAgent, aliceBobConnection.did as string, {
            ...ping,
            to: [bobDid],
            from_prior: 'eyJhbGciOiJFZERTQSJ9.e30.AA',
          })
          const didRotateV2Service = bobAgent.dependencyManager.resolve(DidCommDidRotateV2Service)
          const processFromPrior = vi.spyOn(didRotateV2Service, 'processFromPrior')
          const verifyFromPrior = vi.spyOn(didRotateV2Service, 'verifyFromPrior')
          vi.spyOn(bobAgent.dependencyManager.resolve(DidCommDispatcher), 'dispatch').mockResolvedValue()

          await receive(await anoncryptTo(bobAgent, bobDid, signed))

          expect(processFromPrior).not.toHaveBeenCalled()
          expect(verifyFromPrior).not.toHaveBeenCalled()
        })
      })
    })

    it('does not answer an invalid DIDComm v2 problem report with a problem report', async () => {
      const agent = new Agent(getAgentOptions('ReceiverProblemReportTest', {}, {}, undefined, { requireDidcomm: true }))
      await agent.initialize()

      const sendMessage = vi
        .spyOn(agent.dependencyManager.resolve(DidCommMessageSender), 'sendMessage')
        .mockResolvedValue()
      const receiver = agent.dependencyManager.resolve(DidCommMessageReceiver)
      const connection = getMockConnection()

      // @ts-expect-error
      const transformed = receiver.transformAndValidate(
        agent.context,
        { '@type': 'https://didcomm.org/report-problem/2.0/problem-report', '@id': 'short' },
        connection
      )
      await expect(transformed).rejects.toThrow('Not sending problem report in response to problem report')
      expect(sendMessage).not.toHaveBeenCalled()

      await agent.shutdown()
    })

    describe('invalid message on a DIDComm v2 connection', () => {
      const pingId = '4c1d6c5e-2f44-4a8e-9d3c-1f0b6a7e8d90'
      let agent: Agent

      beforeAll(async () => {
        agent = new Agent(getAgentOptions('ReceiverProblemReportV2Test', {}, {}, undefined, { requireDidcomm: true }))
        await agent.initialize()
      })

      afterAll(async () => {
        await agent.shutdown()
      })

      afterEach(() => {
        vi.restoreAllMocks()
      })

      const transformInvalidPing = async (ping: { '@id': string; '~thread': { thid: string } }) => {
        const sendMessage = vi
          .spyOn(agent.dependencyManager.resolve(DidCommMessageSender), 'sendMessage')
          .mockResolvedValue()
        const receiver = agent.dependencyManager.resolve(DidCommMessageReceiver)

        // @ts-expect-error
        const transformed = receiver.transformAndValidate(
          agent.context,
          { '@type': 'https://didcomm.org/trust-ping/2.0/ping', response_requested: 'yes', ...ping },
          getMockConnection({ didcommVersion: 'v2' })
        )
        await expect(transformed).rejects.toThrow('Error validating message https://didcomm.org/trust-ping/2.0/ping')

        return sendMessage.mock.calls.map(([{ message }]) => message)
      }

      it('answers with a report-problem 2.0 problem report', async () => {
        const [problemReport] = await transformInvalidPing({ '@id': pingId, '~thread': { thid: 'thread-1' } })

        expect(problemReport).toBeInstanceOf(DidCommProblemReportV2Message)
        expect(problemReport).toMatchObject({
          ack: [pingId],
          code: 'e.p.msg.message-parse-failure',
          comment: 'Bad message: {1}',
          args: ['Error validating message https://didcomm.org/trust-ping/2.0/ping'],
        })
        expect(problemReport.thread?.parentThreadId).toBe('thread-1')
      })

      it('uses the message id as pthid when the thid is not valid', async () => {
        const [problemReport] = await transformInvalidPing({ '@id': pingId, '~thread': { thid: `urn:uuid:${pingId}` } })

        expect(problemReport).toMatchObject({ ack: [pingId] })
        expect(problemReport.thread?.parentThreadId).toBe(pingId)
      })

      it('does not answer a message without a valid id', async () => {
        expect(await transformInvalidPing({ '@id': 'bad id!', '~thread': { thid: 'thread-1' } })).toEqual([])
      })
    })
  })
})
