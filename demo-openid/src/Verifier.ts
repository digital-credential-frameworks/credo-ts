import { AskarModule } from '@credo-ts/askar'
import type { DcqlQuery } from '@credo-ts/core'
import type { OpenId4VcVerifierModuleConfigOptions, OpenId4VcVerifierRecord } from '@credo-ts/openid4vc'
import { OpenId4VcModule } from '@credo-ts/openid4vc'
import { NativeAskar } from '@openwallet-foundation/askar-nodejs'

import { BaseAgent } from './BaseAgent'
import { Output } from './OutputClass'

const VERIFIER_HOST = process.env.VERIFIER_HOST ?? 'http://localhost:4000'

const universityDegreeDcql = {
  credential_sets: [
    {
      required: true,
      options: [['UniversityDegreeCredential-dc-sd-jwt'], ['UniversityDegreeCredential-jwt_vc_json']],
    },
  ],
  credentials: [
    {
      id: 'UniversityDegreeCredential-dc-sd-jwt',
      format: 'dc+sd-jwt',
      meta: {
        vct_values: ['UniversityDegreeCredential'],
      },
    },
    {
      id: 'UniversityDegreeCredential-jwt_vc_json',
      format: 'jwt_vc_json',
      claims: [
        {
          path: ['vc', 'type'],
          values: ['UniversityDegree'],
        },
      ],
      meta: {
        type_values: [['UniversityDegreeCredential']],
      },
    },
  ],
} satisfies DcqlQuery

const openBadgeCredentialDcql = {
  credential_sets: [
    {
      required: true,
      options: [['OpenBadgeCredential-dc-sd-jwt'], ['OpenBadgeCredential-jwt_vc_json']],
    },
  ],
  credentials: [
    {
      id: 'OpenBadgeCredential-dc-sd-jwt',
      format: 'dc+sd-jwt',
      meta: {
        vct_values: ['OpenBadgeCredential'],
      },
    },
    {
      id: 'OpenBadgeCredential-jwt_vc_json',
      format: 'jwt_vc_json',
      meta: {
        type_values: [['OpenBadgeCredential']],
      },
    },
  ],
} satisfies DcqlQuery

export const dcqls = [
  { id: 'UniversityDegreeCredential - DCQL', dcql: universityDegreeDcql },
  { id: 'OpenBadgeCredential - DCQL', dcql: openBadgeCredentialDcql },
]

export class Verifier extends BaseAgent<{
  askar: AskarModule
  openid4vc: OpenId4VcModule<undefined, OpenId4VcVerifierModuleConfigOptions>
}> {
  public verifierRecord!: OpenId4VcVerifierRecord

  public constructor(url: string, port: number, name: string) {
    super({
      port,
      name,
      modules: (app) => ({
        askar: new AskarModule({ askar: NativeAskar, store: { id: name, key: name } }),
        openid4vc: new OpenId4VcModule({
          app,
          verifier: {
            baseUrl: `${url}/oid4vp`,
          },
        }),
      }),
    })
  }

  public static async build(): Promise<Verifier> {
    const verifier = new Verifier(VERIFIER_HOST, 4000, `OpenId4VcVerifier ${Math.random().toString()}`)
    await verifier.initializeAgent('96213c3d7fc8d4d6754c7a0fd969598g')
    verifier.verifierRecord = await verifier.agent.openid4vc.verifier.createVerifier()

    return verifier
  }

  // TODO: add method to show the received presentation submission
  public async createProofRequest(dcql: DcqlQuery) {
    const { authorizationRequest } = await this.agent.openid4vc.verifier.createAuthorizationRequest({
      requestSigner: {
        method: 'did',
        didUrl: this.verificationMethod.id,
      },
      verifierId: this.verifierRecord.verifierId,
      dcql: {
        query: dcql,
      },
    })

    return authorizationRequest
  }

  public async exit() {
    console.log(Output.Exit)
    await this.shutdown()
    process.exit(0)
  }

  public async restart() {
    await this.shutdown()
  }
}
