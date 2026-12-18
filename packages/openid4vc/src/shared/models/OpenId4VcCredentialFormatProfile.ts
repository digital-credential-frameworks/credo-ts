/**
 * Credential format identifiers, shared by OpenID4VCI and OpenID4VP (DCQL). DCQL has no `jwt_vc_json-ld`.
 */
export enum OpenId4VcCredentialFormatProfile {
  JwtVcJson = 'jwt_vc_json',
  JwtVcJsonLd = 'jwt_vc_json-ld',
  LdpVc = 'ldp_vc',
  SdJwtW3cVc = 'vc+sd-jwt',
  SdJwtDc = 'dc+sd-jwt',
  MsoMdoc = 'mso_mdoc',
}
