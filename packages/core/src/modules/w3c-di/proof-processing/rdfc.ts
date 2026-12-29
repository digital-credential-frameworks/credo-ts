// No type definitions available for this library
//@ts-expect-error
import rdfCanonize from 'rdf-canonize'

import type { AgentContext } from '../../../agent/context'
import { JsonLdModuleConfig } from '../../vc/jsonld/JsonLdModuleConfig'
import jsonld from '../../vc/jsonld/jsonld'
import { W3cDataIntegrityProcessingError, type W3cDataIntegrityProcessingErrorCode } from '../W3cDataIntegrityError'

/**
 * Converts a JSON-LD document to RDF, canonicalizes the dataset with the RDF Dataset Canonicalization algorithm
 * (RDFC-1.0) and serializes it as canonical N-Quads.
 *
 * Contexts are loaded with the document loader of the JSON-LD module, as for the Linked Data Proof suites.
 *
 * The JSON-LD processor converts the document to N-Quads, which rdf-canonize 5 then canonicalizes. The rdf-canonize
 * version of the JSON-LD processor on this release line implements URDNA2015, the draft of RDFC-1.0, which escapes
 * control characters in literals differently and so would produce other signatures for those documents.
 *
 * Processing fails, with an error of type `errorCode`, when:
 * - the JSON-LD processor would drop data, such as an undefined term or a relative IRI (safe mode), as VC Data
 *   Integrity v1.0 section 2.4.3 (Securing Data Losslessly) requires;
 * - the document has an `@index` value, which has no RDF equivalent. Safe mode does not report it, and the proof would
 *   not cover it. A property-based index (a term definition with its own `@index`) is part of the RDF, and is accepted;
 * - the dataset is poisoned, which RDFC-1.0 detects by bounding the work done to label blank nodes;
 * - a context cannot be loaded.
 */
export async function canonicalizeRdfc(
  agentContext: AgentContext,
  document: Record<string, unknown>,
  errorCode: W3cDataIntegrityProcessingErrorCode
): Promise<string> {
  // Registered by the W3C credentials modules, in a parent container for a tenant. Without them, the default document
  // loader is used.
  const jsonLdModuleConfig = agentContext.dependencyManager.isRegistered(JsonLdModuleConfig, true)
    ? agentContext.dependencyManager.resolve(JsonLdModuleConfig)
    : new JsonLdModuleConfig()
  const documentLoader = jsonLdModuleConfig.documentLoader(agentContext)

  try {
    const options = {
      documentLoader,
      // Fail when data would be dropped, and do not resolve relative IRIs.
      safe: true,
      base: null,
    }

    const expandedDocument: unknown = await jsonld.expand(document, options)
    assertNoIndex(expandedDocument)

    const nQuads: unknown = await jsonld.toRDF(expandedDocument, {
      ...options,
      skipExpansion: true,
      format: 'application/n-quads',
    })

    if (typeof nQuads !== 'string') {
      throw new Error('Conversion to RDF did not produce N-Quads')
    }

    // maxWorkFactor 1 (the default) aborts canonicalization of poisoned datasets.
    const canonicalDocument: unknown = await rdfCanonize.canonize(nQuads, {
      algorithm: 'RDFC-1.0',
      inputFormat: 'application/n-quads',
      format: 'application/n-quads',
      maxWorkFactor: 1,
    })

    if (typeof canonicalDocument !== 'string') {
      throw new Error('Canonicalization did not produce N-Quads')
    }

    return canonicalDocument
  } catch (error) {
    throw new W3cDataIntegrityProcessingError(
      errorCode,
      'RDF Dataset Canonicalization (RDFC-1.0) of the document failed',
      describeCanonicalizationError(error)
    )
  }
}

const MAX_DETAIL_VALUE_LENGTH = 100

const truncate = (value: string) =>
  value.length > MAX_DETAIL_VALUE_LENGTH ? `${value.slice(0, MAX_DETAIL_VALUE_LENGTH)}…` : value

/**
 * Throws when an expanded JSON-LD document has an `@index`, also when it was written as an alias or as the key of an
 * index map. It is not converted to RDF, so it could be changed without invalidating the proof.
 */
function assertNoIndex(expanded: unknown): void {
  if (Array.isArray(expanded)) {
    for (const item of expanded) assertNoIndex(item)
    return
  }
  if (typeof expanded !== 'object' || expanded === null) return

  for (const [key, value] of Object.entries(expanded)) {
    if (key === '@index') {
      throw new Error(`@index '${truncate(String(value))}' is not converted to RDF, so the proof would not cover it`)
    }
    // The content of a JSON literal is data, in which '@index' has no meaning. The RDF literal includes all of it.
    if (key !== '@value') assertNoIndex(value)
  }
}

function describeCanonicalizationError(error: unknown): string {
  if (!(error instanceof Error)) return String(error)

  // jsonld reports safe mode violations as a ValidationError with the event that caused it in details.event.
  const event = (
    error as { details?: { event?: { code?: unknown; message?: unknown; details?: Record<string, unknown> } } }
  ).details?.event
  if (!event || typeof event.code !== 'string') return error.message

  const message = typeof event.message === 'string' ? `: ${event.message}` : ''
  return `${error.message} (${event.code}${message})${describeEventDetails(event.details)}`
}

/**
 * Names what JSON-LD processing would drop, such as the undefined term (`property`) or the relative IRI (`id`, `type`,
 * `object`), so the context that has to define it can be found.
 */
function describeEventDetails(details: Record<string, unknown> | undefined): string {
  if (!details) return ''

  const values = Object.entries(details)
    .filter((entry): entry is [string, string] => typeof entry[1] === 'string')
    .map(([key, value]) => `${key} '${truncate(value)}'`)

  return values.length > 0 ? ` [${values.join(', ')}]` : ''
}
