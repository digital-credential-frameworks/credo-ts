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
 * Processing fails, with an error of type `errorCode`, when:
 * - the JSON-LD processor would drop data, such as an undefined term or a relative IRI (safe mode), as VC Data
 *   Integrity v1.0 section 6.4 (Data Loss) requires;
 * - the dataset is poisoned, which RDFC-1.0 detects by bounding the work done to label blank nodes;
 * - a context cannot be loaded.
 */
export async function canonicalizeRdfc(
  agentContext: AgentContext,
  document: Record<string, unknown>,
  errorCode: W3cDataIntegrityProcessingErrorCode
): Promise<string> {
  const documentLoader = agentContext.dependencyManager.resolve(JsonLdModuleConfig).documentLoader(agentContext)

  try {
    const canonicalDocument: unknown = await jsonld.canonize(document, {
      algorithm: 'RDFC-1.0',
      format: 'application/n-quads',
      documentLoader,
      // Both are the defaults of jsonld canonize, set to fail closed even if the defaults change.
      safe: true,
      base: null,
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
    .map(([key, value]) => {
      const shown = value.length > MAX_DETAIL_VALUE_LENGTH ? `${value.slice(0, MAX_DETAIL_VALUE_LENGTH)}…` : value
      return `${key} '${shown}'`
    })

  return values.length > 0 ? ` [${values.join(', ')}]` : ''
}
