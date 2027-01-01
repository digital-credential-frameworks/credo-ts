// Question: Spec isn't clear about the endianness. Assumes big-endian here
// since ACA-Py uses big-endian.
export default function timestamp(): Uint8Array {
  let time = Date.now()
  const bytes = []
  for (let i = 0; i < 8; i++) {
    const byte = time & 0xff
    bytes.push(byte)
    time = (time - byte) / 256 // Javascript right shift (>>>) only works on 32 bit integers
  }
  return Uint8Array.from(bytes).reverse()
}

/**
 * The maximum allowed clock skew time in seconds. If an time based validation
 * is performed against current time (`now`), the validation can be of by the skew
 * time.
 *
 * See https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.5
 */
export const DEFAULT_SKEW_TIME = 30

/**
 * Returns the current time in seconds
 */
export function nowInSeconds() {
  return Math.floor(Date.now() / 1000)
}

export function addSecondsToDate(date: Date, seconds: number) {
  return new Date(date.getTime() + seconds * 1000)
}

export function subtractSecondsFromDate(date: Date, seconds: number) {
  return addSecondsToDate(date, -seconds)
}

export interface SkewedDateOptions {
  now?: Date
  skewSeconds?: number
}

export function isDateInPast(
  date: Date | number,
  { now = new Date(), skewSeconds = DEFAULT_SKEW_TIME }: SkewedDateOptions = {}
) {
  return new Date(date).getTime() <= addSecondsToDate(now, skewSeconds).getTime()
}

export function isDateInFuture(
  date: Date | number,
  { now = new Date(), skewSeconds = DEFAULT_SKEW_TIME }: SkewedDateOptions = {}
) {
  return new Date(date).getTime() >= subtractSecondsFromDate(now, skewSeconds).getTime()
}

export function dateToSeconds(date: Date) {
  return Math.floor(date.getTime() / 1000)
}
