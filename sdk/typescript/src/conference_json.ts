// Strict bounded JSON for conference provider responses. No external dependencies.
export const MAX_CONFERENCE_RESPONSE_BYTES = 2 * 1024 * 1024;
export function parseConferenceJson(text: string): Record<string, unknown> {
  if (text.length > MAX_CONFERENCE_RESPONSE_BYTES || new TextEncoder().encode(text).byteLength > MAX_CONFERENCE_RESPONSE_BYTES) {
    throw new Error("UCR response exceeds size limit");
  }
  let i = 0;
  const ws = () => { while (/[ \t\r\n]/.test(text[i] ?? "x")) i++; };
  const fail = (): never => { throw new Error("Invalid UCR JSON response"); };
  const str = (): string => {
    if (text[i++] !== '"') return fail();
    const start = i - 1;
    while (i < text.length) {
      const c = text[i++];
      if (c === '"') return JSON.parse(text.slice(start, i));
      if (c === "\\") i++;
    }
    return fail();
  };
  const val = (depth: number): void => {
    if (depth > 64) fail();
    ws();
    const c = text[i];
    if (c === '{' || c === '[') {
      i++; ws();
      const end = c === '{' ? '}' : ']';
      const keys = new Set<string>();
      if (text[i] === end) { i++; return; }
      while (true) {
        ws();
        if (c === '{') {
          const key = str();
          if (keys.has(key)) fail();
          keys.add(key); ws(); if (text[i++] !== ':') fail();
        }
        val(depth + 1); ws();
        if (text[i] === end) { i++; return; }
        if (text[i++] !== ',') fail();
      }
    }
    if (c === '"') { str(); return; }
    const start = i;
    while (i < text.length && !/[,}\] \t\r\n]/.test(text[i]!)) i++;
    if (i === start) return fail();
    const primitive: unknown = JSON.parse(text.slice(start, i));
    if (typeof primitive === 'number' && (!Number.isFinite(primitive) ||
        (Number.isInteger(primitive) && !Number.isSafeInteger(primitive)))) fail();
    if (typeof primitive === 'object' && primitive !== null) fail();
  };
  val(0); ws(); if (i !== text.length) fail();
  const result: unknown = JSON.parse(text);
  if (!result || typeof result !== 'object' || Array.isArray(result)) return fail();
  const envelope = result as Record<string, unknown>;
  if (envelope.error !== undefined && envelope.error !== null &&
      (typeof envelope.error !== "object" || Array.isArray(envelope.error))) return fail();
  return envelope;
}
export async function readConferenceJson(response: Response): Promise<Record<string, unknown>> {
  const declared = response.headers.get("content-length");
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > MAX_CONFERENCE_RESPONSE_BYTES)) {
    void response.body?.cancel().catch(() => undefined);
    throw new Error("UCR response exceeds size limit or has invalid length");
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error("Missing UCR response body");
  const decoder = new TextDecoder("utf-8", {fatal: true});
  const chunks: string[] = [];
  let size = 0;
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_CONFERENCE_RESPONSE_BYTES) throw new Error("UCR response exceeds size limit");
      chunks.push(decoder.decode(value, {stream: true}));
    }
    chunks.push(decoder.decode());
    return parseConferenceJson(chunks.join(""));
  } catch (error) {
    void reader.cancel().catch(() => undefined);
    throw error;
  } finally { reader.releaseLock(); }
}
export function encodeConferenceJson(body: unknown): string {
  const encoded = JSON.stringify(body, (_key, value) => {
    if (typeof value === "number" && (!Number.isFinite(value) ||
        (Number.isInteger(value) && !Number.isSafeInteger(value)))) throw new Error("Invalid UCR request number");
    return value;
  });
  if (encoded === undefined) throw new Error("Invalid UCR request body");
  return encoded;
}
