/**
 * Durable same-origin generation for first-party Device sessions.
 *
 * A post-response GET /session is the fallback fence when a late Identity
 * switch happens while an authenticated request is in flight. That GET is a
 * full network round-trip after every MLS poll, Call inspect and signal.
 * When this epoch is available (browser localStorage), login, recovery and
 * logout bump it in every same-origin tab; an unchanged epoch means the
 * HTTP session check would only confirm the same Device.
 *
 * Absence of storage (unit tests, locked storage) keeps the HTTP check.
 * This does not replace server cookie binding or anti-replay.
 */
export const UCR_FIRST_PARTY_SESSION_EPOCH_KEY = "ucr.first-party.session-epoch.v1";

export function readFirstPartySessionEpoch(): number | null {
  try {
    if (typeof localStorage === "undefined") return null;
    const raw = localStorage.getItem(UCR_FIRST_PARTY_SESSION_EPOCH_KEY);
    if (typeof raw !== "string" || !/^[0-9]{1,20}$/.test(raw)) return null;
    const value = Number(raw);
    return Number.isSafeInteger(value) ? value : null;
  } catch {
    return null;
  }
}

/** Create generation 1 on first authenticated use; never bump in-flight work. */
export function ensureFirstPartySessionEpoch(): number | null {
  const existing = readFirstPartySessionEpoch();
  if (existing !== null) return existing;
  try {
    if (typeof localStorage === "undefined") return null;
    localStorage.setItem(UCR_FIRST_PARTY_SESSION_EPOCH_KEY, "1");
    return 1;
  } catch {
    return null;
  }
}

/** Call after a canonical login, recovery or logout commits a new cookie. */
export function bumpFirstPartySessionEpoch(): void {
  try {
    if (typeof localStorage === "undefined") return;
    const next = (readFirstPartySessionEpoch() ?? 0) + 1;
    localStorage.setItem(UCR_FIRST_PARTY_SESSION_EPOCH_KEY, String(next));
  } catch {
    /* Callers fall back to the HTTP session fence when storage is unavailable. */
  }
}

export function captureFirstPartySessionEpoch(): number | null {
  return readFirstPartySessionEpoch();
}

export type UcrFirstPartySessionEpochState = "same" | "changed" | "unknown";

export function firstPartySessionEpochState(
  started: number | null,
): UcrFirstPartySessionEpochState {
  if (started === null) return "unknown";
  const now = readFirstPartySessionEpoch();
  if (now === null) return "unknown";
  return now === started ? "same" : "changed";
}
