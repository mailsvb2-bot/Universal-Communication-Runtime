export type ConferenceMountMode = "iframe" | "headless";
export type ConferenceLanguage = "en" | "ru";

export interface ConferenceBranding {
  readonly name?: string;
  readonly logoUrl?: string;
  readonly accentColor?: string;
  readonly backgroundColor?: string;
  readonly language?: ConferenceLanguage;
  readonly waitingText?: string;
}

export interface ConferenceMountOptions {
  readonly joinUrl: string;
  /** Trusted conference server origin, configured independently of the join grant. */
  readonly expectedOrigin?: string;
  readonly mode?: ConferenceMountMode;
  readonly container?: HTMLElement;
  readonly title?: string;
  readonly className?: string;
  readonly allow?: string;
  readonly branding?: ConferenceBranding;
}

export interface MountedConference {
  readonly joinUrl: string;
  readonly mode: ConferenceMountMode;
  readonly element: HTMLIFrameElement | null;
  unmount(): void;
}

const DEFAULT_ALLOW = "camera; microphone; display-capture; fullscreen";
const BRANDING_FRAGMENT_KEY = "ucr_brand";
const MAX_BRAND_NAME_LENGTH = 80;
const MAX_WAITING_TEXT_LENGTH = 240;
const MAX_LOGO_URL_LENGTH = 2048;
const HEX_COLOR = /^#[0-9a-fA-F]{6}$/;

function boundedText(
  value: string | undefined,
  maximumLength: number,
  field: string,
): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const normalized = value.trim();
  if (normalized.length === 0 || normalized.length > maximumLength) {
    throw new Error(`${field} must be 1..${maximumLength} characters`);
  }
  return normalized;
}

function normalizedColor(
  value: string | undefined,
  field: string,
): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!HEX_COLOR.test(value)) {
    throw new Error(`${field} must be a #RRGGBB color`);
  }
  return value.toLowerCase();
}

function normalizedLogoUrl(
  value: string | undefined,
  joinUrl: string,
): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const normalized = value.trim();
  if (normalized.length === 0 || normalized.length > MAX_LOGO_URL_LENGTH) {
    throw new Error(`logoUrl must be 1..${MAX_LOGO_URL_LENGTH} characters`);
  }

  const join = new URL(joinUrl);
  const logo = new URL(normalized, join.origin);
  if (logo.username || logo.password) {
    throw new Error("logoUrl must not contain credentials");
  }
  if (logo.protocol === "https:") {
    return logo.toString();
  }

  const loopback =
    join.hostname === "localhost" ||
    join.hostname === "127.0.0.1" ||
    join.hostname === "[::1]";
  if (
    join.protocol === "http:" &&
    loopback &&
    logo.protocol === "http:" &&
    logo.origin === join.origin
  ) {
    return logo.toString();
  }
  throw new Error("logoUrl must use https, except same-origin loopback development");
}

export function normalizeConferenceJoinUrl(joinUrl: string, expectedOrigin?: string): string {
  const trimmed = joinUrl.trim();
  if (trimmed.length === 0) {
    throw new Error("conference join URL is required");
  }

  const url = new URL(trimmed);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("conference join URL must use http or https");
  }
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !loopback) {
    throw new Error("conference join URL must use HTTPS outside loopback");
  }
  if (url.username || url.password) {
    throw new Error("conference join URL must not contain credentials");
  }

  const fragment = new URLSearchParams(url.hash.startsWith("#") ? url.hash.slice(1) : url.hash);
  if (expectedOrigin !== undefined) {
    const expected = new URL(expectedOrigin);
    if (expected.username || expected.password || expected.pathname !== "/" || expected.search || expected.hash || expected.origin !== url.origin) {
      throw new Error("conference join origin mismatch");
    }
  }
  const grants = fragment.getAll("ucr_join");
  if (grants.length !== 1 || !grants[0]) {
    throw new Error("conference join URL must contain exactly one #ucr_join");
  }

  return url.toString();
}

export function normalizeConferenceBranding(
  branding: ConferenceBranding,
  joinUrl: string,
): ConferenceBranding {
  const normalizedJoinUrl = normalizeConferenceJoinUrl(joinUrl);
  const normalized: {
    name?: string;
    logoUrl?: string;
    accentColor?: string;
    backgroundColor?: string;
    language?: ConferenceLanguage;
    waitingText?: string;
  } = {};

  const name = boundedText(branding.name, MAX_BRAND_NAME_LENGTH, "name");
  if (name !== undefined) {
    normalized.name = name;
  }

  const logoUrl = normalizedLogoUrl(branding.logoUrl, normalizedJoinUrl);
  if (logoUrl !== undefined) {
    normalized.logoUrl = logoUrl;
  }

  const accentColor = normalizedColor(branding.accentColor, "accentColor");
  if (accentColor !== undefined) {
    normalized.accentColor = accentColor;
  }

  const backgroundColor = normalizedColor(branding.backgroundColor, "backgroundColor");
  if (backgroundColor !== undefined) {
    normalized.backgroundColor = backgroundColor;
  }

  if (branding.language !== undefined) {
    if (branding.language !== "en" && branding.language !== "ru") {
      throw new Error("language must be en or ru");
    }
    normalized.language = branding.language;
  }

  const waitingText = boundedText(
    branding.waitingText,
    MAX_WAITING_TEXT_LENGTH,
    "waitingText",
  );
  if (waitingText !== undefined) {
    normalized.waitingText = waitingText;
  }

  return normalized;
}

export function withConferenceBranding(
  joinUrl: string,
  branding?: ConferenceBranding,
): string {
  const normalizedJoinUrl = normalizeConferenceJoinUrl(joinUrl);
  if (!branding) {
    return normalizedJoinUrl;
  }

  const normalized = normalizeConferenceBranding(branding, normalizedJoinUrl);
  if (Object.keys(normalized).length === 0) {
    return normalizedJoinUrl;
  }

  const url = new URL(normalizedJoinUrl);
  const fragment = new URLSearchParams(url.hash.slice(1));
  fragment.set(BRANDING_FRAGMENT_KEY, JSON.stringify(normalized));
  url.hash = fragment.toString();
  return url.toString();
}

export function normalizeConferenceFramePermissions(value?: string): string {
  if (value === undefined) return DEFAULT_ALLOW;
  const allowed = new Set(DEFAULT_ALLOW.split("; "));
  const requested = value.split(";").map((part) => part.trim()).filter(Boolean);
  if (requested.some((part) => !allowed.has(part)) || new Set(requested).size !== requested.length) {
    throw new Error("unsupported conference frame permission");
  }
  return requested.join("; ");
}

export function mountConference(options: ConferenceMountOptions): MountedConference {
  const validated = normalizeConferenceJoinUrl(options.joinUrl, options.expectedOrigin);
  const joinUrl = withConferenceBranding(validated, options.branding);
  const mode = options.mode ?? "iframe";

  if (mode === "headless") {
    return {
      joinUrl,
      mode,
      element: null,
      unmount() {},
    };
  }

  if (mode !== "iframe") {
    throw new Error("unsupported conference mount mode");
  }
  if (!options.container) {
    throw new Error("iframe conference mount requires a container");
  }

  const frame = document.createElement("iframe");
  frame.src = joinUrl;
  frame.title = options.title ?? options.branding?.name ?? "UCR conference";
  frame.allow = normalizeConferenceFramePermissions(options.allow);
  frame.referrerPolicy = "no-referrer";
  frame.setAttribute(
    "sandbox",
    "allow-scripts allow-same-origin allow-forms allow-modals allow-popups-to-escape-sandbox",
  );
  if (options.className) {
    frame.className = options.className;
  }

  options.container.replaceChildren(frame);

  let mounted = true;
  return {
    joinUrl,
    mode,
    element: frame,
    unmount() {
      if (!mounted) {
        return;
      }
      mounted = false;
      if (frame.parentNode === options.container) {
        options.container.replaceChildren();
      } else {
        frame.remove();
      }
    },
  };
}
