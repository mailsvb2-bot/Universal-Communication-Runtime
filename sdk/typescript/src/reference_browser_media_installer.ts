import {
  createUcrAuthorizedMediaInstaller,
  type UcrAuthorizedMediaBootstrap,
  type UcrAuthorizedMediaFactory,
} from "./authorized_browser_media.ts";
import type { UcrEndpointE2eeAdapterV1 } from "./endpoint_e2ee.ts";
import {
  createUcrCanonicalBrowserMediaFactory,
  type UcrCanonicalMediaAdmissionResolver,
} from "./canonical_browser_media_factory.ts";

/**
 * The only entrypoint loaded by the reference browser. Bundled once as ESM.
 *
 * The canonical application must inject its device-authenticated authority
 * implementation before a call starts. This is NOT a second identity store:
 * that authority must resolve live device trust, negotiated media binding,
 * endpoint-owned signing material and per-frame publication/reception policy
 * from the already-authorized Call/Group/Device/MLS session.
 *
 * Never invent a signing key, trust an unverified in-band public key, create an
 * unauthenticated epoch, or send plaintext if the authority isn't available.
 */
interface UcrReferenceMediaWindow extends Record<string, unknown> {
  ucrCanonicalAuthorizedMediaFactory?: UcrAuthorizedMediaFactory;
  ucrCanonicalMediaAdmissionResolver?: UcrCanonicalMediaAdmissionResolver;
}

const target = globalThis as unknown as UcrReferenceMediaWindow;
const createInstaller = createUcrAuthorizedMediaInstaller(
  target,
  async (bootstrap) => {
    // The canonical host may expose its existing, authenticated admission
    // resolver directly. Compose the proven MLS/device/media factory here,
    // without a separate manual window factory installation step.
    const existingFactory = target.ucrCanonicalAuthorizedMediaFactory;
    const resolver = target.ucrCanonicalMediaAdmissionResolver;
    const factory = typeof existingFactory === "function"
      ? existingFactory
      : typeof resolver === "function"
        ? createUcrCanonicalBrowserMediaFactory(resolver)
        : null;
    if (typeof factory !== "function") {
      throw new Error(
        "Canonical device media signing/trust authority is not wired; refusing endpoint media",
      );
    }
    const options = await factory(bootstrap);
    // Independent sanity checks happen inside createUcrAuthorizedMediaInstaller.
    // The trusted factory never receives or asks for a server MLS exporter.
    if (typeof document !== "undefined" && !options.prepareAudioCapture) {
      try {
        // Same-origin local DSP; load only the small graph owner here, not the
        // model. The real microphone starts immediately with browser AEC/NS.
        const path = new URL("/audio_denoise.js", document.location.href).href;
        const {createDenoiseCapture,denoiseCaptureStatus} = await import(path);
        if (typeof denoiseCaptureStatus === "function") target.ucrDenoiseCaptureStatus = denoiseCaptureStatus;
        if (typeof createDenoiseCapture === "function") return {...options,
          prepareAudioCapture: (input, recover) => createDenoiseCapture(input, options.audioContext,
            () => (document.getElementById("denoise") as HTMLSelectElement | null)?.value !== "off", recover),
        };
      } catch { /* Browser processing remains active; never block a call. */ }
    }
    return options;
  },
);

export async function installUcrReferenceBrowserMedia(
  bootstrap: UcrAuthorizedMediaBootstrap,
): Promise<UcrEndpointE2eeAdapterV1> {
  return createInstaller(bootstrap);
}

// The authenticated host can import this directly from the same ESM bundle.
// It still MUST supply its canonical identity/key owner; the SDK mints none.
export { createUcrCanonicalBrowserMediaFactory } from "./canonical_browser_media_factory.ts";

// First/repeat-login glue: the host supplies its authorized canonical Device
// service and existing protected endpoint key vault. No trust is self-issued.
export { createUcrCanonicalDevicePreparation } from "./canonical_device_enrollment.ts";

// Browser-local Device-only signing seed vault in the existing IndexedDB store.
// It never grants canonical Device trust or acts as a second authority.
export { createUcrBrowserProtectedDeviceVault } from "./canonical_device_seed_vault.ts";

// The legacy Device-only createUcrFirstPartyCallEntry intentionally is NOT
// included in the reference-browser bundle: it cannot obtain admission from
// the real BFF because an accepted canonical Call is mandatory. The reusable
// SDK module remains available for transport-neutral integrations, but the
// shipped first-party UI exposes only the single contact -> Call route.
// Same-origin authenticated first-party HTTP transport; server remains canonical.
export { createUcrFirstPartyHttpHost, authenticateUcrFirstPartyDevice, registerUcrFirstPartyUser, recoverUcrFirstPartyDevice } from "./first_party_browser_http.ts";

// Authenticated contact picker -> canonical direct Call -> accepted, Device-bound Join.
// This is an SDK coordinator, not a second Call or cryptographic owner.
export { createUcrContactCallJourney } from "./contact_call_journey.ts";

// PROTOTYPE (UCR_MEDIA_TRANSPORT=rtp, default off): endpoint E2EE on native
// RTP frames through encoded transforms; same adapter, keys and checks.
export { installUcrNativeRtpE2ee, ucrNativeRtpE2eeCounters } from "./native_rtp_e2ee.ts";
