import test from "node:test";
import assert from "node:assert/strict";
import {
  PersonalBridgesController,
  createBridgeApiClient,
  AUTH_STATE_LABELS,
} from "../static/bridges.js";

const VERIFIED_BINDING = {
  tenantId: "tenant-1",
  namespaceId: "ns-1",
  participantId: "owner-1",
  deviceId: "dev-1",
};

function mockFetchSequence(handlers) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, method: init.method, credentials: init.credentials, headers: init.headers, body });
    const handler = handlers.shift();
    assert.ok(handler, `Unexpected fetch call to ${url}`);
    const res = await handler(url, body);
    return {
      ok: res.status >= 200 && res.status < 300,
      status: res.status,
      async json() {
        return res.json ?? {};
      },
    };
  };
  return { fetchImpl, calls };
}

test("feature disabled (404) fails closed and disables personal bridges UI", async () => {
  const { fetchImpl, calls } = mockFetchSequence([
    async () => ({ status: 404, json: {} }),
  ]);
  const ctrl = new PersonalBridgesController(createBridgeApiClient(fetchImpl));
  await ctrl.setVerifiedSession(VERIFIED_BINDING, 1);

  assert.equal(calls.length, 1);
  assert.equal(calls[0].credentials, "same-origin");
  assert.equal(ctrl.state.featureDisabled, true);
  assert.match(ctrl.state.error, /UCR_ENABLE_PERSONAL_BRIDGES=0/);
});

test("phone -> OTP -> 2FA -> active -> dialogs -> poll -> reply -> revoke -> re-login", async () => {
  const { fetchImpl, calls } = mockFetchSequence([
    async () => ({ status: 200, json: { authState: "unlinked", linked: false } }),
    async () => ({
      status: 200,
      json: { authState: "awaiting_phone", challengeKind: "phone", challengePayload: null },
    }),
    async () => ({
      status: 200,
      json: { authState: "awaiting_otp", nextChallenge: "otp", challengePayload: null },
    }),
    async () => ({
      status: 200,
      json: { authState: "awaiting_2fa", nextChallenge: "2fa", challengePayload: "my-hint" },
    }),
    async () => ({
      status: 200,
      json: { authState: "active", nextChallenge: "none", challengePayload: null },
    }),
    async () => ({
      status: 200,
      json: {
        dialogs: [
          {
            externalConversationIdB64: "dGc6dXNlcjo5OTk=",
            title: "Alice",
            isGroup: false,
            lastActivityUnixMs: 1700000000000,
          },
        ],
        nextCursorB64: "MQ==",
      },
    }),
    async () => ({ status: 200, json: { integrationId: "tg-personal-primary", ingestedCount: 2 } }),
    async () => ({ status: 200, json: { replayed: false, externalMessageIdB64: "bXNnMQ==" } }),
    async () => ({ status: 200, json: { authState: "revoked" } }),
    async () => ({
      status: 200,
      json: { authState: "awaiting_qr", challengeKind: "qr", challengePayload: "tg://login?token=abc" },
    }),
  ]);

  const ctrl = new PersonalBridgesController(createBridgeApiClient(fetchImpl));
  await ctrl.setVerifiedSession(VERIFIED_BINDING, 7);
  assert.equal(ctrl.state.authState, "unlinked");

  await ctrl.startAuth("phone");
  assert.equal(ctrl.state.authState, "awaiting_phone");

  await ctrl.submitStep("phone", "+79001234567");
  assert.equal(ctrl.state.authState, "awaiting_otp");

  await ctrl.submitStep("otp", "54321");
  assert.equal(ctrl.state.authState, "awaiting_2fa");
  assert.equal(ctrl.state.challengePayload, "my-hint");

  await ctrl.submitStep("2fa", "cloud-pass");
  assert.equal(ctrl.state.authState, "active");
  assert.equal(AUTH_STATE_LABELS[ctrl.state.authState], "Подключён");

  await ctrl.loadDialogs();
  assert.equal(ctrl.state.dialogs.length, 1);
  assert.equal(ctrl.state.dialogs[0].title, "Alice");
  assert.equal(ctrl.state.nextCursorB64, "MQ==");

  await ctrl.pollIngress();
  assert.match(ctrl.state.notice, /2/);

  await ctrl.sendReply("dGc6dXNlcjo5OTk=", "Привет!", "idem-1");
  assert.match(ctrl.state.notice, /Ответ отправлен/);

  await ctrl.revoke();
  assert.equal(ctrl.state.authState, "revoked");
  assert.equal(ctrl.state.dialogs.length, 0);

  // Re-login via QR after revoke
  await ctrl.startAuth("qr");
  assert.equal(ctrl.state.authState, "awaiting_qr");
  assert.equal(ctrl.state.challengePayload, "tg://login?token=abc");
  assert.equal(calls.length, 10);
  for (const call of calls) {
    assert.equal(call.method, "POST");
    assert.equal(call.credentials, "same-origin");
    assert.equal(call.headers["Content-Type"], "application/json");
    assert.equal(call.headers["X-UCR-First-Party-Request"], "v1");
  }
});

test("network error and server 401 fail closed without localStorage fallback", async () => {
  const failingFetch = async () => {
    throw new TypeError("network down");
  };
  const ctrl = new PersonalBridgesController(createBridgeApiClient(failingFetch));
  await ctrl.setVerifiedSession(VERIFIED_BINDING, 1);
  assert.match(ctrl.state.error, /Сетевая ошибка/);
  assert.equal(ctrl.state.authState, "unlinked");

  const { fetchImpl } = mockFetchSequence([
    async () => ({ status: 401, json: {} }),
  ]);
  const ctrl401 = new PersonalBridgesController(createBridgeApiClient(fetchImpl));
  await ctrl401.setVerifiedSession(VERIFIED_BINDING, 2);
  assert.match(ctrl401.state.error, /подтверждённая серверная сессия/);
});

test("reset on logout fences in-flight status response", async () => {
  let resolveFetch;
  const slowFetch = () =>
    new Promise((resolve) => {
      resolveFetch = () =>
        resolve({
          ok: true,
          status: 200,
          async json() {
            return { authState: "active" };
          },
        });
    });
  const ctrl = new PersonalBridgesController(createBridgeApiClient(slowFetch));
  const pending = ctrl.setVerifiedSession(VERIFIED_BINDING, 10);
  ctrl.reset();
  resolveFetch();
  await pending;

  assert.equal(ctrl.state.binding, null);
  assert.equal(ctrl.state.authState, "unlinked");
});

test("unread marks from dialog list are kept and cleared after the owner opens the dialog", async () => {
  const dialog = (unread) => ({
    externalConversationIdB64: "dGc6dXNlcjo5OTk=",
    title: "Alice",
    isGroup: false,
    lastActivityUnixMs: 1700000000000,
    unreadCount: unread,
    bound: true,
  });
  const { fetchImpl, calls } = mockFetchSequence([
    async () => ({ status: 200, json: { authState: "active", linked: true } }),
    async () => ({ status: 200, json: { dialogs: [dialog(3)], nextCursorB64: null } }),
    async () => ({ status: 200, json: { groupId: "g-1", status: "persisted", external: true, e2ee: false } }),
    async () => ({ status: 200, json: { messages: [], external: true, e2ee: false } }),
    async () => ({ status: 200, json: { dialogs: [dialog(2)], nextCursorB64: null } }),
  ]);
  const ctrl = new PersonalBridgesController(createBridgeApiClient(fetchImpl));
  await ctrl.setVerifiedSession(VERIFIED_BINDING, 1);
  await ctrl.loadDialogs();
  assert.equal(ctrl.state.dialogs[0].unreadCount, 3);

  await ctrl.openDialog("dGc6dXNlcjo5OTk=");
  assert.equal(ctrl.state.dialogs[0].unreadCount, 0, "opening marks the dialog read");

  ctrl.state.openDialogB64 = null;
  await ctrl.refreshDialogUnread();
  assert.equal(calls.at(-1).url, "/v1/first-party/bridge/dialogs/list");
  assert.equal(ctrl.state.dialogs[0].unreadCount, 2, "background refresh updates unread marks");
});

test("switching provider to WhatsApp Linked Devices updates default slot and completes QR login", async () => {
  const { fetchImpl, calls } = mockFetchSequence([
    async () => ({ status: 200, json: { authState: "unlinked", linked: false } }),
    async () => ({
      status: 200,
      json: { authState: "awaiting_qr", challengeKind: "qr", challengePayload: "2@mock-wa-qr" },
    }),
    async () => ({
      status: 200,
      json: { authState: "active", nextChallenge: "none", challengePayload: null },
    }),
    async () => ({
      status: 200,
      json: {
        dialogs: [
          {
            externalConversationIdB64: "d2E6amlkOjc5MDAxMTExMTExQHMud2hhdHNhcHAubmV0",
            title: "Bob WhatsApp",
            isGroup: false,
            lastActivityUnixMs: 1700000000000,
            unreadCount: 1,
            bound: true,
          },
        ],
        nextCursorB64: null,
      },
    }),
  ]);
  const ctrl = new PersonalBridgesController(createBridgeApiClient(fetchImpl));
  await ctrl.setVerifiedSession(VERIFIED_BINDING, 1);
  ctrl.setTarget("vendor.whatsapp.personal", ctrl.state.integrationId);
  assert.equal(ctrl.state.providerId, "vendor.whatsapp.personal");
  assert.equal(ctrl.state.integrationId, "wa-personal-primary");

  await ctrl.startAuth("qr");
  assert.equal(ctrl.state.authState, "awaiting_qr");
  assert.equal(ctrl.state.challengePayload, "2@mock-wa-qr");

  await ctrl.submitStep("qr", "");
  assert.equal(ctrl.state.authState, "active");

  await ctrl.loadDialogs();
  assert.equal(ctrl.state.dialogs.length, 1);
  assert.equal(ctrl.state.dialogs[0].title, "Bob WhatsApp");
  assert.equal(calls[1].headers["X-UCR-First-Party-Request"], "v1");
  assert.equal(calls[1].body.providerId, "vendor.whatsapp.personal");
  assert.equal(calls[1].body.integrationId, "wa-personal-primary");
});

test("attachments can be sent and downloaded with X-UCR-First-Party-Request header", async () => {
  const { fetchImpl, calls } = mockFetchSequence([
    async () => ({ status: 200, json: { authState: "active", integrationId: "tg-personal-primary" } }),
    async () => ({ status: 200, json: { replayed: false, externalMessageIdB64: "bXNnMQ==" } }),
    async () => ({ status: 200, json: { attachmentId: "batt-123", mediaType: "application/pdf", fileName: "doc.pdf", sizeBytes: 4, dataB64: "dGVzdA==", external: true, e2ee: false } }),
  ]);
  const ctrl = new PersonalBridgesController(createBridgeApiClient(fetchImpl));
  await ctrl.setVerifiedSession({ tenantId: "tenant-1", namespaceId: null, participantId: "person-1", deviceId: "dev-1" }, 1);
  const sent = await ctrl.sendReply("Y2hhdDE=", "caption", "idem-att-1", [{ mediaType: "text/plain", fileName: "note.txt", dataB64: "aGk=" }]);
  assert.equal(sent.replayed, false);
  assert.equal(calls[1].url, "/v1/first-party/bridge/messages/send");
  assert.equal(calls[1].headers["X-UCR-First-Party-Request"], "v1");
  assert.equal(calls[1].body.attachments.length, 1);
  assert.equal(calls[1].body.attachments[0].fileName, "note.txt");
  const att = await ctrl.downloadAttachment("Y2hhdDE=", "batt-123");
  assert.equal(att.fileName, "doc.pdf");
  assert.equal(calls[2].url, "/v1/first-party/bridge/attachments/get");
  assert.equal(calls[2].headers["X-UCR-First-Party-Request"], "v1");
  assert.equal(calls[2].body.attachmentId, "batt-123");
});

test("unified conversation list merges UCR contacts and external dialogs with BridgedExternal badges and unread priority", async () => {
  const { mergeUnifiedConversations } = await import("../static/bridges.js");
  const merged = mergeUnifiedConversations(
    [{ contactId: "c1", displayName: "Иван (UCR)", lastActivityUnixMs: 200 }],
    [
      { externalConversationIdB64: "ZDE=", title: "Ольга TG", isGroup: false, unreadCount: 3, lastActivityUnixMs: 100 },
      { externalConversationIdB64: "ZDI=", title: "Рабочая группа", isGroup: true, unreadCount: 0, lastActivityUnixMs: 300 },
    ],
    "vendor.telegram.personal",
  );
  assert.equal(merged.length, 3);
  assert.equal(merged[0].title, "Ольга TG");
  assert.equal(merged[0].external, true);
  assert.equal(merged[0].e2ee, false);
  assert.equal(merged[0].provenance, "BridgedExternal");
  assert.equal(merged[0].unreadCount, 3);
  assert.equal(merged[1].title, "Рабочая группа");
  assert.equal(merged[2].title, "Иван (UCR)");
  assert.equal(merged[2].external, false);
  assert.equal(merged[2].e2ee, true);
});

test("modest in-client notifications emit on unread increase and clear on reset", async () => {
  const { fetchImpl } = mockFetchSequence([
    async () => ({ status: 200, json: { authState: "active", integrationId: "tg-personal-primary" } }),
    async () => ({ status: 200, json: { dialogs: [{ externalConversationIdB64: "ZDE=", title: "Алиса", isGroup: false, unreadCount: 1 }], nextCursorB64: null } }),
    async () => ({ status: 200, json: { dialogs: [{ externalConversationIdB64: "ZDE=", title: "Алиса", isGroup: false, unreadCount: 3 }], nextCursorB64: null } }),
  ]);
  const ctrl = new PersonalBridgesController(createBridgeApiClient(fetchImpl));
  await ctrl.setVerifiedSession({ tenantId: "tenant-1", namespaceId: null, participantId: "person-1", deviceId: "dev-1" }, 1);
  await ctrl.loadDialogs();
  assert.equal(ctrl.state.totalUnread, 1);
  assert.equal(ctrl.state.notifications.length, 0);
  await ctrl.refreshDialogUnread();
  assert.equal(ctrl.state.totalUnread, 3);
  assert.equal(ctrl.state.notifications.length, 1);
  assert.equal(ctrl.state.notifications[0].delta, 2);
  ctrl.dismissNotification(ctrl.state.notifications[0].id);
  assert.equal(ctrl.state.notifications.length, 0);
  ctrl.reset();
  assert.equal(ctrl.state.totalUnread, 0);
  assert.equal(ctrl.state.notifications.length, 0);
});
