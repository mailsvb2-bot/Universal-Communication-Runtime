// Personal messenger bridge UI controller for PetrelLink / UCR.
// Strictly uses server-bound session verification (HttpOnly cookie + verified binding from start.js).
// Never reads or trusts authentication state from localStorage.

export const DEFAULT_PERSONAL_PROVIDER_ID = "vendor.telegram.personal";
export const DEFAULT_PERSONAL_INTEGRATION_ID = "tg-personal-primary";
export const DEFAULT_INTEGRATION_BY_PROVIDER = Object.freeze({
  "vendor.telegram.personal": "tg-personal-primary",
  "vendor.whatsapp.personal": "wa-personal-primary",
});
export const PROVIDER_NOTES = Object.freeze({
  "vendor.whatsapp.personal":
    "WhatsApp Linked Devices использует неофициальный протокол: возможен бан аккаунта со стороны Meta, а из РФ может потребоваться HTTP/SOCKS5-прокси в конфиге sidecar-драйвера.",
});

export const AUTH_STATE_LABELS = Object.freeze({
  unlinked: "Не подключён",
  awaiting_phone: "Ожидается номер телефона",
  awaiting_qr: "Ожидается подтверждение QR-кода",
  awaiting_otp: "Ожидается код подтверждения (OTP)",
  awaiting_2fa: "Ожидается облачный пароль (2FA)",
  active: "Подключён",
  reauth_required: "Требуется повторный вход",
  revoked: "Сессия отозвана",
});

export function isValidVerifiedBinding(binding) {
  return Boolean(
    binding &&
      typeof binding === "object" &&
      typeof binding.tenantId === "string" &&
      binding.tenantId.length > 0 &&
      typeof binding.participantId === "string" &&
      binding.participantId.length > 0 &&
      typeof binding.deviceId === "string" &&
      binding.deviceId.length > 0 &&
      (binding.namespaceId === null ||
        binding.namespaceId === undefined ||
        typeof binding.namespaceId === "string"),
  );
}

export function normalizeBinding(binding) {
  if (!isValidVerifiedBinding(binding)) {
    throw new Error("Отсутствует подтверждённая серверная сессия устройства.");
  }
  return {
    tenantId: binding.tenantId,
    namespaceId: binding.namespaceId ?? null,
    participantId: binding.participantId,
    deviceId: binding.deviceId,
  };
}

export class BridgeHttpError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "BridgeHttpError";
    this.status = status;
  }
}

export function createBridgeApiClient(fetchImpl = globalThis.fetch.bind(globalThis)) {
  async function post(path, payload) {
    let response;
    try {
      response = await fetchImpl(path, {
        method: "POST",
        credentials: "same-origin",
        // Match the canonical first-party POST guard; the browser supplies Origin
        // and the independent HttpOnly device cookie.
        headers: { "Content-Type": "application/json", "X-UCR-First-Party-Request": "v1" },
        body: JSON.stringify(payload),
      });
    } catch {
      throw new BridgeHttpError(0, "Сетевая ошибка при обращении к серверу UCR.");
    }
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    if (!response.ok) {
      if (response.status === 404) {
        throw new BridgeHttpError(
          404,
          "Личные мосты отключены на сервере (UCR_ENABLE_PERSONAL_BRIDGES=0).",
        );
      }
      if (response.status === 401 || response.status === 403) {
        throw new BridgeHttpError(
          response.status,
          "Требуется подтверждённая серверная сессия устройства.",
        );
      }
      if (response.status === 503) {
        throw new BridgeHttpError(
          503,
          "Сервис личных мостов не настроен на сервере (проверьте ключи и конфиг драйверов).",
        );
      }
      if (response.status === 502) {
        throw new BridgeHttpError(
          502,
          "Внешний драйвер мессенджера отклонил запрос или временно недоступен.",
        );
      }
      throw new BridgeHttpError(
        response.status,
        data?.message || `Ошибка сервера (HTTP ${response.status}).`,
      );
    }
    return data ?? {};
  }

  return {
    status(binding, providerId, integrationId) {
      return post("/v1/first-party/bridge/session/status", {
        binding: normalizeBinding(binding),
        providerId,
        integrationId,
      });
    },
    start(binding, providerId, integrationId, preferredMethod) {
      return post("/v1/first-party/bridge/session/start", {
        binding: normalizeBinding(binding),
        providerId,
        integrationId,
        preferredMethod,
      });
    },
    submit(binding, providerId, integrationId, step, secretInput) {
      return post("/v1/first-party/bridge/session/submit", {
        binding: normalizeBinding(binding),
        providerId,
        integrationId,
        step,
        secretInput,
      });
    },
    revoke(binding, providerId, integrationId) {
      return post("/v1/first-party/bridge/session/revoke", {
        binding: normalizeBinding(binding),
        providerId,
        integrationId,
      });
    },
    listDialogs(binding, providerId, integrationId, cursorB64 = null, limit = 50) {
      return post("/v1/first-party/bridge/dialogs/list", {
        binding: normalizeBinding(binding),
        providerId,
        integrationId,
        cursorB64,
        limit,
      });
    },
    // No groupId: the server finds or creates the canonical external overlay group itself.
    bindDialog(binding, integrationId, externalConversationIdB64) {
      return post("/v1/first-party/bridge/dialogs/bind", {
        binding: normalizeBinding(binding),
        integrationId,
        externalConversationIdB64,
      });
    },
    readMessages(binding, integrationId, externalConversationIdB64, limit = 100) {
      return post("/v1/first-party/bridge/dialogs/messages", {
        binding: normalizeBinding(binding),
        integrationId,
        externalConversationIdB64,
        limit,
      });
    },
    pollIngress(binding, providerId, integrationId) {
      return post("/v1/first-party/bridge/ingress/poll", {
        binding: normalizeBinding(binding),
        providerId,
        integrationId,
      });
    },
    sendText(binding, providerId, integrationId, externalConversationIdB64, text, idempotencyKey, attachments = []) {
      const payload = {
        binding: normalizeBinding(binding),
        providerId,
        integrationId,
        externalConversationIdB64,
        text: text ?? "",
        idempotencyKey,
        canonicalMessageId: null,
      };
      if (Array.isArray(attachments) && attachments.length > 0) {
        payload.attachments = attachments;
      }
      return post("/v1/first-party/bridge/messages/send", payload);
    },
    getAttachment(binding, integrationId, externalConversationIdB64, attachmentId) {
      return post("/v1/first-party/bridge/attachments/get", {
        binding: normalizeBinding(binding),
        integrationId,
        externalConversationIdB64,
        attachmentId,
      });
    },
  };
}

export const MAX_BRIDGE_ATTACHMENT_BYTES = 1048576;

const PROVIDER_SHORT_LABELS = {
  "vendor.telegram.personal": "Telegram",
  "vendor.whatsapp.personal": "WhatsApp",
};

export function mergeUnifiedConversations(ucrContacts = [], externalDialogs = [], providerId = DEFAULT_PERSONAL_PROVIDER_ID) {
  const providerLabel = PROVIDER_SHORT_LABELS[providerId] || providerId;
  const items = [];
  for (const c of Array.isArray(ucrContacts) ? ucrContacts : []) {
    items.push({
      id: "ucr:" + (c.contactId || c.identityId || c.displayName || ""),
      title: String(c.displayName || "(контакт UCR)"),
      external: false,
      e2ee: true,
      provenance: "UCR",
      providerLabel: "PetrelLink",
      badge: "UCR · E2EE",
      unreadCount: 0,
      lastActivityUnixMs: Number(c.lastActivityUnixMs) || 0,
      contact: c,
      externalConversationIdB64: null,
    });
  }
  for (const d of Array.isArray(externalDialogs) ? externalDialogs : []) {
    items.push({
      id: "ext:" + providerId + ":" + d.externalConversationIdB64,
      title: String(d.title || "(внешний диалог)"),
      external: true,
      e2ee: false,
      provenance: "BridgedExternal",
      providerLabel,
      badge: d.isGroup
        ? providerLabel + " · BridgedExternal · Группа (без E2EE)"
        : providerLabel + " · BridgedExternal (без E2EE)",
      unreadCount: Math.max(0, Number(d.unreadCount) || 0),
      lastActivityUnixMs: Number(d.lastActivityUnixMs) || 0,
      contact: null,
      externalConversationIdB64: d.externalConversationIdB64,
    });
  }
  items.sort((a, b) => {
    if (b.unreadCount !== a.unreadCount) return b.unreadCount - a.unreadCount;
    if (b.lastActivityUnixMs !== a.lastActivityUnixMs) return b.lastActivityUnixMs - a.lastActivityUnixMs;
    return a.title.localeCompare(b.title, "ru");
  });
  return items;
}

export class PersonalBridgesController {
  constructor(apiClient, onStateChange = () => {}) {
    this.api = apiClient;
    this.onStateChange = onStateChange;
    this.state = this._initialState();
  }

  _initialState() {
    return {
      binding: null,
      generation: 0,
      providerId: DEFAULT_PERSONAL_PROVIDER_ID,
      integrationId: DEFAULT_PERSONAL_INTEGRATION_ID,
      featureDisabled: false,
      authState: "unlinked",
      challengeKind: "none",
      challengePayload: null,
      liveDetail: null,
      dialogs: [],
      openDialogB64: null,
      openDialogGroupId: null,
      messages: [],
      nextCursorB64: null,
      busy: false,
      notice: "",
      error: "",
      totalUnread: 0,
      notifications: [],
    };
  }

  _emit() {
    this.state.totalUnread = this.state.dialogs.reduce(
      (sum, d) => sum + Math.max(0, Number(d.unreadCount) || 0),
      0,
    );
    this.onStateChange({
      ...this.state,
      dialogs: [...this.state.dialogs],
      notifications: [...this.state.notifications],
    });
  }

  _recordUnreadNotification(dlg, delta) {
    if (delta <= 0) return;
    const providerLabel = PROVIDER_SHORT_LABELS[this.state.providerId] || this.state.providerId;
    const note = {
      id: dlg.externalConversationIdB64 + ":" + Date.now() + ":" + this.state.notifications.length,
      providerLabel,
      externalConversationIdB64: dlg.externalConversationIdB64,
      title: dlg.title || "(без названия)",
      delta,
      atUnixMs: Date.now(),
    };
    this.state.notifications = [note, ...this.state.notifications].slice(0, 5);
  }

  dismissNotification(id) {
    this.state.notifications = this.state.notifications.filter((n) => n.id !== id);
    this._emit();
  }

  _isCurrent(generation) {
    return this.state.binding !== null && this.state.generation === generation;
  }

  setTarget(providerId, integrationId) {
    const prevProvider = this.state.providerId;
    const p = String(providerId || "").trim() || DEFAULT_PERSONAL_PROVIDER_ID;
    const rawInt = String(integrationId || "").trim();
    const prevDefault = DEFAULT_INTEGRATION_BY_PROVIDER[prevProvider] || DEFAULT_PERSONAL_INTEGRATION_ID;
    const nextDefault = DEFAULT_INTEGRATION_BY_PROVIDER[p] || DEFAULT_PERSONAL_INTEGRATION_ID;
    const i = !rawInt || (p !== prevProvider && rawInt === prevDefault) ? nextDefault : rawInt;
    const changed = p !== prevProvider || i !== this.state.integrationId;
    this.state.providerId = p;
    this.state.integrationId = i;
    if (changed) {
      this.state.dialogs = [];
      this.state.openDialogB64 = null;
      this.state.openDialogGroupId = null;
      this.state.messages = [];
      this.state.nextCursorB64 = null;
      this.state.challengePayload = null;
      this.state.error = "";
      this.state.notice = "";
    }
    this._emit();
  }

  reset() {
    const nextGen = this.state.generation + 1;
    this.state = this._initialState();
    this.state.generation = nextGen;
    this._emit();
  }

  async setVerifiedSession(binding, externalGeneration = null) {
    if (!isValidVerifiedBinding(binding)) {
      this.reset();
      return;
    }
    const gen =
      typeof externalGeneration === "number" ? externalGeneration : this.state.generation + 1;
    this.state = {
      ...this._initialState(),
      binding: normalizeBinding(binding),
      generation: gen,
      providerId: this.state.providerId,
      integrationId: this.state.integrationId,
    };
    this._emit();
    await this.refreshStatus();
  }

  async refreshStatus() {
    if (!this.state.binding) return null;
    const gen = this.state.generation;
    this.state.busy = true;
    this.state.error = "";
    this._emit();
    try {
      const res = await this.api.status(
        this.state.binding,
        this.state.providerId,
        this.state.integrationId,
      );
      if (!this._isCurrent(gen)) return null;
      this.state.featureDisabled = false;
      this.state.authState = res.authState || "unlinked";
      this.state.liveDetail = res.liveDetail || null;
      if (this.state.authState !== "active") {
        this.state.dialogs = [];
        this.state.nextCursorB64 = null;
      }
      this.state.notice = "";
      return res;
    } catch (err) {
      if (!this._isCurrent(gen)) return null;
      if (err instanceof BridgeHttpError && err.status === 404) {
        this.state.featureDisabled = true;
      }
      this.state.error = err?.message || "Не удалось проверить состояние моста.";
      return null;
    } finally {
      if (this._isCurrent(gen)) {
        this.state.busy = false;
        this._emit();
      }
    }
  }

  async startAuth(preferredMethod = "phone") {
    if (!this.state.binding) return null;
    const gen = this.state.generation;
    this.state.busy = true;
    this.state.error = "";
    this.state.notice = "";
    this._emit();
    try {
      const res = await this.api.start(
        this.state.binding,
        this.state.providerId,
        this.state.integrationId,
        preferredMethod,
      );
      if (!this._isCurrent(gen)) return null;
      this.state.featureDisabled = false;
      this.state.authState = res.authState || "unlinked";
      this.state.challengeKind = res.challengeKind || "none";
      this.state.challengePayload = res.challengePayload || null;
      this.state.notice =
        preferredMethod === "qr"
          ? (this.state.providerId === "vendor.whatsapp.personal"
            ? "В WhatsApp откройте «Связанные устройства», отсканируйте QR-код и нажмите «Проверить QR»."
            : "Отсканируйте QR-ссылку в Telegram и нажмите «Проверить QR».")
          : "Введите номер телефона в международном формате (+7…).";
      return res;
    } catch (err) {
      if (!this._isCurrent(gen)) return null;
      if (err instanceof BridgeHttpError && err.status === 404) {
        this.state.featureDisabled = true;
      }
      this.state.error = err?.message || "Не удалось начать подключение.";
      return null;
    } finally {
      if (this._isCurrent(gen)) {
        this.state.busy = false;
        this._emit();
      }
    }
  }

  async submitStep(step, secretInput) {
    if (!this.state.binding) return null;
    const gen = this.state.generation;
    this.state.busy = true;
    this.state.error = "";
    this.state.notice = "";
    this._emit();
    try {
      const res = await this.api.submit(
        this.state.binding,
        this.state.providerId,
        this.state.integrationId,
        step,
        secretInput ?? "",
      );
      if (!this._isCurrent(gen)) return null;
      this.state.authState = res.authState || this.state.authState;
      this.state.challengeKind = res.nextChallenge || "none";
      this.state.challengePayload = res.challengePayload || null;
      if (this.state.authState === "active") {
        this.state.notice = "Личный аккаунт успешно подключён.";
      } else if (this.state.authState === "awaiting_otp") {
        this.state.notice = "Код отправлен в Telegram. Введите полученный код.";
      } else if (this.state.authState === "awaiting_2fa") {
        this.state.notice = "Введите облачный пароль двухфакторной защиты Telegram.";
      } else if (this.state.authState === "awaiting_qr") {
        this.state.notice = "Подтверждение QR ещё не получено. Попробуйте снова после сканирования.";
      }
      return res;
    } catch (err) {
      if (!this._isCurrent(gen)) return null;
      this.state.error = err?.message || "Не удалось выполнить шаг авторизации.";
      return null;
    } finally {
      if (this._isCurrent(gen)) {
        this.state.busy = false;
        this._emit();
      }
    }
  }

  async revoke() {
    if (!this.state.binding) return null;
    const gen = this.state.generation;
    this.state.busy = true;
    this.state.error = "";
    this.state.notice = "";
    this._emit();
    try {
      const res = await this.api.revoke(
        this.state.binding,
        this.state.providerId,
        this.state.integrationId,
      );
      if (!this._isCurrent(gen)) return null;
      this.state.authState = res.authState || "revoked";
      this.state.challengeKind = "none";
      this.state.challengePayload = null;
      this.state.dialogs = [];
      this.state.nextCursorB64 = null;
      this.state.notice = "Сессия мессенджера отозвана. При необходимости выполните повторный вход.";
      return res;
    } catch (err) {
      if (!this._isCurrent(gen)) return null;
      this.state.error = err?.message || "Не удалось отозвать сессию.";
      return null;
    } finally {
      if (this._isCurrent(gen)) {
        this.state.busy = false;
        this._emit();
      }
    }
  }

  async loadDialogs({ append = false } = {}) {
    if (!this.state.binding) return null;
    const gen = this.state.generation;
    const cursor = append ? this.state.nextCursorB64 : null;
    this.state.busy = true;
    this.state.error = "";
    this._emit();
    try {
      const res = await this.api.listDialogs(
        this.state.binding,
        this.state.providerId,
        this.state.integrationId,
        cursor,
        50,
      );
      if (!this._isCurrent(gen)) return null;
      const page = Array.isArray(res.dialogs) ? res.dialogs : [];
      this.state.dialogs = append ? [...this.state.dialogs, ...page] : page;
      this.state.nextCursorB64 = res.nextCursorB64 || null;
      this.state.notice = `Загружено внешних диалогов: ${this.state.dialogs.length}.`;
      return res;
    } catch (err) {
      if (!this._isCurrent(gen)) return null;
      this.state.error = err?.message || "Не удалось загрузить диалоги.";
      return null;
    } finally {
      if (this._isCurrent(gen)) {
        this.state.busy = false;
        this._emit();
      }
    }
  }

  async openDialog(externalConversationIdB64) {
    if (!this.state.binding) return null;
    const gen = this.state.generation;
    this.state.busy = true;
    this.state.error = "";
    this._emit();
    try {
      const bound = await this.api.bindDialog(
        this.state.binding,
        this.state.integrationId,
        externalConversationIdB64,
      );
      if (!this._isCurrent(gen)) return null;
      const res = await this.api.readMessages(
        this.state.binding,
        this.state.integrationId,
        externalConversationIdB64,
        100,
      );
      if (!this._isCurrent(gen)) return null;
      this.state.openDialogB64 = externalConversationIdB64;
      this.state.openDialogGroupId = bound.groupId || null;
      this.state.messages = Array.isArray(res.messages) ? res.messages : [];
      // The server marked the newest page as read while returning it.
      this._clearUnread(externalConversationIdB64);
      return res;
    } catch (err) {
      if (!this._isCurrent(gen)) return null;
      this.state.error = err?.message || "Не удалось открыть внешний диалог.";
      return null;
    } finally {
      if (this._isCurrent(gen)) {
        this.state.busy = false;
        this._emit();
      }
    }
  }

  async refreshOpenDialog() {
    if (!this.state.binding || !this.state.openDialogB64) return null;
    const gen = this.state.generation;
    const open = this.state.openDialogB64;
    try {
      const res = await this.api.readMessages(
        this.state.binding,
        this.state.integrationId,
        open,
        100,
      );
      if (!this._isCurrent(gen) || this.state.openDialogB64 !== open) return null;
      this.state.messages = Array.isArray(res.messages) ? res.messages : [];
      this._clearUnread(open);
      this._emit();
      return res;
    } catch {
      return null;
    }
  }

  _clearUnread(externalConversationIdB64) {
    for (const dlg of this.state.dialogs) {
      if (dlg.externalConversationIdB64 === externalConversationIdB64) dlg.unreadCount = 0;
    }
  }

  // Re-reads the already loaded dialog list from the provider to update unread marks.
  // Does nothing while no list is loaded, and never replaces pages loaded with "more".
  async refreshDialogUnread() {
    if (!this.state.binding || this.state.dialogs.length === 0 || this.state.busy) return null;
    if (this.state.authState !== "active" || this.state.featureDisabled) return null;
    const gen = this.state.generation;
    try {
      const res = await this.api.listDialogs(
        this.state.binding,
        this.state.providerId,
        this.state.integrationId,
        null,
        Math.max(50, this.state.dialogs.length),
      );
      if (!this._isCurrent(gen)) return null;
      const fresh = new Map(
        (Array.isArray(res.dialogs) ? res.dialogs : []).map((d) => [d.externalConversationIdB64, d]),
      );
      let changed = false;
      for (const dlg of this.state.dialogs) {
        const next = fresh.get(dlg.externalConversationIdB64);
        if (next && next.unreadCount !== dlg.unreadCount) {
          const prevCount = Number(dlg.unreadCount) || 0;
          const nextCount = Number(next.unreadCount) || 0;
          dlg.unreadCount = nextCount;
          if (nextCount > prevCount && this.state.openDialogB64 !== dlg.externalConversationIdB64) {
            this._recordUnreadNotification(dlg, nextCount - prevCount);
          }
          changed = true;
        }
      }
      if (changed) this._emit();
      return res;
    } catch {
      return null;
    }
  }

  async bindDialog(externalConversationIdB64) {
    if (!this.state.binding) return null;
    const gen = this.state.generation;
    this.state.busy = true;
    this.state.error = "";
    this._emit();
    try {
      const res = await this.api.bindDialog(
        this.state.binding,
        this.state.integrationId,
        externalConversationIdB64,
      );
      if (!this._isCurrent(gen)) return null;
      this.state.notice = `Внешний диалог привязан к канонической группе UCR (${res.groupId}).`;
      return res;
    } catch (err) {
      if (!this._isCurrent(gen)) return null;
      this.state.error = err?.message || "Не удалось привязать диалог к группе UCR.";
      return null;
    } finally {
      if (this._isCurrent(gen)) {
        this.state.busy = false;
        this._emit();
      }
    }
  }

  async pollIngress() {
    if (!this.state.binding) return null;
    const gen = this.state.generation;
    this.state.busy = true;
    this.state.error = "";
    this._emit();
    try {
      const res = await this.api.pollIngress(
        this.state.binding,
        this.state.providerId,
        this.state.integrationId,
      );
      if (!this._isCurrent(gen)) return null;
      const count = res.ingestedCount ?? 0;
      this.state.notice = `Синхронизация завершена: принято сообщений — ${count}.`;
      return res;
    } catch (err) {
      if (!this._isCurrent(gen)) return null;
      this.state.error = err?.message || "Не удалось выполнить опрос входящих сообщений.";
      return null;
    } finally {
      if (this._isCurrent(gen)) {
        this.state.busy = false;
        this._emit();
      }
    }
  }

  async sendReply(externalConversationIdB64, text, idempotencyKey, attachments = []) {
    if (!this.state.binding) return null;
    const gen = this.state.generation;
    this.state.busy = true;
    this.state.error = "";
    this._emit();
    try {
      const res = await this.api.sendText(
        this.state.binding,
        this.state.providerId,
        this.state.integrationId,
        externalConversationIdB64,
        text,
        idempotencyKey,
        attachments,
      );
      if (!this._isCurrent(gen)) return null;
      this.state.notice = res.replayed
        ? "Сообщение уже было доставлено ранее (идемпотентный повтор)."
        : "Ответ отправлен во внешний мессенджер.";
      return res;
    } catch (err) {
      if (!this._isCurrent(gen)) return null;
      this.state.error = err?.message || "Не удалось отправить ответ во внешний мессенджер.";
      return null;
    } finally {
      if (this._isCurrent(gen)) {
        this.state.busy = false;
        this._emit();
      }
    }
  }

  async downloadAttachment(externalConversationIdB64, attachmentId) {
    if (!this.state.binding) return null;
    const gen = this.state.generation;
    this.state.error = "";
    try {
      const res = await this.api.getAttachment(
        this.state.binding,
        this.state.integrationId,
        externalConversationIdB64,
        attachmentId,
      );
      if (!this._isCurrent(gen)) return null;
      return res;
    } catch (err) {
      if (!this._isCurrent(gen)) return null;
      this.state.error = err?.message || "Не удалось загрузить вложение.";
      this._emit();
      return null;
    }
  }
}

function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result || "");
      const comma = result.indexOf(",");
      resolve(comma >= 0 ? result.slice(comma + 1) : result);
    };
    reader.onerror = () => reject(new Error("Ошибка чтения файла."));
    reader.readAsDataURL(file);
  });
}

export function mountPersonalBridgesPanel(section, options = {}) {
  if (!section) {
    return {
      setVerifiedSession() {},
      setUcrContacts() {},
      reset() {},
    };
  }
  const unifiedSection = options?.unifiedSection || (typeof document !== "undefined" ? document.getElementById("pl-unified-conversations") : null);
  const unifiedListEl = unifiedSection ? unifiedSection.querySelector("#pl-unified-list") : null;
  const toastEl = typeof document !== "undefined" ? document.getElementById("pl-bridge-toast") : null;
  const notifyBtn = section.querySelector("#pl-bridge-notify-optin");
  const baseDocTitle = typeof document !== "undefined" ? document.title : "PetrelLink";
  let ucrContacts = [];
  let lastNotifiedId = null;
  let browserNotifyOptIn = false;
  const byId = (id) => section.querySelector("#" + id);
  const providerEl = byId("pl-bridge-provider");
  const integrationEl = byId("pl-bridge-integration");
  const stateBadgeEl = byId("pl-bridge-state");
  const providerNoteEl = byId("pl-bridge-provider-note");
  const noticeEl = byId("pl-bridge-notice");
  const errorEl = byId("pl-bridge-error");
  const startPhoneBtn = byId("pl-bridge-start-phone");
  const startQrBtn = byId("pl-bridge-start-qr");
  const refreshBtn = byId("pl-bridge-refresh");
  const revokeBtn = byId("pl-bridge-revoke");
  const stepBoxEl = byId("pl-bridge-step-box");
  const stepLabelEl = byId("pl-bridge-step-label");
  const stepInputEl = byId("pl-bridge-step-input");
  const stepSubmitBtn = byId("pl-bridge-step-submit");
  const qrBoxEl = byId("pl-bridge-qr-box");
  const qrUriEl = byId("pl-bridge-qr-uri");
  const qrImageEl = byId("pl-bridge-qr-image");
  const qrCheckBtn = byId("pl-bridge-qr-check");
  const activeBoxEl = byId("pl-bridge-active-box");
  const loadDialogsBtn = byId("pl-bridge-load-dialogs");
  const moreDialogsBtn = byId("pl-bridge-more-dialogs");
  const pollBtn = byId("pl-bridge-poll");
  const dialogsListEl = byId("pl-bridge-dialogs");

  let controller = null;

  function render(st) {
    const signedIn = st.binding !== null;
    section.hidden = !signedIn;
    if (!signedIn) {
      if (qrImageEl) { qrImageEl.hidden = true; qrImageEl.removeAttribute("src"); }
      if (qrUriEl) qrUriEl.textContent = "";
      if (stepInputEl) stepInputEl.value = "";
      if (dialogsListEl) dialogsListEl.replaceChildren();
      if (unifiedSection) unifiedSection.hidden = true;
      if (unifiedListEl) unifiedListEl.replaceChildren();
      if (toastEl) { toastEl.hidden = true; toastEl.replaceChildren(); }
      if (typeof document !== "undefined") document.title = baseDocTitle;
      return;
    }
    if (typeof document !== "undefined") {
      document.title = st.totalUnread > 0 ? "(" + st.totalUnread + ") " + baseDocTitle : baseDocTitle;
    }
    if (toastEl) {
      const latest = st.notifications[0];
      if (!latest) {
        toastEl.hidden = true;
        toastEl.replaceChildren();
      } else {
        toastEl.hidden = false;
        toastEl.replaceChildren();
        const txt = document.createElement("span");
        txt.textContent = "Новое сообщение (" + latest.providerLabel + ") — " + latest.title + " (+" + latest.delta + ")";
        const openNoteBtn = document.createElement("button");
        openNoteBtn.type = "button";
        openNoteBtn.className = "secondary";
        openNoteBtn.textContent = "Открыть";
        openNoteBtn.addEventListener("click", () => {
          controller.dismissNotification(latest.id);
          void controller.openDialog(latest.externalConversationIdB64);
        });
        const closeNoteBtn = document.createElement("button");
        closeNoteBtn.type = "button";
        closeNoteBtn.className = "secondary";
        closeNoteBtn.textContent = "Скрыть";
        closeNoteBtn.addEventListener("click", () => controller.dismissNotification(latest.id));
        toastEl.append(txt, openNoteBtn, closeNoteBtn);
        if (browserNotifyOptIn && latest.id !== lastNotifiedId && typeof Notification !== "undefined" && Notification.permission === "granted") {
          lastNotifiedId = latest.id;
          try { new Notification("PetrelLink · " + latest.providerLabel, { body: latest.title + ": новых сообщений — " + latest.delta }); } catch {}
        }
      }
    }
    if (unifiedSection && unifiedListEl) {
      const merged = mergeUnifiedConversations(ucrContacts, st.authState === "active" && !st.featureDisabled ? st.dialogs : [], st.providerId);
      unifiedSection.hidden = merged.length === 0;
      unifiedListEl.replaceChildren();
      for (const item of merged) {
        const uli = document.createElement("li");
        uli.className = "pl-bridge-dialog-item";
        const strong = document.createElement("strong");
        strong.textContent = item.title;
        const badge = document.createElement("span");
        badge.className = item.external ? "pl-bridge-ext-badge" : "pl-bridge-unread";
        badge.textContent = item.badge;
        uli.append(strong, badge);
        if (item.unreadCount > 0) {
          const u = document.createElement("span");
          u.className = "pl-bridge-unread";
          u.textContent = "Новые: " + item.unreadCount;
          uli.append(u);
        }
        if (item.external && item.externalConversationIdB64) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "secondary";
          btn.textContent = "Открыть";
          btn.addEventListener("click", () => {
            section.scrollIntoView?.({ behavior: "smooth", block: "nearest" });
            void controller.openDialog(item.externalConversationIdB64);
          });
          uli.append(btn);
        }
        unifiedListEl.append(uli);
      }
    }

    stateBadgeEl.textContent = AUTH_STATE_LABELS[st.authState] || st.authState;
    if (providerNoteEl) {
      const note = PROVIDER_NOTES[st.providerId] || "";
      providerNoteEl.textContent = note;
      providerNoteEl.hidden = !note;
    }
    if (integrationEl && integrationEl.value !== st.integrationId) {
      integrationEl.value = st.integrationId;
    }
    noticeEl.textContent = st.notice || (st.liveDetail ? `Детали: ${st.liveDetail}` : "");
    noticeEl.hidden = !noticeEl.textContent;
    errorEl.textContent = st.error || "";
    errorEl.hidden = !errorEl.textContent;

    const disabled = st.busy || st.featureDisabled;
    startPhoneBtn.disabled = disabled;
    startQrBtn.disabled = disabled;
    refreshBtn.disabled = st.busy;
    revokeBtn.disabled = disabled || st.authState === "unlinked";

    const needsTextStep =
      st.authState === "awaiting_phone" ||
      st.authState === "awaiting_otp" ||
      st.authState === "awaiting_2fa";
    stepBoxEl.hidden = !needsTextStep || st.featureDisabled;
    if (st.authState === "awaiting_phone") {
      stepLabelEl.textContent = "Номер телефона (+7…)";
      stepInputEl.type = "tel";
      stepInputEl.autocomplete = "tel";
      stepInputEl.placeholder = "+79001234567";
    } else if (st.authState === "awaiting_otp") {
      stepLabelEl.textContent = "Код подтверждения из Telegram";
      stepInputEl.type = "text";
      stepInputEl.autocomplete = "one-time-code";
      stepInputEl.placeholder = "12345";
    } else if (st.authState === "awaiting_2fa") {
      const hint = st.challengePayload ? ` (подсказка: ${st.challengePayload})` : "";
      stepLabelEl.textContent = `Облачный пароль 2FA${hint}`;
      stepInputEl.type = "password";
      stepInputEl.autocomplete = "current-password";
      stepInputEl.placeholder = "Пароль 2FA";
    }
    stepSubmitBtn.disabled = disabled;

    qrBoxEl.hidden = st.authState !== "awaiting_qr" || st.featureDisabled;
    const challenge = st.challengePayload || "";
    const png = st.authState === "awaiting_qr" && !st.featureDisabled &&
      st.providerId === "vendor.whatsapp.personal" && challenge.length <= 65536 &&
      /^data:image\/png;base64,[A-Za-z0-9+/]+={0,2}$/.test(challenge);
    if (qrImageEl) {
      qrImageEl.hidden = !png;
      if (png) qrImageEl.src = challenge;
      else qrImageEl.removeAttribute("src");
    }
    qrUriEl.textContent = !qrBoxEl.hidden && !png ? challenge : "";
    qrCheckBtn.disabled = disabled;

    activeBoxEl.hidden = st.authState !== "active" || st.featureDisabled;
    loadDialogsBtn.disabled = disabled;
    pollBtn.disabled = disabled;
    moreDialogsBtn.hidden = !st.nextCursorB64;
    moreDialogsBtn.disabled = disabled;

    dialogsListEl.replaceChildren();
    for (const dlg of st.dialogs) {
      const li = document.createElement("li");
      li.className = "pl-bridge-dialog-item";

      const title = document.createElement("strong");
      title.textContent = dlg.title || "(без названия)";

      const badge = document.createElement("span");
      badge.className = "pl-bridge-ext-badge";
      badge.textContent = dlg.isGroup
        ? "BridgedExternal · Группа (без MLS UCR)"
        : "BridgedExternal · Личный диалог (без MLS UCR)";

      const replyRow = document.createElement("div");
      replyRow.className = "pl-bridge-reply-row";
      const replyInput = document.createElement("input");
      replyInput.type = "text";
      replyInput.placeholder = "Ответить в этот внешний диалог…";
      replyInput.maxLength = 4096;
      const fileInput = document.createElement("input");
      fileInput.type = "file";
      fileInput.ariaLabel = "Прикрепить файл (до 1 МБ)";
      const replyBtn = document.createElement("button");
      replyBtn.type = "button";
      replyBtn.textContent = "Отправить";
      replyBtn.disabled = disabled;
      replyBtn.addEventListener("click", async () => {
        const text = replyInput.value.trim();
        const file = fileInput.files?.[0] || null;
        if (!text && !file) return;
        const attachments = [];
        if (file) {
          if (file.size > MAX_BRIDGE_ATTACHMENT_BYTES) {
            controller.state.error = "Файл превышает лимит 1 МБ для личного моста.";
            controller._emit();
            return;
          }
          const dataB64 = await fileToBase64(file);
          attachments.push({ mediaType: file.type || "application/octet-stream", fileName: file.name || "attachment.bin", dataB64 });
        }
        const key =
          typeof crypto !== "undefined" && crypto.randomUUID
            ? crypto.randomUUID()
            : "msg-" + Date.now() + "-" + Math.random().toString(16).slice(2);
        replyInput.value = "";
        fileInput.value = "";
        await controller.sendReply(dlg.externalConversationIdB64, text, key, attachments);
      });
      replyRow.append(replyInput, fileInput, replyBtn);

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "secondary";
      openBtn.textContent = "Открыть переписку";
      openBtn.disabled = disabled;
      openBtn.addEventListener("click", () => {
        void controller.openDialog(dlg.externalConversationIdB64);
      });

      const unreadCount = Number(dlg.unreadCount) || 0;
      if (unreadCount > 0 && st.openDialogB64 !== dlg.externalConversationIdB64) {
        const unread = document.createElement("span");
        unread.className = "pl-bridge-unread";
        unread.textContent = `Новые: ${unreadCount}`;
        li.append(title, badge, unread, openBtn);
      } else {
        li.append(title, badge, openBtn);
      }
      if (st.openDialogB64 === dlg.externalConversationIdB64) {
        const history = document.createElement("ol");
        history.className = "pl-bridge-messages";
        for (const msg of st.messages) {
          const item = document.createElement("li");
          item.className = msg.fromOwner ? "pl-bridge-msg pl-bridge-msg-owner" : "pl-bridge-msg";
          const who = document.createElement("span");
          who.className = "pl-bridge-msg-author";
          who.textContent = msg.fromOwner ? "Вы: " : "Собеседник: ";
          const body = document.createElement("span");
          body.textContent = String(msg.text ?? "");
          const mark = document.createElement("span");
          mark.className = "pl-bridge-ext-badge";
          mark.textContent = msg.provenance === "BridgedExternal" ? "BridgedExternal · без E2EE" : "Отправлено из PetrelLink · без E2EE";
          item.append(who, body, mark);
          if (Array.isArray(msg.attachments) && msg.attachments.length > 0) {
            for (const att of msg.attachments) {
              const dlBtn = document.createElement("button");
              dlBtn.type = "button";
              dlBtn.className = "secondary";
              dlBtn.textContent = "Скачать: " + (att.fileName || "файл") + " (" + (att.sizeBytes ?? 0) + " Б)";
              dlBtn.addEventListener("click", async () => {
                const res = await controller.downloadAttachment(dlg.externalConversationIdB64, att.attachmentId);
                if (!res?.dataB64) return;
                const bin = atob(res.dataB64);
                const bytes = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                const blob = new Blob([bytes], { type: res.mediaType || "application/octet-stream" });
                const url = URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url;
                a.download = res.fileName || "attachment.bin";
                a.click();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
              });
              item.append(dlBtn);
            }
          }
          history.append(item);
        }
        if (st.messages.length === 0) {
          const empty = document.createElement("li");
          empty.textContent = "Сохранённых сообщений пока нет.";
          history.append(empty);
        }
        li.append(history);
      }
      li.append(replyRow);
      dialogsListEl.append(li);
    }
  }

  controller = new PersonalBridgesController(createBridgeApiClient(), render);
  // While the panel is open, refresh the opened conversation from canonical storage.
  // Receiving itself is owned by the server-side scheduler; this only re-reads saved messages.
  setInterval(() => {
    if (typeof document !== "undefined" && document.hidden) return;
    void controller.refreshOpenDialog();
    void controller.refreshDialogUnread();
  }, 5000);

  const syncTarget = () => controller.setTarget(providerEl.value, integrationEl.value);
  providerEl.addEventListener("change", () => {
    syncTarget();
    void controller.refreshStatus();
  });
  integrationEl.addEventListener("change", syncTarget);
  refreshBtn.addEventListener("click", () => {
    syncTarget();
    void controller.refreshStatus();
  });
  startPhoneBtn.addEventListener("click", () => {
    syncTarget();
    void controller.startAuth("phone");
  });
  startQrBtn.addEventListener("click", () => {
    syncTarget();
    void controller.startAuth("qr");
  });
  stepSubmitBtn.addEventListener("click", async () => {
    syncTarget();
    const stepMap = {
      awaiting_phone: "phone",
      awaiting_otp: "otp",
      awaiting_2fa: "2fa",
    };
    const step = stepMap[controller.state.authState];
    if (!step) return;
    const secret = stepInputEl.value;
    stepInputEl.value = "";
    await controller.submitStep(step, secret);
  });
  qrCheckBtn.addEventListener("click", () => {
    syncTarget();
    void controller.submitStep("qr", "");
  });
  revokeBtn.addEventListener("click", () => {
    syncTarget();
    stepInputEl.value = "";
    void controller.revoke();
  });
  loadDialogsBtn.addEventListener("click", () => {
    syncTarget();
    void controller.loadDialogs({ append: false });
  });
  moreDialogsBtn.addEventListener("click", () => {
    syncTarget();
    void controller.loadDialogs({ append: true });
  });
  pollBtn.addEventListener("click", () => {
    syncTarget();
    void controller.pollIngress();
  });
  if (notifyBtn) {
    notifyBtn.addEventListener("click", async () => {
      if (typeof Notification === "undefined") {
        controller.state.notice = "Браузерные уведомления недоступны; используются встроенные уведомления на странице.";
        controller._emit();
        return;
      }
      const perm = await Notification.requestPermission();
      browserNotifyOptIn = perm === "granted";
      controller.state.notice = browserNotifyOptIn
        ? "Уведомления в браузере включены."
        : "Разрешение на уведомления не выдано; используются встроенные уведомления.";
      controller._emit();
    });
  }
  controller.setUcrContacts = (contacts) => {
    ucrContacts = Array.isArray(contacts) ? contacts.slice() : [];
    render({ ...controller.state, dialogs: [...controller.state.dialogs], notifications: [...controller.state.notifications] });
  };

  return controller;
}
