package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
)

type mockWhatsAppBackend struct {
	mu            sync.Mutex
	qrConfirmed   bool
	phonePaired   bool
	revokedCount  int
	sentTexts     []string
	sentTargets   []string
	pollEvents    []BackendMessageEvent
	dialogs       []BackendDialogSummary
	sessionActive bool
}

func newMockBackend() *mockWhatsAppBackend {
	ts := int64(1700000000000)
	return &mockWhatsAppBackend{
		dialogs: []BackendDialogSummary{
			{
				ExternalConversationID: []byte("wa:jid:79001112233@s.whatsapp.net"),
				Title:                  "Alice WhatsApp",
				IsGroup:                false,
				LastActivityUnixMs:     &ts,
			},
			{
				ExternalConversationID: []byte("wa:jid:120363001@g.us"),
				Title:                  "Family Group",
				IsGroup:                true,
				LastActivityUnixMs:     &ts,
			},
		},
		pollEvents: []BackendMessageEvent{
			{
				ExternalEventID:        []byte("wa:msg:79001112233@s.whatsapp.net:MSG1"),
				ExternalConversationID: []byte("wa:jid:79001112233@s.whatsapp.net"),
				ExternalActorID:        []byte("wa:jid:79001112233@s.whatsapp.net"),
				Text:                   "Привет из WhatsApp",
				OccurredAtUnixMs:       1700000000100,
			},
			{
				ExternalEventID:        []byte("wa:msg:79001112233@s.whatsapp.net:MSG2"),
				ExternalConversationID: []byte("wa:jid:79001112233@s.whatsapp.net"),
				ExternalActorID:        []byte(OwnerOutgoingActorSentinel),
				Text:                   "Отправлено с телефона в WhatsApp",
				OccurredAtUnixMs:       1700000000200,
			},
		},
	}
}

func (m *mockWhatsAppBackend) StartQRLogin(_ context.Context, _ string) (*QRStartResult, error) {
	return &QRStartResult{QRCode: "2@mock-whatsapp-qr-token", SessionBlob: []byte("pending-qr")}, nil
}

func (m *mockWhatsAppBackend) PollQRLogin(_ context.Context, _ string, _ string, _ []byte) (*QRPollOutcome, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.qrConfirmed || m.phonePaired {
		m.sessionActive = true
		return &QRPollOutcome{
			Authorized: &AuthorizedSession{
				ExternalAccountID: []byte("wa:jid:79009998877@s.whatsapp.net"),
				SessionBlob:       []byte("authorized-wa-sqlite-blob-v1"),
			},
		}, nil
	}
	return &QRPollOutcome{PendingCode: "2@mock-whatsapp-qr-token"}, nil
}

func (m *mockWhatsAppBackend) StartPhonePairing(_ context.Context, _ string, phone string) (*PhonePairResult, error) {
	if len(strings.TrimSpace(phone)) < 6 {
		return nil, &BackendError{Kind: ErrInvalidInput, Detail: "invalid_phone"}
	}
	return &PhonePairResult{PairingCode: "ABCD-1234", SessionBlob: []byte("pending-phone")}, nil
}

func (m *mockWhatsAppBackend) SessionStatus(_ context.Context, _ string, blob []byte) (*BackendSessionStatus, error) {
	ok := bytes.HasPrefix(blob, []byte("authorized-"))
	if !ok {
		return &BackendSessionStatus{Authorized: false, Detail: "not_authorized"}, nil
	}
	return &BackendSessionStatus{
		Authorized:        true,
		ExternalAccountID: []byte("wa:jid:79009998877@s.whatsapp.net"),
		Detail:            "connected-mock",
	}, nil
}

func (m *mockWhatsAppBackend) SessionRevoke(_ context.Context, _, _ string, _ []byte) error {
	m.mu.Lock()
	m.revokedCount++
	m.sessionActive = false
	m.mu.Unlock()
	return nil
}

func (m *mockWhatsAppBackend) ListDialogs(_ context.Context, _ string, _ []byte, cursor []byte, limit int) (*BackendDialogPage, error) {
	offset := 0
	if len(cursor) > 0 {
		offset, _ = strconv.Atoi(string(cursor))
	}
	if limit <= 0 {
		limit = 50
	}
	if offset > len(m.dialogs) {
		offset = len(m.dialogs)
	}
	end := offset + limit
	if end > len(m.dialogs) {
		end = len(m.dialogs)
	}
	var next []byte
	if end < len(m.dialogs) {
		next = []byte(strconv.Itoa(end))
	}
	return &BackendDialogPage{Dialogs: m.dialogs[offset:end], NextCursor: next}, nil
}

func (m *mockWhatsAppBackend) HistoryBackfill(_ context.Context, _ string, _ []byte, convID []byte, _ []byte, _ int) (*BackendEventPage, error) {
	var out []BackendMessageEvent
	for _, ev := range m.pollEvents {
		if bytes.Equal(ev.ExternalConversationID, convID) {
			out = append(out, ev)
		}
	}
	return &BackendEventPage{Events: out}, nil
}

func (m *mockWhatsAppBackend) PollEvents(_ context.Context, _ string, _ []byte, cursor []byte, limit int) (*BackendEventPage, error) {
	start := 0
	if len(cursor) > 0 {
		start, _ = strconv.Atoi(string(cursor))
	}
	if limit <= 0 {
		limit = 100
	}
	if start > len(m.pollEvents) {
		start = len(m.pollEvents)
	}
	end := start + limit
	if end > len(m.pollEvents) {
		end = len(m.pollEvents)
	}
	return &BackendEventPage{
		Events:     m.pollEvents[start:end],
		NextCursor: []byte(strconv.Itoa(end)),
	}, nil
}

func (m *mockWhatsAppBackend) SendText(_ context.Context, _ string, _ []byte, target []byte, text string, plannedMessageID string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sentTargets = append(m.sentTargets, string(target))
	m.sentTexts = append(m.sentTexts, text)
	jid, err := decodeWhatsAppConvID(target)
	if err != nil {
		return nil, err
	}
	if plannedMessageID != "" {
		return formatWhatsAppMsgID(jid, plannedMessageID), nil
	}
	return formatWhatsAppMsgID(jid, fmt.Sprintf("OUT%d", len(m.sentTexts))), nil
}

func (m *mockWhatsAppBackend) Close() {}

func signedPost(t *testing.T, client *http.Client, baseURL string, secret []byte, path string, payload any) (int, []byte) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	sig := SignDriverRequest(secret, "POST", path, ts, body)
	req, err := http.NewRequest("POST", baseURL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-UCR-Driver-Version", DriverABIVersion)
	req.Header.Set("X-UCR-Driver-Timestamp", ts)
	req.Header.Set("X-UCR-Driver-Signature", sig)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("http post %s: %v", path, err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	expectedRespSig := SignDriverResponse(secret, resp.StatusCode, sig, respBody)
	if got := resp.Header.Get("X-UCR-Driver-Signature"); got != expectedRespSig {
		t.Fatalf("response signature mismatch on %s: got %q want %q", path, got, expectedRespSig)
	}
	return resp.StatusCode, respBody
}

func TestConfigFailClosedAndRedaction(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "hmac.key")
	if err := os.WriteFile(secretFile, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Disabled by default
	if _, err := ParseConfigJSON([]byte(fmt.Sprintf(`{"enabled":false,"listen_endpoint":"http://127.0.0.1:9999","hmac_secret_file":%q}`, secretFile))); err == nil {
		t.Fatal("expected disabled config to fail closed")
	}
	// Rejects non-loopback
	if _, err := ParseConfigJSON([]byte(fmt.Sprintf(`{"enabled":true,"listen_endpoint":"http://0.0.0.0:9999","hmac_secret_file":%q}`, secretFile))); err == nil {
		t.Fatal("expected 0.0.0.0 to be rejected")
	}
	// Rejects relative unix path and ..
	if _, err := ParseConfigJSON([]byte(fmt.Sprintf(`{"enabled":true,"listen_endpoint":"unix://../wa.sock","hmac_secret_file":%q}`, secretFile))); err == nil {
		t.Fatal("expected dotdot unix path to be rejected")
	}
	// Rejects short HMAC
	shortFile := filepath.Join(dir, "short.key")
	_ = os.WriteFile(shortFile, []byte("too-short"), 0o600)
	if _, err := ParseConfigJSON([]byte(fmt.Sprintf(`{"enabled":true,"listen_endpoint":"http://127.0.0.1:9999","hmac_secret_file":%q}`, shortFile))); err == nil {
		t.Fatal("expected short HMAC to be rejected")
	}
	// Valid config with SOCKS5 proxy containing credentials -> credentials must not appear in summary
	cfg, err := ParseConfigJSON([]byte(fmt.Sprintf(`{"enabled":true,"listen_endpoint":"http://127.0.0.1:9999","hmac_secret_file":%q,"proxy_url":"socks5h://user:supersecret@127.0.0.1:1080"}`, secretFile)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	summary := cfg.RedactedSummary()
	if strings.Contains(summary, "supersecret") || strings.Contains(summary, "0123456789abcdef") {
		t.Fatalf("secret leaked in RedactedSummary: %s", summary)
	}
}

func TestUnixSocketPermissions0600(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "wa.sock")
	cfg := &Config{
		Enabled:        true,
		ProviderID:     DefaultProviderID,
		ListenKind:     "unix",
		ListenAddr:     sock,
		HMACSecret:     []byte("0123456789abcdef0123456789abcdef"),
		RequestTimeout: 5 * time.Second,
		MaxClockSkew:   5 * time.Minute,
	}
	ln, err := ListenLocal(cfg)
	if err != nil {
		t.Fatalf("ListenLocal unix: %v", err)
	}
	defer ln.Close()
	info, err := os.Stat(sock)
	if err != nil {
		t.Fatalf("stat sock: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 socket permissions, got %o", perm)
	}
}

func TestFullDriverABIV1LifecycleAndHMACGuards(t *testing.T) {
	secret := []byte("whatsapp-stage3-hmac-secret-32b!")
	cfg := &Config{
		Enabled:        true,
		ProviderID:     DefaultProviderID,
		ListenKind:     "tcp",
		ListenAddr:     "127.0.0.1:0",
		HMACSecret:     secret,
		RequestTimeout: 5 * time.Second,
		MaxClockSkew:   5 * time.Minute,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	mock := newMockBackend()
	srv := NewDriverServer(cfg, mock)
	httpSrv := &http.Server{Handler: srv}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	baseURL := "http://" + ln.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second}
	ns := "ns-1"
	scope := WireScope{TenantID: "tenant-1", NamespaceID: &ns}

	// 1. Replay / bad signature guard
	badReq, _ := http.NewRequest("POST", baseURL+"/v1/driver/manifest", bytes.NewReader([]byte("{}")))
	badReq.Header.Set("X-UCR-Driver-Version", DriverABIVersion)
	badReq.Header.Set("X-UCR-Driver-Timestamp", strconv.FormatInt(time.Now().Add(-10*time.Minute).UnixMilli(), 10))
	badReq.Header.Set("X-UCR-Driver-Signature", "deadbeef")
	badResp, err := client.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on stale timestamp, got %d", badResp.StatusCode)
	}

	// 2. Manifest
	st, body := signedPost(t, client, baseURL, secret, "/v1/driver/manifest", map[string]any{})
	if st != 200 {
		t.Fatalf("manifest status %d: %s", st, body)
	}
	var manifest WireManifest
	_ = json.Unmarshal(body, &manifest)
	if manifest.ProviderID != DefaultProviderID || len(manifest.Capabilities) < 1 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}

	// 3. QR auth flow
	st, body = signedPost(t, client, baseURL, secret, "/v1/driver/auth/start", map[string]any{
		"scope": scope, "integration_id": "wa-1", "owner_principal_id": "owner-1", "preferred_method": ChallengeQR,
	})
	if st != 200 {
		t.Fatalf("auth start status %d: %s", st, body)
	}
	var startResp WireAuthStartResp
	_ = json.Unmarshal(body, &startResp)
	if startResp.AuthState != "awaiting_qr" || startResp.ChallengePayload == nil || *startResp.ChallengePayload == "" {
		t.Fatalf("unexpected startResp: %+v", startResp)
	}

	// Pending poll
	st, body = signedPost(t, client, baseURL, secret, "/v1/driver/auth/submit", map[string]any{
		"scope": scope, "integration_id": "wa-1", "owner_principal_id": "owner-1",
		"step": ChallengeQR, "secret_input": "", "driver_session_blob_b64": startResp.DriverSessionBlobB64,
	})
	if st != 200 {
		t.Fatalf("qr pending status %d: %s", st, body)
	}
	var subResp WireAuthSubmitResp
	_ = json.Unmarshal(body, &subResp)
	if subResp.AuthState != "awaiting_qr" {
		t.Fatalf("expected awaiting_qr, got %s", subResp.AuthState)
	}

	// Confirm QR -> active
	mock.mu.Lock()
	mock.qrConfirmed = true
	mock.mu.Unlock()
	st, body = signedPost(t, client, baseURL, secret, "/v1/driver/auth/submit", map[string]any{
		"scope": scope, "integration_id": "wa-1", "owner_principal_id": "owner-1",
		"step": ChallengeQR, "secret_input": "", "driver_session_blob_b64": startResp.DriverSessionBlobB64,
	})
	if st != 200 {
		t.Fatalf("qr confirm status %d: %s", st, body)
	}
	_ = json.Unmarshal(body, &subResp)
	if subResp.AuthState != "active" || subResp.DriverSessionBlobB64 == nil || subResp.ExternalAccountIDB64 == nil {
		t.Fatalf("expected active with blob and account id: %+v", subResp)
	}

	// 4. Simulate sidecar restart: clear cache, rehydrate via session/status
	srv.clearCachedSession(scope, "wa-1")
	st, body = signedPost(t, client, baseURL, secret, "/v1/driver/session/status", map[string]any{
		"scope": scope, "integration_id": "wa-1", "owner_principal_id": "owner-1",
		"driver_session_blob_b64": subResp.DriverSessionBlobB64,
	})
	if st != 200 {
		t.Fatalf("session status %d: %s", st, body)
	}
	var statusResp WireSessionStatusResp
	_ = json.Unmarshal(body, &statusResp)
	if statusResp.AuthState != "active" {
		t.Fatalf("expected active after hydration, got %+v", statusResp)
	}

	// 5. Dialogs pagination (limit=1 -> 2 pages)
	st, body = signedPost(t, client, baseURL, secret, "/v1/driver/dialogs/list", map[string]any{
		"scope": scope, "integration_id": "wa-1", "owner_principal_id": "owner-1", "limit": 1,
	})
	if st != 200 {
		t.Fatalf("dialogs list %d: %s", st, body)
	}
	var dlgPage WireDialogPage
	_ = json.Unmarshal(body, &dlgPage)
	if len(dlgPage.Dialogs) != 1 || dlgPage.NextCursorB64 == nil {
		t.Fatalf("expected 1 dialog + cursor: %+v", dlgPage)
	}

	// 6. Poll events (limit=1 -> page 1 peer, page 2 owner-outgoing)
	st, body = signedPost(t, client, baseURL, secret, "/v1/driver/events/poll", map[string]any{
		"scope": scope, "integration_id": "wa-1", "limit": 1,
	})
	if st != 200 {
		t.Fatalf("poll page 1 %d: %s", st, body)
	}
	var evPage1 WireEventPage
	_ = json.Unmarshal(body, &evPage1)
	if len(evPage1.Events) != 1 || evPage1.NextCursorB64 == nil {
		t.Fatalf("unexpected evPage1: %+v", evPage1)
	}
	st, body = signedPost(t, client, baseURL, secret, "/v1/driver/events/poll", map[string]any{
		"scope": scope, "integration_id": "wa-1", "cursor_b64": evPage1.NextCursorB64, "limit": 10,
	})
	if st != 200 {
		t.Fatalf("poll page 2 %d: %s", st, body)
	}
	var evPage2 WireEventPage
	_ = json.Unmarshal(body, &evPage2)
	if len(evPage2.Events) != 1 || evPage2.Events[0].ExternalActorIDB64 == nil {
		t.Fatalf("unexpected evPage2: %+v", evPage2)
	}
	actorBytes, _ := b64Dec(*evPage2.Events[0].ExternalActorIDB64)
	if string(actorBytes) != OwnerOutgoingActorSentinel {
		t.Fatalf("expected owner outgoing sentinel, got %q", string(actorBytes))
	}

	// 7. Send text via actions/execute
	st, body = signedPost(t, client, baseURL, secret, "/v1/driver/actions/execute", map[string]any{
		"action_id":            "act-1",
		"scope":                scope,
		"integration_id":       "wa-1",
		"capability":           CapabilityText,
		"external_target_b64":  b64Enc([]byte("wa:jid:79001112233@s.whatsapp.net")),
		"provider_payload_b64": b64Enc([]byte("Ответ из PetrelLink")),
		"attachment_ids":       []string{},
	})
	if st != 200 {
		t.Fatalf("execute %d: %s", st, body)
	}
	var execResp WireExecuteResp
	_ = json.Unmarshal(body, &execResp)
	if execResp.ExternalMessageIDB64 == nil {
		t.Fatalf("expected external_message_id_b64: %+v", execResp)
	}
	extID, _ := b64Dec(*execResp.ExternalMessageIDB64)
	if !strings.HasPrefix(string(extID), "wa:msg:79001112233@s.whatsapp.net:") {
		t.Fatalf("unexpected external msg id: %q", string(extID))
	}

	plannedID := []byte("wa:msg:79001112233@s.whatsapp.net:3EB0AAAAAAAAAAAAAAAAAA")
	st, body = signedPost(t, client, baseURL, secret, "/v1/driver/actions/execute", map[string]any{
		"action_id":                       "act-planned",
		"scope":                           scope,
		"integration_id":                  "wa-1",
		"capability":                      CapabilityText,
		"external_target_b64":             b64Enc([]byte("wa:jid:79001112233@s.whatsapp.net")),
		"provider_payload_b64":            b64Enc([]byte("planned id send")),
		"attachment_ids":                  []string{},
		"planned_external_message_id_b64": b64Enc(plannedID),
	})
	if st != 200 {
		t.Fatalf("planned execute %d: %s", st, body)
	}
	_ = json.Unmarshal(body, &execResp)
	if execResp.ExternalMessageIDB64 == nil {
		t.Fatalf("expected planned external_message_id_b64: %+v", execResp)
	}
	plannedExtID, _ := b64Dec(*execResp.ExternalMessageIDB64)
	if string(plannedExtID) != string(plannedID) {
		t.Fatalf("driver must echo the preassigned client id, got %q", string(plannedExtID))
	}

	// 8. Revoke -> poll fails with 401
	st, _ = signedPost(t, client, baseURL, secret, "/v1/driver/session/revoke", map[string]any{
		"scope": scope, "integration_id": "wa-1", "owner_principal_id": "owner-1",
	})
	if st != 200 {
		t.Fatalf("revoke %d", st)
	}
	st, _ = signedPost(t, client, baseURL, secret, "/v1/driver/events/poll", map[string]any{
		"scope": scope, "integration_id": "wa-1", "limit": 10,
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoke, got %d", st)
	}

	// 9. Phone pairing flow after revoke
	st, body = signedPost(t, client, baseURL, secret, "/v1/driver/auth/start", map[string]any{
		"scope": scope, "integration_id": "wa-1", "owner_principal_id": "owner-1", "preferred_method": ChallengePhone,
	})
	if st != 200 {
		t.Fatalf("phone start %d: %s", st, body)
	}
	st, body = signedPost(t, client, baseURL, secret, "/v1/driver/auth/submit", map[string]any{
		"scope": scope, "integration_id": "wa-1", "owner_principal_id": "owner-1",
		"step": ChallengePhone, "secret_input": "+79001234567",
	})
	if st != 200 {
		t.Fatalf("phone submit %d: %s", st, body)
	}
	_ = json.Unmarshal(body, &subResp)
	if subResp.AuthState != "awaiting_qr" || subResp.ChallengePayload == nil || *subResp.ChallengePayload != "ABCD-1234" {
		t.Fatalf("expected pairing code ABCD-1234, got %+v", subResp)
	}
}

func TestWhatsmeowEventExtractionAndJIDCodec(t *testing.T) {
	jid, err := decodeWhatsAppConvID([]byte("wa:jid:79001112233@s.whatsapp.net"))
	if err != nil {
		t.Fatalf("decode jid: %v", err)
	}
	if got := string(encodeWhatsAppConvID(jid)); got != "wa:jid:79001112233@s.whatsapp.net" {
		t.Fatalf("unexpected encoded jid: %q", got)
	}
	if _, err := decodeWhatsAppConvID([]byte("not-a-jid")); err == nil {
		t.Fatal("expected invalid jid to fail")
	}
	got, err := parsePlannedWhatsAppMessageID(
		[]byte("wa:jid:79001112233@s.whatsapp.net"),
		[]byte("wa:msg:79001112233@s.whatsapp.net:3EB0AAAAAAAAAAAAAAAAAA"),
	)
	if err != nil || got != "3EB0AAAAAAAAAAAAAAAAAA" {
		t.Fatalf("planned id parse: %q %v", got, err)
	}
	if _, err := parsePlannedWhatsAppMessageID(
		[]byte("wa:jid:79001112233@s.whatsapp.net"),
		[]byte("wa:msg:other@s.whatsapp.net:3EB0AAAAAAAAAAAAAAAAAA"),
	); err == nil {
		t.Fatal("planned id for another chat must be rejected")
	}

	sess := &waLiveSession{
		dialogs:      make(map[string]*waDialogState),
		seenEventIDs: make(map[string]struct{}),
		inboundJobs:  make(chan waInboundJob, 8),
		workerStop:   make(chan struct{}),
	}
	defer close(sess.workerStop)
	peerJID := types.NewJID("79001112233", types.DefaultUserServer)
	sess.handleEvent(&events.Message{
		Info: types.MessageInfo{
			MessageSource: types.MessageSource{Chat: peerJID, Sender: peerJID, IsFromMe: false},
			ID:            "M1",
			PushName:      "Bob",
			Timestamp:     time.UnixMilli(1700000000500),
		},
		Message: &waE2E.Message{Conversation: proto.String("Hello from WhatsApp")},
	})
	sess.handleEvent(&events.Message{
		Info: types.MessageInfo{
			MessageSource: types.MessageSource{Chat: peerJID, Sender: peerJID, IsFromMe: true},
			ID:            "M2",
			Timestamp:     time.UnixMilli(1700000000600),
		},
		Message: &waE2E.Message{ExtendedTextMessage: &waE2E.ExtendedTextMessage{Text: proto.String("My phone reply")}},
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sess.mu.Lock()
		n := len(sess.events)
		sess.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if len(sess.events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(sess.events))
	}
	if sess.events[0].Text != "Hello from WhatsApp" || string(sess.events[1].ExternalActorID) != OwnerOutgoingActorSentinel {
		t.Fatalf("unexpected events: %+v", sess.events)
	}
	if d := sess.dialogs["79001112233@s.whatsapp.net"]; d == nil || d.Title != "Bob" {
		t.Fatalf("expected dialog Bob, got %+v", d)
	}
}

func TestCrossLanguageHMACVectorsMatchRustRuntime(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	reqSig := SignDriverRequest(secret, "POST", "/v1/driver/manifest", "1700000000000", []byte("{}"))
	if reqSig != "a9238b0192931977942619a2c90dc15b70085659c0c973e66a64be2738b6df72" {
		t.Fatalf("req HMAC mismatch: %s", reqSig)
	}
	respSig := SignDriverResponse(secret, 200, reqSig, []byte(`{"ok":true}`))
	if respSig != "b65dd5478d668a939c31a8026ee4d9788e354f43ce7af75b355742519d9fcd47" {
		t.Fatalf("resp HMAC mismatch: %s", respSig)
	}
}

func TestQRPayloadAndManifestWireFormat(t *testing.T) {
	payload, err := qrImagePayload("2@mock-whatsapp-qr-token")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(payload, "data:image/png;base64,") {
		t.Fatal("not a local PNG data URI")
	}
	raw, err := b64Dec(strings.TrimPrefix(payload, "data:image/png;base64,"))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil || img.Bounds().Dx() < 80 {
		t.Fatal("invalid QR image")
	}
	wire, err := json.Marshal(WireManifest{Capabilities: []int{1, 8}, Permissions: []int{1, 3, 4}})
	if err != nil || !bytes.Contains(wire, []byte(`"capabilities":[1,8]`)) || !bytes.Contains(wire, []byte(`"permissions":[1,3,4]`)) {
		t.Fatalf("wire manifest is not numeric array: %s", wire)
	}
}

func TestPollAbsoluteCursorAndGap(t *testing.T) {
	s := &waLiveSession{eventEpoch: "epoch-a", seenEventIDs: make(map[string]struct{})}
	for i := 0; i < maxBufferedEventsPerSession; i++ {
		s.appendEventLocked(BackendMessageEvent{ExternalEventID: []byte(strconv.Itoa(i))})
	}
	first, err := s.readBufferedEvents(nil, 100)
	if err != nil || len(first.Events) != 100 {
		t.Fatalf("first page: %v", err)
	}
	for i := maxBufferedEventsPerSession; i < maxBufferedEventsPerSession+10; i++ {
		s.appendEventLocked(BackendMessageEvent{ExternalEventID: []byte(strconv.Itoa(i))})
	}
	second, err := s.readBufferedEvents(first.NextCursor, 1)
	if err != nil || len(second.Events) != 1 || string(second.Events[0].ExternalEventID) != "100" {
		t.Fatalf("cursor drift: %v", err)
	}
	if _, err := s.readBufferedEvents(nil, 1); err == nil {
		t.Fatal("retention gap silently skipped")
	}
	if _, err := s.readBufferedEvents([]byte(`{"epoch":"other","next_index":100}`), 1); err == nil {
		t.Fatal("restart gap silently skipped")
	}
	if len(s.seenEventIDs) != maxBufferedEventsPerSession {
		t.Fatal("dedupe is unbounded")
	}
}

func TestProviderReferenceBindsMutableStore(t *testing.T) {
	b, err := NewWhatsmeowBackend(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	path := b.dbPathFor("pending", "test")
	if err := os.WriteFile(path, []byte("provider-state"), 0o600); err != nil {
		t.Fatal(err)
	}
	sess := &waLiveSession{dbPath: path}
	blob := []byte("bootstrap")
	if err := b.persistRef("integration", sess, blob); err != nil {
		t.Fatal(err)
	}
	if got, err := b.loadRef("integration", blob); err != nil || got != path {
		t.Fatalf("restore reference: %v", err)
	}
	if _, err := b.loadRef("integration", []byte("different")); err == nil {
		t.Fatal("foreign bootstrap accepted")
	}
	if _, err := b.loadRef("other", blob); err == nil {
		t.Fatal("foreign integration accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(path + ".enc")
	if _, err := b.loadRef("integration", blob); err == nil {
		t.Fatal("missing state accepted")
	}
}

func TestHMACSecretMatchesRuntimeLiteralBytes(t *testing.T) {
	hexText := strings.Repeat("0123456789abcdef", 4)
	if got := normalizeHMACSecret([]byte(" \t" + hexText + "\r\n")); string(got) != hexText {
		t.Fatal("hex text must remain literal and surrounding whitespace must be removed")
	}
	raw := bytes.Repeat([]byte{0xff}, 32)
	if !bytes.Equal(normalizeHMACSecret(raw), raw) {
		t.Fatal("binary key must be preserved")
	}
	if len(normalizeHMACSecret(bytes.Repeat([]byte{' '}, 64))) >= MinHMACSecretBytes {
		t.Fatal("whitespace-only key must fail length validation")
	}
}

func TestWhatsAppStateEncryptionAndDurableQueueAcrossRestart(t *testing.T) {
	stateDir := t.TempDir()
	key := DeriveStateKeyFromHMAC([]byte("0123456789abcdef0123456789abcdef"))
	wrongKey := DeriveStateKeyFromHMAC([]byte("fedcba9876543210fedcba9876543210"))

	b1, err := NewWhatsmeowBackendWithKey(stateDir, "", key)
	if err != nil {
		t.Fatalf("NewWhatsmeowBackendWithKey: %v", err)
	}
	sessionKey := "tenant-a:wa-durable"
	ctx := context.Background()
	sess, err := b1.openLiveSession(ctx, "pending", "pending-durable", nil)
	if err != nil {
		t.Fatalf("openLiveSession: %v", err)
	}
	if entries, readErr := os.ReadDir(stateDir); readErr != nil {
		t.Fatalf("ReadDir during operation: %v", readErr)
	} else {
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".sqlite3") {
				t.Fatalf("plaintext sqlite present during normal operation: %s", entry.Name())
			}
		}
	}
	blob, err := sess.snapshotBlobLocked()
	if err != nil {
		t.Fatalf("snapshotBlobLocked: %v", err)
	}
	if err := b1.persistRef(sessionKey, sess, blob); err != nil {
		t.Fatalf("persistRef: %v", err)
	}
	// Enqueue two inbound events and one dialog before restart.
	sess.mu.Lock()
	sess.recordDialogLocked(types.NewJID("79990001122", types.DefaultUserServer), "Alice WA", 1700000000100)
	sess.appendEventLocked(BackendMessageEvent{
		ExternalEventID:        []byte("wa:msg:alice:1"),
		ExternalConversationID: []byte("wa:jid:79990001122@s.whatsapp.net"),
		ExternalActorID:        []byte("wa:jid:79990001122@s.whatsapp.net"),
		Text:                   "secret-before-restart-1",
		OccurredAtUnixMs:       1700000000100,
	})
	sess.appendEventLocked(BackendMessageEvent{
		ExternalEventID:        []byte("wa:msg:alice:2"),
		ExternalConversationID: []byte("wa:jid:79990001122@s.whatsapp.net"),
		ExternalActorID:        []byte("wa:jid:79990001122@s.whatsapp.net"),
		Text:                   "secret-before-restart-2",
		OccurredAtUnixMs:       1700000000200,
	})
	sess.mu.Unlock()

	// Poll only the first event before restart.
	page1, err := sess.readBufferedEvents(nil, 1)
	if err != nil {
		t.Fatalf("readBufferedEvents(1): %v", err)
	}
	if len(page1.Events) != 1 || page1.Events[0].Text != "secret-before-restart-1" {
		t.Fatalf("unexpected page1: %+v", page1.Events)
	}

	b1.mu.Lock()
	b1.sessions[sessionKey] = sess
	b1.mu.Unlock()
	b1.Close()

	// Verify NO plaintext SQLite or secret message text remains on disk after shutdown.
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasSuffix(name, ".sqlite3") {
			t.Fatalf("plaintext sqlite file left on disk after shutdown: %s", name)
		}
		raw, err := os.ReadFile(filepath.Join(stateDir, name))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		if bytes.Contains(raw, []byte("secret-before-restart")) || bytes.Contains(raw, []byte("SQLite format 3")) {
			t.Fatalf("plaintext state leaked into %s", name)
		}
	}

	// Wrong state key must fail closed.
	bWrong, err := NewWhatsmeowBackendWithKey(stateDir, "", wrongKey)
	if err != nil {
		t.Fatalf("NewWhatsmeowBackendWithKey wrong: %v", err)
	}
	defer bWrong.Close()
	if _, err := bWrong.loadRef(sessionKey, blob); err == nil {
		t.Fatalf("expected wrong key to fail closed on loadRef")
	}

	// Restart with correct key: durable queue restores epoch, dialogs, and second event!
	b2, err := NewWhatsmeowBackendWithKey(stateDir, "", key)
	if err != nil {
		t.Fatalf("NewWhatsmeowBackendWithKey restart: %v", err)
	}
	defer b2.Close()
	restoredPath, err := b2.loadRef(sessionKey, blob)
	if err != nil {
		t.Fatalf("loadRef after restart: %v", err)
	}
	sess2, err := b2.openLiveSessionAt(ctx, restoredPath, sessionKey)
	if err != nil {
		t.Fatalf("openLiveSessionAt after restart: %v", err)
	}
	defer sess2.shutdown()

	page2, err := sess2.readBufferedEvents(page1.NextCursor, 10)
	if err != nil {
		t.Fatalf("readBufferedEvents after restart with pre-restart cursor failed: %v", err)
	}
	if len(page2.Events) != 1 || page2.Events[0].Text != "secret-before-restart-2" {
		t.Fatalf("expected durable second event after restart, got: %+v", page2.Events)
	}
	sess2.mu.Lock()
	if len(sess2.dialogs) != 1 {
		t.Fatalf("expected durable dialog restored after restart, got %d", len(sess2.dialogs))
	}
	sess2.mu.Unlock()
}

type fakeWADownloader struct {
	delay time.Duration
	data  []byte
	err   error
	calls chan struct{}
}

func (f *fakeWADownloader) DownloadAny(ctx context.Context, _ *waE2E.Message) ([]byte, error) {
	if f.calls != nil {
		select {
		case f.calls <- struct{}{}:
		default:
		}
	}
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.err != nil {
		return nil, f.err
	}
	return append([]byte(nil), f.data...), nil
}

func TestWhatsAppInboundMediaDownloadIsBoundedAndNonBlocking(t *testing.T) {
	meta := extractWhatsAppMediaMeta(&waE2E.Message{
		ImageMessage: &waE2E.ImageMessage{
			Mimetype:   proto.String("image/jpeg"),
			Caption:    proto.String("see photo"),
			FileLength: proto.Uint64(12),
		},
	})
	if meta == nil || meta.Caption != "see photo" || meta.MediaType != "image/jpeg" {
		t.Fatalf("unexpected media meta: %+v", meta)
	}
	if extractWhatsAppText(&waE2E.Message{
		ImageMessage: &waE2E.ImageMessage{Caption: proto.String("see photo")},
	}) != "see photo" {
		t.Fatal("caption must travel as message text")
	}

	oversize := extractWhatsAppMediaMeta(&waE2E.Message{
		DocumentMessage: &waE2E.DocumentMessage{
			FileLength: proto.Uint64(maxBridgeAttachmentBytes + 1),
			FileName:   proto.String("huge.bin"),
		},
	})
	if att := downloadWhatsAppMediaBounded(context.Background(), &fakeWADownloader{data: []byte("nope")}, &waE2E.Message{}, oversize); att != nil {
		t.Fatal("oversize media must not be downloaded")
	}

	ok := downloadWhatsAppMediaBounded(context.Background(), &fakeWADownloader{data: []byte("jpeg-bytes")}, &waE2E.Message{
		ImageMessage: &waE2E.ImageMessage{Mimetype: proto.String("image/jpeg")},
	}, meta)
	if ok == nil || string(ok.Data) != "jpeg-bytes" {
		t.Fatalf("expected downloaded bytes, got %+v", ok)
	}

	started := time.Now()
	calls := make(chan struct{}, 1)
	sess := &waLiveSession{
		dialogs:      make(map[string]*waDialogState),
		seenEventIDs: make(map[string]struct{}),
		inboundJobs:  make(chan waInboundJob, 8),
		workerStop:   make(chan struct{}),
		downloader:   &fakeWADownloader{delay: 400 * time.Millisecond, data: []byte("img"), calls: calls},
	}
	defer close(sess.workerStop)
	peerJID := types.NewJID("79001112233", types.DefaultUserServer)
	sess.handleEvent(&events.Message{
		Info: types.MessageInfo{
			MessageSource: types.MessageSource{Chat: peerJID, Sender: peerJID},
			ID:            "IMG1",
			Timestamp:     time.UnixMilli(1700000000700),
		},
		Message: &waE2E.Message{
			ImageMessage: &waE2E.ImageMessage{
				Mimetype:   proto.String("image/jpeg"),
				Caption:    proto.String("photo caption"),
				FileLength: proto.Uint64(3),
			},
		},
	})
	if time.Since(started) > 150*time.Millisecond {
		t.Fatal("inbound media handling blocked the websocket event path")
	}
	select {
	case <-calls:
	case <-time.After(2 * time.Second):
		t.Fatal("download worker did not start")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sess.mu.Lock()
		n := len(sess.events)
		sess.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if len(sess.events) != 1 {
		t.Fatalf("expected media event, got %d", len(sess.events))
	}
	if sess.events[0].Text != "photo caption" || len(sess.events[0].Attachments) != 1 || string(sess.events[0].Attachments[0].Data) != "img" {
		t.Fatalf("unexpected media event: %+v", sess.events[0])
	}
}

func TestWhatsAppMemorySQLiteRoundTrip(t *testing.T) {
	db, err := sql.Open("sqlite", memorySQLiteDSN("roundtrip-test"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE t(v TEXT); INSERT INTO t(v) VALUES('secret-session')`); err != nil {
		t.Fatal(err)
	}
	raw, err := serializeSQLiteDB(db)
	if err != nil {
		t.Fatal(err)
	}
	db2, err := sql.Open("sqlite", memorySQLiteDSN("roundtrip-test-2"))
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	db2.SetMaxOpenConns(1)
	if err := deserializeSQLiteDB(db2, raw); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := db2.QueryRow(`SELECT v FROM t`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "secret-session" {
		t.Fatalf("got %q", got)
	}
}
