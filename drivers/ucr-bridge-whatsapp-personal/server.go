package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/boombuler/barcode/qr"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
)

type driverResponseWriter struct {
	http.ResponseWriter
	requestSignature string
}

type DriverServer struct {
	cfg     *Config
	backend WhatsAppBackend

	mu           sync.Mutex
	sessionCache map[string][]byte // scope\x00integration_id -> hydrated session blob
}

func NewDriverServer(cfg *Config, backend WhatsAppBackend) *DriverServer {
	return &DriverServer{
		cfg:          cfg,
		backend:      backend,
		sessionCache: make(map[string][]byte),
	}
}

func pendingKey(scope WireScope, integrationID, ownerPrincipalID string) string {
	return scope.Key() + "\x00" + integrationID + "\x00" + ownerPrincipalID
}

func sessionCacheKey(scope WireScope, integrationID string) string {
	return scope.Key() + "\x00" + integrationID
}

func (s *DriverServer) cacheSession(scope WireScope, integrationID string, blob []byte) {
	if len(blob) == 0 {
		return
	}
	cp := make([]byte, len(blob))
	copy(cp, blob)
	s.mu.Lock()
	s.sessionCache[sessionCacheKey(scope, integrationID)] = cp
	s.mu.Unlock()
}

func (s *DriverServer) getCachedSession(scope WireScope, integrationID string) []byte {
	s.mu.Lock()
	blob := s.sessionCache[sessionCacheKey(scope, integrationID)]
	s.mu.Unlock()
	return blob
}

func (s *DriverServer) clearCachedSession(scope WireScope, integrationID string) {
	s.mu.Lock()
	delete(s.sessionCache, sessionCacheKey(scope, integrationID))
	s.mu.Unlock()
}

func (s *DriverServer) resolveSessionBlob(scope WireScope, integrationID string, blobB64 *string) ([]byte, error) {
	if blobB64 != nil && *blobB64 != "" {
		blob, err := b64Dec(*blobB64)
		if err != nil {
			return nil, err
		}
		s.cacheSession(scope, integrationID, blob)
		return blob, nil
	}
	if cached := s.getCachedSession(scope, integrationID); len(cached) > 0 {
		return cached, nil
	}
	return nil, errors.New("session not hydrated")
}

func (s *DriverServer) writeSignedJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		status = http.StatusInternalServerError
		body = []byte(`{"error":"marshal_failed"}`)
	}
	sig := SignDriverResponse(s.cfg.HMACSecret, status, w.(*driverResponseWriter).requestSignature, body)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-UCR-Driver-Version", DriverABIVersion)
	w.Header().Set("X-UCR-Driver-Signature", sig)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *DriverServer) writeBackendErr(w http.ResponseWriter, err error) {
	var be *BackendError
	if errors.As(err, &be) {
		s.writeSignedJSON(w, be.HTTPStatus(), map[string]string{"error": be.Detail})
		return
	}
	s.writeSignedJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_error"})
}

func (s *DriverServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w = &driverResponseWriter{ResponseWriter: w, requestSignature: strings.TrimSpace(r.Header.Get("X-UCR-Driver-Signature"))}
	if r.Method != http.MethodPost {
		s.writeSignedJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxRPCBodyBytes+1))
	if err != nil || len(body) > MaxRPCBodyBytes {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "body_too_large"})
		return
	}
	if err := VerifyDriverRequest(
		s.cfg.HMACSecret,
		r.Header.Get("X-UCR-Driver-Version"),
		r.Method,
		r.URL.Path,
		r.Header.Get("X-UCR-Driver-Timestamp"),
		r.Header.Get("X-UCR-Driver-Signature"),
		body,
		s.cfg.MaxClockSkew,
	); err != nil {
		s.writeSignedJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.RequestTimeout)
	defer cancel()

	switch r.URL.Path {
	case "/v1/driver/manifest":
		s.handleManifest(w)
	case "/v1/driver/auth/start":
		s.handleAuthStart(ctx, w, body)
	case "/v1/driver/auth/submit":
		s.handleAuthSubmit(ctx, w, body)
	case "/v1/driver/session/status":
		s.handleSessionStatus(ctx, w, body)
	case "/v1/driver/session/revoke":
		s.handleSessionRevoke(ctx, w, body)
	case "/v1/driver/dialogs/list":
		s.handleDialogsList(ctx, w, body)
	case "/v1/driver/history/backfill":
		s.handleHistoryBackfill(ctx, w, body)
	case "/v1/driver/events/poll":
		s.handleEventsPoll(ctx, w, body)
	case "/v1/driver/actions/execute":
		s.handleActionsExecute(ctx, w, body)
	default:
		s.writeSignedJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_route"})
	}
}

func (s *DriverServer) handleManifest(w http.ResponseWriter) {
	s.writeSignedJSON(w, http.StatusOK, WireManifest{
		ProviderID:   s.cfg.ProviderID,
		SDKMin:       [2]uint32{1, 0},
		SDKMax:       [2]uint32{1, 0},
		ProtocolMin:  [2]uint32{1, 0},
		ProtocolMax:  [2]uint32{1, 0},
		Capabilities: []int{CapabilityText, CapabilityFiles, CapabilityGroup},
		Permissions:  []int{PermMessageBody, PermAttachmentRefs, PermExternalIDs, PermInboundEvents},
		Extensions:   []WireExtension{},
	})
}

// Produce an actual scannable QR locally, with the required four-module quiet zone.
// Never transmit pairing credentials to an external QR service.
func qrImagePayload(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	code, err := qr.Encode(raw, qr.M, qr.Auto)
	if err != nil {
		return "", err
	}
	const scale = 4
	const quiet = 4
	size := (code.Bounds().Dx() + 2*quiet) * scale
	img := image.NewGray(image.Rect(0, 0, size, size))
	draw.Draw(img, img.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	for y := 0; y < code.Bounds().Dy(); y++ {
		for x := 0; x < code.Bounds().Dx(); x++ {
			if color.GrayModel.Convert(code.At(x, y)).(color.Gray).Y < 128 {
				px, py := (x+quiet)*scale, (y+quiet)*scale
				draw.Draw(img, image.Rect(px, py, px+scale, py+scale), image.NewUniform(color.Black), image.Point{}, draw.Src)
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return "", err
	}
	return "data:image/png;base64," + b64Enc(buf.Bytes()), nil
}

func (s *DriverServer) handleAuthStart(ctx context.Context, w http.ResponseWriter, body []byte) {
	var req WireAuthStartReq
	if err := json.Unmarshal(body, &req); err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	// Phone pairing code flow if explicitly requested with ChallengePhone (1).
	if req.PreferredMethod != nil && *req.PreferredMethod == ChallengePhone {
		hint := "Введите номер телефона (в международном формате) для получения кода привязки WhatsApp Linked Devices"
		s.writeSignedJSON(w, http.StatusOK, WireAuthStartResp{
			AuthState:        "awaiting_phone",
			ChallengeKind:    ChallengePhone,
			ChallengePayload: &hint,
		})
		return
	}
	// Default: QR Linked Devices login.
	key := pendingKey(req.Scope, req.IntegrationID, req.OwnerPrincipalID)
	res, err := s.backend.StartQRLogin(ctx, key)
	if err != nil {
		s.writeBackendErr(w, err)
		return
	}
	qr, err := qrImagePayload(res.QRCode)
	if err != nil {
		s.writeSignedJSON(w, http.StatusBadGateway, map[string]string{"error": "qr_generation_failed"})
		return
	}
	var blobB64 *string
	if len(res.SessionBlob) > 0 {
		b := b64Enc(res.SessionBlob)
		blobB64 = &b
	}
	s.writeSignedJSON(w, http.StatusOK, WireAuthStartResp{
		AuthState:            "awaiting_qr",
		ChallengeKind:        ChallengeQR,
		ChallengePayload:     &qr,
		DriverSessionBlobB64: blobB64,
	})
}

func (s *DriverServer) handleAuthSubmit(ctx context.Context, w http.ResponseWriter, body []byte) {
	var req WireAuthSubmitReq
	if err := json.Unmarshal(body, &req); err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	key := pendingKey(req.Scope, req.IntegrationID, req.OwnerPrincipalID)
	var blob []byte
	if req.DriverSessionBlobB64 != nil && *req.DriverSessionBlobB64 != "" {
		var err error
		blob, err = b64Dec(*req.DriverSessionBlobB64)
		if err != nil {
			s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_session_blob"})
			return
		}
	}

	switch req.Step {
	case ChallengePhone:
		res, err := s.backend.StartPhonePairing(ctx, key, req.SecretInput)
		if err != nil {
			s.writeBackendErr(w, err)
			return
		}
		code := res.PairingCode
		var outBlob *string
		if len(res.SessionBlob) > 0 {
			b := b64Enc(res.SessionBlob)
			outBlob = &b
		}
		// After obtaining the 8-char WhatsApp pairing code, user confirms on phone and checks status via QR/link check.
		s.writeSignedJSON(w, http.StatusOK, WireAuthSubmitResp{
			AuthState:            "awaiting_qr",
			NextChallenge:        ChallengeQR,
			ChallengePayload:     &code,
			DriverSessionBlobB64: outBlob,
		})
	case ChallengeQR:
		outcome, err := s.backend.PollQRLogin(ctx, key, sessionCacheKey(req.Scope, req.IntegrationID), blob)
		if err != nil {
			s.writeBackendErr(w, err)
			return
		}
		if outcome.Authorized != nil {
			s.cacheSession(req.Scope, req.IntegrationID, outcome.Authorized.SessionBlob)
			outBlob := b64Enc(outcome.Authorized.SessionBlob)
			acctB64 := b64Enc(outcome.Authorized.ExternalAccountID)
			s.writeSignedJSON(w, http.StatusOK, WireAuthSubmitResp{
				AuthState:            "active",
				NextChallenge:        ChallengeNone,
				DriverSessionBlobB64: &outBlob,
				ExternalAccountIDB64: &acctB64,
			})
			return
		}
		pending := outcome.PendingCode
		if !outcome.PairingCode {
			pending, err = qrImagePayload(pending)
			if err != nil {
				s.writeSignedJSON(w, http.StatusBadGateway, map[string]string{"error": "qr_generation_failed"})
				return
			}
		}
		s.writeSignedJSON(w, http.StatusOK, WireAuthSubmitResp{
			AuthState:            "awaiting_qr",
			NextChallenge:        ChallengeQR,
			ChallengePayload:     &pending,
			DriverSessionBlobB64: req.DriverSessionBlobB64,
		})
	default:
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_auth_step"})
	}
}

func (s *DriverServer) handleSessionStatus(ctx context.Context, w http.ResponseWriter, body []byte) {
	var req WireSessionReq
	if err := json.Unmarshal(body, &req); err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	blob, err := s.resolveSessionBlob(req.Scope, req.IntegrationID, req.DriverSessionBlobB64)
	if err != nil {
		detail := "session_not_linked"
		s.writeSignedJSON(w, http.StatusOK, WireSessionStatusResp{
			AuthState: "unlinked",
			Detail:    &detail,
		})
		return
	}
	st, err := s.backend.SessionStatus(ctx, sessionCacheKey(req.Scope, req.IntegrationID), blob)
	if err != nil {
		s.writeBackendErr(w, err)
		return
	}
	authState := "reauth_required"
	if st.Authorized {
		authState = "active"
	}
	var acct *string
	if len(st.ExternalAccountID) > 0 {
		a := b64Enc(st.ExternalAccountID)
		acct = &a
	}
	var detail *string
	if st.Detail != "" {
		d := st.Detail
		detail = &d
	}
	s.writeSignedJSON(w, http.StatusOK, WireSessionStatusResp{
		AuthState:            authState,
		ExternalAccountIDB64: acct,
		Detail:               detail,
	})
}

func (s *DriverServer) handleSessionRevoke(ctx context.Context, w http.ResponseWriter, body []byte) {
	var req WireSessionReq
	if err := json.Unmarshal(body, &req); err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	var blob []byte
	if req.DriverSessionBlobB64 != nil && *req.DriverSessionBlobB64 != "" {
		var err error
		blob, err = b64Dec(*req.DriverSessionBlobB64)
		if err != nil {
			s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_session_blob"})
			return
		}
	}
	pKey := pendingKey(req.Scope, req.IntegrationID, req.OwnerPrincipalID)
	sKey := sessionCacheKey(req.Scope, req.IntegrationID)
	if len(blob) == 0 {
		blob = s.getCachedSession(req.Scope, req.IntegrationID)
	}
	if err := s.backend.SessionRevoke(ctx, pKey, sKey, blob); err != nil {
		s.writeBackendErr(w, err)
		return
	}
	s.clearCachedSession(req.Scope, req.IntegrationID)
	s.writeSignedJSON(w, http.StatusOK, WireOkResp{Revoked: true})
}

func (s *DriverServer) handleDialogsList(ctx context.Context, w http.ResponseWriter, body []byte) {
	var req WireDialogsListReq
	if err := json.Unmarshal(body, &req); err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	blob, err := s.resolveSessionBlob(req.Scope, req.IntegrationID, req.DriverSessionBlobB64)
	if err != nil {
		s.writeSignedJSON(w, http.StatusUnauthorized, map[string]string{"error": "session_not_hydrated"})
		return
	}
	var cursor []byte
	if req.CursorB64 != nil && *req.CursorB64 != "" {
		cursor, err = b64Dec(*req.CursorB64)
		if err != nil {
			s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_cursor"})
			return
		}
	}
	page, err := s.backend.ListDialogs(ctx, sessionCacheKey(req.Scope, req.IntegrationID), blob, cursor, req.Limit)
	if err != nil {
		s.writeBackendErr(w, err)
		return
	}
	dialogs := make([]WireDialogSummary, 0, len(page.Dialogs))
	for _, d := range page.Dialogs {
		var title *string
		if d.Title != "" {
			t := d.Title
			title = &t
		}
		dialogs = append(dialogs, WireDialogSummary{
			ExternalConversationIDB64: b64Enc(d.ExternalConversationID),
			Title:                     title,
			IsGroup:                   d.IsGroup,
			LastActivityUnixMs:        d.LastActivityUnixMs,
		})
	}
	var next *string
	if len(page.NextCursor) > 0 {
		n := b64Enc(page.NextCursor)
		next = &n
	}
	s.writeSignedJSON(w, http.StatusOK, WireDialogPage{
		Dialogs:       dialogs,
		NextCursorB64: next,
	})
}

func (s *DriverServer) handleHistoryBackfill(ctx context.Context, w http.ResponseWriter, body []byte) {
	var req WireBackfillReq
	if err := json.Unmarshal(body, &req); err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	blob, err := s.resolveSessionBlob(req.Scope, req.IntegrationID, req.DriverSessionBlobB64)
	if err != nil {
		s.writeSignedJSON(w, http.StatusUnauthorized, map[string]string{"error": "session_not_hydrated"})
		return
	}
	convID, err := b64Dec(req.ExternalConversationIDB64)
	if err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_conversation_id"})
		return
	}
	var cursor []byte
	if req.CursorB64 != nil && *req.CursorB64 != "" {
		cursor, err = b64Dec(*req.CursorB64)
		if err != nil {
			s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_cursor"})
			return
		}
	}
	page, err := s.backend.HistoryBackfill(ctx, sessionCacheKey(req.Scope, req.IntegrationID), blob, convID, cursor, req.Limit)
	if err != nil {
		s.writeBackendErr(w, err)
		return
	}
	s.writeEventPage(w, req.Scope, req.IntegrationID, page)
}

func (s *DriverServer) handleEventsPoll(ctx context.Context, w http.ResponseWriter, body []byte) {
	var req WirePollReq
	if err := json.Unmarshal(body, &req); err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	blob := s.getCachedSession(req.Scope, req.IntegrationID)
	if len(blob) == 0 {
		s.writeSignedJSON(w, http.StatusUnauthorized, map[string]string{"error": "session_not_hydrated"})
		return
	}
	var cursor []byte
	if req.CursorB64 != nil && *req.CursorB64 != "" {
		var err error
		cursor, err = b64Dec(*req.CursorB64)
		if err != nil {
			s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_cursor"})
			return
		}
	}
	page, err := s.backend.PollEvents(ctx, sessionCacheKey(req.Scope, req.IntegrationID), blob, cursor, req.Limit)
	if err != nil {
		s.writeBackendErr(w, err)
		return
	}
	s.writeEventPage(w, req.Scope, req.IntegrationID, page)
}

func (s *DriverServer) writeEventPage(w http.ResponseWriter, scope WireScope, integrationID string, page *BackendEventPage) {
	events := make([]WireInboundEvent, 0, len(page.Events))
	for _, ev := range page.Events {
		var actor *string
		if len(ev.ExternalActorID) > 0 {
			a := b64Enc(ev.ExternalActorID)
			actor = &a
		}
		events = append(events, WireInboundEvent{
			Scope:                     scope,
			IntegrationID:             integrationID,
			ExternalEventIDB64:        b64Enc(ev.ExternalEventID),
			ExternalConversationIDB64: b64Enc(ev.ExternalConversationID),
			ExternalActorIDB64:        actor,
			Capability:                wireEventCapability(ev),
			PayloadB64:                b64Enc([]byte(ev.Text)),
			OccurredAtUnixMs:          ev.OccurredAtUnixMs,
			Attachments:               encodeWireAttachments(ev.Attachments),
		})
	}
	var next *string
	if len(page.NextCursor) > 0 {
		n := b64Enc(page.NextCursor)
		next = &n
	}
	s.writeSignedJSON(w, http.StatusOK, WireEventPage{
		Events:        events,
		NextCursorB64: next,
	})
}

func (s *DriverServer) handleActionsExecute(ctx context.Context, w http.ResponseWriter, body []byte) {
	var req WireExecuteReq
	if err := json.Unmarshal(body, &req); err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	if req.Capability != CapabilityText && req.Capability != CapabilityFiles {
		s.writeSignedJSON(w, http.StatusOK, WireExecuteResp{
			Degradation: &WireDegradation{
				Requested: req.Capability,
				Reason:    "unsupported_capability",
			},
		})
		return
	}
	blob := s.getCachedSession(req.Scope, req.IntegrationID)
	if len(blob) == 0 {
		s.writeSignedJSON(w, http.StatusUnauthorized, map[string]string{"error": "session_not_hydrated"})
		return
	}
	target, err := b64Dec(req.ExternalTargetB64)
	if err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_target"})
		return
	}
	payloadBytes, err := b64Dec(req.ProviderPayloadB64)
	if err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_payload"})
		return
	}
	text := strings.TrimSpace(string(payloadBytes))
	if text == "" && len(req.Attachments) == 0 {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "empty_text"})
		return
	}
	var plannedExternalID []byte
	if req.PlannedExternalMessageIDB64 != nil && *req.PlannedExternalMessageIDB64 != "" {
		plannedExternalID, err = b64Dec(*req.PlannedExternalMessageIDB64)
		if err != nil {
			s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_planned_external_message_id"})
			return
		}
	}
	plannedMessageID, err := parsePlannedWhatsAppMessageID(target, plannedExternalID)
	if err != nil {
		s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_planned_external_message_id"})
		return
	}
	var msgID []byte
	if len(req.Attachments) > 0 {
		sender, ok := s.backend.(WhatsAppAttachmentSender)
		if !ok {
			s.writeSignedJSON(w, http.StatusOK, WireExecuteResp{
				Degradation: &WireDegradation{
					Requested: req.Capability,
					Reason:    "unsupported_capability",
				},
			})
			return
		}
		decoded := make([]BackendAttachment, 0, len(req.Attachments))
		for _, a := range req.Attachments {
			raw, decErr := b64Dec(a.DataB64)
			if decErr != nil || len(raw) > 1048576 {
				s.writeSignedJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_attachment"})
				return
			}
			mt, fn := "", ""
			if a.MediaType != nil {
				mt = *a.MediaType
			}
			if a.FileName != nil {
				fn = *a.FileName
			}
			decoded = append(decoded, BackendAttachment{MediaType: mt, FileName: fn, Data: raw})
		}
		msgID, err = sender.SendWithAttachments(ctx, sessionCacheKey(req.Scope, req.IntegrationID), blob, target, string(payloadBytes), decoded, plannedMessageID)
	} else {
		msgID, err = s.backend.SendText(ctx, sessionCacheKey(req.Scope, req.IntegrationID), blob, target, string(payloadBytes), plannedMessageID)
	}
	if err != nil {
		s.writeBackendErr(w, err)
		return
	}
	idB64 := b64Enc(msgID)
	s.writeSignedJSON(w, http.StatusOK, WireExecuteResp{
		ExternalMessageIDB64: &idB64,
	})
}

func ListenLocal(cfg *Config) (net.Listener, error) {
	if cfg.ListenKind == "unix" {
		if _, err := os.Lstat(cfg.ListenAddr); err == nil {
			return nil, errors.New("unix socket path already exists; refuse to replace it")
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		ln, err := net.Listen("unix", cfg.ListenAddr)
		if err != nil {
			return nil, fmt.Errorf("listen unix %s: %w", cfg.ListenAddr, err)
		}
		if err := os.Chmod(cfg.ListenAddr, 0o600); err != nil {
			_ = ln.Close()
			_ = os.Remove(cfg.ListenAddr)
			return nil, fmt.Errorf("chmod unix socket 0600: %w", err)
		}
		return ln, nil
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen tcp %s: %w", cfg.ListenAddr, err)
	}
	return ln, nil
}

func wireEventCapability(ev BackendMessageEvent) uint8 {
	if len(ev.Attachments) > 0 {
		return CapabilityFiles
	}
	return CapabilityText
}

func encodeWireAttachments(list []BackendAttachment) []WireAttachment {
	if len(list) == 0 {
		return nil
	}
	out := make([]WireAttachment, 0, len(list))
	for _, a := range list {
		var mt, fn *string
		if a.MediaType != "" {
			v := a.MediaType
			mt = &v
		}
		if a.FileName != "" {
			v := a.FileName
			fn = &v
		}
		out = append(out, WireAttachment{
			MediaType: mt,
			FileName:  fn,
			DataB64:   b64Enc(a.Data),
		})
	}
	return out
}
