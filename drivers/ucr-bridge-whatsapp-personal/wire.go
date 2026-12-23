package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	DriverABIVersion   = "1"
	MaxRPCBodyBytes    = 2 * 1024 * 1024
	CapabilityText     = 1
	CapabilityFiles    = 5
	CapabilityGroup    = 8
	PermMessageBody    = 1
	PermAttachmentRefs = 2
	PermExternalIDs    = 3
	PermInboundEvents  = 4

	ChallengeNone      = uint8(0)
	ChallengePhone     = uint8(1)
	ChallengeQR        = uint8(2)
	ChallengeOTP       = uint8(3)
	ChallengeTwoFactor = uint8(4)

	OwnerOutgoingActorSentinel = "ucr:personal-owner-outgoing"
)

func SignDriverRequest(secret []byte, method, path, timestampMs string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("UCR-BRIDGE-DRIVER-V1\n"))
	mac.Write([]byte(method))
	mac.Write([]byte("\n"))
	mac.Write([]byte(path))
	mac.Write([]byte("\n"))
	mac.Write([]byte(timestampMs))
	mac.Write([]byte("\n"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyDriverRequest(secret []byte, abiVersion, method, path, timestampMs, sigHex string, body []byte, maxSkew time.Duration) error {
	if abiVersion != DriverABIVersion {
		return errors.New("unsupported driver ABI version")
	}
	if strings.TrimSpace(timestampMs) == "" {
		return errors.New("missing driver timestamp")
	}
	tsMs, err := strconv.ParseInt(strings.TrimSpace(timestampMs), 10, 64)
	if err != nil {
		return errors.New("invalid driver timestamp")
	}
	nowMs := time.Now().UnixMilli()
	if tsMs < nowMs-maxSkew.Milliseconds() || tsMs > nowMs+maxSkew.Milliseconds() {
		return errors.New("driver request timestamp outside allowed replay window")
	}
	expected := SignDriverRequest(secret, method, path, strings.TrimSpace(timestampMs), body)
	if !hmac.Equal([]byte(expected), []byte(strings.TrimSpace(sigHex))) {
		return errors.New("driver request signature mismatch")
	}
	return nil
}

func SignDriverResponse(secret []byte, status int, requestSignature string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("UCR-BRIDGE-DRIVER-RESP-V1\n"))
	mac.Write([]byte(requestSignature))
	mac.Write([]byte("\n"))
	mac.Write([]byte(strconv.Itoa(status)))
	mac.Write([]byte("\n"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func b64Enc(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func b64Dec(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid base64: %w", err)
	}
	return b, nil
}

type WireScope struct {
	TenantID    string  `json:"tenant_id"`
	NamespaceID *string `json:"namespace_id"`
}

func (s WireScope) Key() string {
	ns := ""
	if s.NamespaceID != nil {
		ns = *s.NamespaceID
	}
	return s.TenantID + "\x00" + ns
}

type WireExtension struct {
	Name       string `json:"name"`
	Critical   bool   `json:"critical"`
	PayloadB64 string `json:"payload_b64"`
}

type WireManifest struct {
	ProviderID   string          `json:"provider_id"`
	SDKMin       [2]uint32       `json:"sdk_min"`
	SDKMax       [2]uint32       `json:"sdk_max"`
	ProtocolMin  [2]uint32       `json:"protocol_min"`
	ProtocolMax  [2]uint32       `json:"protocol_max"`
	Capabilities []int           `json:"capabilities"`
	Permissions  []int           `json:"permissions"`
	Extensions   []WireExtension `json:"extensions"`
}

type WireAuthStartReq struct {
	Scope            WireScope `json:"scope"`
	IntegrationID    string    `json:"integration_id"`
	OwnerPrincipalID string    `json:"owner_principal_id"`
	PreferredMethod  *uint8    `json:"preferred_method"`
}

type WireAuthStartResp struct {
	AuthState            string  `json:"auth_state"`
	ChallengeKind        uint8   `json:"challenge_kind"`
	ChallengePayload     *string `json:"challenge_payload"`
	DriverSessionBlobB64 *string `json:"driver_session_blob_b64"`
}

type WireAuthSubmitReq struct {
	Scope                WireScope `json:"scope"`
	IntegrationID        string    `json:"integration_id"`
	OwnerPrincipalID     string    `json:"owner_principal_id"`
	Step                 uint8     `json:"step"`
	SecretInput          string    `json:"secret_input"`
	DriverSessionBlobB64 *string   `json:"driver_session_blob_b64"`
}

type WireAuthSubmitResp struct {
	AuthState            string  `json:"auth_state"`
	NextChallenge        uint8   `json:"next_challenge"`
	ChallengePayload     *string `json:"challenge_payload"`
	DriverSessionBlobB64 *string `json:"driver_session_blob_b64"`
	ExternalAccountIDB64 *string `json:"external_account_id_b64"`
}

type WireSessionReq struct {
	Scope                WireScope `json:"scope"`
	IntegrationID        string    `json:"integration_id"`
	OwnerPrincipalID     string    `json:"owner_principal_id"`
	DriverSessionBlobB64 *string   `json:"driver_session_blob_b64"`
}

type WireSessionStatusResp struct {
	AuthState            string  `json:"auth_state"`
	ExternalAccountIDB64 *string `json:"external_account_id_b64"`
	Detail               *string `json:"detail"`
}

type WireOkResp struct {
	Revoked bool `json:"revoked"`
}

type WireDialogsListReq struct {
	Scope                WireScope `json:"scope"`
	IntegrationID        string    `json:"integration_id"`
	OwnerPrincipalID     string    `json:"owner_principal_id"`
	DriverSessionBlobB64 *string   `json:"driver_session_blob_b64"`
	CursorB64            *string   `json:"cursor_b64"`
	Limit                int       `json:"limit"`
}

type WireDialogSummary struct {
	ExternalConversationIDB64 string  `json:"external_conversation_id_b64"`
	Title                     *string `json:"title"`
	IsGroup                   bool    `json:"is_group"`
	LastActivityUnixMs        *int64  `json:"last_activity_unix_ms"`
}

type WireDialogPage struct {
	Dialogs       []WireDialogSummary `json:"dialogs"`
	NextCursorB64 *string             `json:"next_cursor_b64"`
}

type WireBackfillReq struct {
	Scope                     WireScope `json:"scope"`
	IntegrationID             string    `json:"integration_id"`
	OwnerPrincipalID          string    `json:"owner_principal_id"`
	ExternalConversationIDB64 string    `json:"external_conversation_id_b64"`
	DriverSessionBlobB64      *string   `json:"driver_session_blob_b64"`
	CursorB64                 *string   `json:"cursor_b64"`
	Limit                     int       `json:"limit"`
}

type WirePollReq struct {
	Scope         WireScope `json:"scope"`
	IntegrationID string    `json:"integration_id"`
	CursorB64     *string   `json:"cursor_b64"`
	Limit         int       `json:"limit"`
}

type WireAttachment struct {
	MediaType *string `json:"media_type,omitempty"`
	FileName  *string `json:"file_name,omitempty"`
	DataB64   string  `json:"data_b64"`
}

type WireInboundEvent struct {
	Scope                     WireScope        `json:"scope"`
	IntegrationID             string           `json:"integration_id"`
	ExternalEventIDB64        string           `json:"external_event_id_b64"`
	ExternalConversationIDB64 string           `json:"external_conversation_id_b64"`
	ExternalActorIDB64        *string          `json:"external_actor_id_b64"`
	Capability                uint8            `json:"capability"`
	PayloadB64                string           `json:"payload_b64"`
	OccurredAtUnixMs          int64            `json:"occurred_at_unix_ms"`
	Attachments               []WireAttachment `json:"attachments,omitempty"`
}

type WireEventPage struct {
	Events        []WireInboundEvent `json:"events"`
	NextCursorB64 *string            `json:"next_cursor_b64"`
}

type WireExecuteReq struct {
	ActionID                    string           `json:"action_id"`
	Scope                       WireScope        `json:"scope"`
	IntegrationID               string           `json:"integration_id"`
	Capability                  uint8            `json:"capability"`
	ExternalTargetB64           string           `json:"external_target_b64"`
	CanonicalMessageID          *string          `json:"canonical_message_id"`
	ProviderPayloadB64          string           `json:"provider_payload_b64"`
	AttachmentIDs               []string         `json:"attachment_ids"`
	Attachments                 []WireAttachment `json:"attachments,omitempty"`
	PlannedExternalMessageIDB64 *string          `json:"planned_external_message_id_b64,omitempty"`
}

type WireDegradation struct {
	Requested uint8  `json:"requested"`
	Fallback  *uint8 `json:"fallback"`
	Reason    string `json:"reason"`
}

type WireExecuteResp struct {
	ExternalMessageIDB64 *string          `json:"external_message_id_b64"`
	Degradation          *WireDegradation `json:"degradation"`
}
