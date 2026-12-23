package main

import (
	"context"
	"fmt"
	"net/http"
)

type BackendErrorKind int

const (
	ErrInvalidInput BackendErrorKind = iota + 1
	ErrUnauthorized
	ErrNotFound
	ErrRateLimited
	ErrUnavailable
	ErrUpstream
)

type BackendError struct {
	Kind   BackendErrorKind
	Detail string
}

func (e *BackendError) Error() string {
	return fmt.Sprintf("backend error (%d): %s", e.Kind, e.Detail)
}

func (e *BackendError) HTTPStatus() int {
	switch e.Kind {
	case ErrInvalidInput:
		return http.StatusBadRequest
	case ErrUnauthorized:
		return http.StatusUnauthorized
	case ErrNotFound:
		return http.StatusNotFound
	case ErrRateLimited:
		return http.StatusTooManyRequests
	case ErrUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusBadGateway
	}
}

type QRStartResult struct {
	QRCode      string
	SessionBlob []byte
}

type AuthorizedSession struct {
	ExternalAccountID []byte
	SessionBlob       []byte
}

type QRPollOutcome struct {
	Authorized  *AuthorizedSession
	PendingCode string
	PairingCode bool
}

type PhonePairResult struct {
	PairingCode string
	SessionBlob []byte
}

type BackendSessionStatus struct {
	Authorized        bool
	ExternalAccountID []byte
	Detail            string
}

type BackendDialogSummary struct {
	ExternalConversationID []byte
	Title                  string
	IsGroup                bool
	LastActivityUnixMs     *int64
}

type BackendDialogPage struct {
	Dialogs    []BackendDialogSummary
	NextCursor []byte
}

type BackendAttachment struct {
	MediaType string `json:"media_type,omitempty"`
	FileName  string `json:"file_name,omitempty"`
	Data      []byte `json:"data"`
}

type BackendMessageEvent struct {
	ExternalEventID        []byte              `json:"external_event_id"`
	ExternalConversationID []byte              `json:"external_conversation_id"`
	ExternalActorID        []byte              `json:"external_actor_id,omitempty"` // nil if unknown; OwnerOutgoingActorSentinel if sent by owner
	Text                   string              `json:"text"`
	OccurredAtUnixMs       int64               `json:"occurred_at_unix_ms"`
	Attachments            []BackendAttachment `json:"attachments,omitempty"`
}

type BackendEventPage struct {
	Events     []BackendMessageEvent
	NextCursor []byte
}

// WhatsAppBackend abstracts the WhatsApp Linked Devices protocol (whatsmeow in production,
// deterministic mock in unit/ABI tests).
type WhatsAppBackend interface {
	StartQRLogin(ctx context.Context, pendingKey string) (*QRStartResult, error)
	PollQRLogin(ctx context.Context, pendingKey string, sessionKey string, sessionBlob []byte) (*QRPollOutcome, error)
	StartPhonePairing(ctx context.Context, pendingKey string, phone string) (*PhonePairResult, error)
	SessionStatus(ctx context.Context, sessionKey string, sessionBlob []byte) (*BackendSessionStatus, error)
	SessionRevoke(ctx context.Context, pendingKey string, sessionKey string, sessionBlob []byte) error
	ListDialogs(ctx context.Context, sessionKey string, sessionBlob []byte, cursor []byte, limit int) (*BackendDialogPage, error)
	HistoryBackfill(ctx context.Context, sessionKey string, sessionBlob []byte, externalConversationID []byte, cursor []byte, limit int) (*BackendEventPage, error)
	PollEvents(ctx context.Context, sessionKey string, sessionBlob []byte, cursor []byte, limit int) (*BackendEventPage, error)
	SendText(ctx context.Context, sessionKey string, sessionBlob []byte, externalTarget []byte, text string, plannedMessageID string) ([]byte, error)
	Close()
}

// WhatsAppAttachmentSender is an optional extension for backends supporting file/media attachments.
type WhatsAppAttachmentSender interface {
	SendWithAttachments(ctx context.Context, sessionKey string, sessionBlob []byte, externalTarget []byte, text string, attachments []BackendAttachment, plannedMessageID string) ([]byte, error)
}
