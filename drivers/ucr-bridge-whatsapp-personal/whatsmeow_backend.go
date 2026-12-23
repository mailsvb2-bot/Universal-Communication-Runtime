package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
	_ "modernc.org/sqlite"
)

const (
	maxBufferedEventsPerSession = 2000
	maxDialogsPerPage           = 200
	maxMessagesPerPage          = 100
	waJIDPrefix                 = "wa:jid:"
)

type waDialogState struct {
	JID                string
	Title              string
	IsGroup            bool
	LastActivityUnixMs int64
}

type waPersistedQueue struct {
	Epoch       string                `json:"epoch"`
	EventOffset uint64                `json:"event_offset"`
	Events      []BackendMessageEvent `json:"events"`
	Dialogs     []waDialogState       `json:"dialogs"`
}

type waLiveSession struct {
	mu              sync.Mutex
	key             string
	dbPath          string
	encDBPath       string
	queuePath       string
	stateKey        [waStateKeyLen]byte
	revoked         bool
	db              *sql.DB
	container       *sqlstore.Container
	client          *whatsmeow.Client
	authorized      bool
	loggedOut       bool
	accountJID      string
	latestQR        string
	pairingCode     string
	dialogs         map[string]*waDialogState
	events          []BackendMessageEvent
	seenEventIDs    map[string]struct{}
	eventOffset     uint64
	eventEpoch      string
	bootstrapDigest string
	closed          bool
	inboundJobs     chan waInboundJob
	workerStop      chan struct{}
	workerOnce      sync.Once
	downloader      waMediaDownloader
}

type waInboundJob struct {
	event   BackendMessageEvent
	raw     *waE2E.Message
	meta    *waMediaMeta
	hasBody bool
}

func (s *waLiveSession) recordDialogLocked(jid types.JID, title string, tsMs int64) {
	if jid.IsEmpty() {
		return
	}
	norm := jid.ToNonAD().String()
	d, ok := s.dialogs[norm]
	if !ok {
		d = &waDialogState{
			JID:     norm,
			IsGroup: jid.Server == types.GroupServer,
		}
		s.dialogs[norm] = d
	}
	if strings.TrimSpace(title) != "" && d.Title == "" {
		d.Title = strings.TrimSpace(title)
	}
	if tsMs > d.LastActivityUnixMs {
		d.LastActivityUnixMs = tsMs
	}
	s.persistQueueLocked()
}

func (s *waLiveSession) appendEventLocked(ev BackendMessageEvent) {
	idKey := string(ev.ExternalEventID)
	if _, dup := s.seenEventIDs[idKey]; dup {
		return
	}
	s.seenEventIDs[idKey] = struct{}{}
	s.events = append(s.events, ev)
	if len(s.events) > maxBufferedEventsPerSession {
		overflow := len(s.events) - maxBufferedEventsPerSession
		for _, old := range s.events[:overflow] {
			delete(s.seenEventIDs, string(old.ExternalEventID))
		}
		s.eventOffset += uint64(overflow)
		s.events = append([]BackendMessageEvent(nil), s.events[overflow:]...)
	}
	s.persistQueueLocked()
}

func (s *waLiveSession) persistEncryptedDBLocked() {
	if s.revoked || s.db == nil || s.encDBPath == "" {
		return
	}
	raw, err := serializeSQLiteDB(s.db)
	if err != nil || len(raw) == 0 {
		return
	}
	_ = writeEncryptedFileAtomic(s.encDBPath, s.stateKey, "wa-db:"+filepath.Base(s.dbPath), raw)
}

func (s *waLiveSession) persistQueueLocked() {
	if s.queuePath == "" || s.revoked {
		return
	}
	dialogs := make([]waDialogState, 0, len(s.dialogs))
	for _, d := range s.dialogs {
		dialogs = append(dialogs, *d)
	}
	payload := waPersistedQueue{
		Epoch:       s.eventEpoch,
		EventOffset: s.eventOffset,
		Events:      s.events,
		Dialogs:     dialogs,
	}
	raw, err := json.Marshal(&payload)
	if err != nil {
		return
	}
	_ = writeEncryptedFileAtomic(s.queuePath, s.stateKey, "wa-queue:"+s.key, raw)
}

func (s *waLiveSession) loadPersistedQueueLocked() error {
	if s.queuePath == "" {
		return nil
	}
	raw, err := readEncryptedFile(s.queuePath, s.stateKey, "wa-queue:"+s.key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var payload waPersistedQueue
	if err := json.Unmarshal(raw, &payload); err != nil {
		return err
	}
	if payload.Epoch != "" {
		s.eventEpoch = payload.Epoch
	}
	s.eventOffset = payload.EventOffset
	s.events = payload.Events
	s.seenEventIDs = make(map[string]struct{}, len(payload.Events))
	for _, ev := range payload.Events {
		s.seenEventIDs[string(ev.ExternalEventID)] = struct{}{}
	}
	s.dialogs = make(map[string]*waDialogState, len(payload.Dialogs))
	for i := range payload.Dialogs {
		d := payload.Dialogs[i]
		s.dialogs[d.JID] = &d
	}
	return nil
}

func (s *waLiveSession) snapshotBlobLocked() ([]byte, error) {
	raw, err := serializeSQLiteDB(s.db)
	if err != nil {
		return nil, err
	}
	// Leave space for the UCR encrypted-session envelope (256 KiB maximum).
	if len(raw) > 248*1024 {
		return nil, errors.New("session snapshot exceeds driver ABI v1 limit")
	}
	s.persistEncryptedDBLocked()
	return raw, nil
}

func (s *waLiveSession) shutdown() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	if s.workerStop != nil {
		select {
		case <-s.workerStop:
		default:
			close(s.workerStop)
		}
	}
	if !s.revoked {
		s.persistQueueLocked()
		s.persistEncryptedDBLocked()
	}
	cli := s.client
	db := s.db
	dbPath := s.dbPath
	s.mu.Unlock()

	if cli != nil {
		cli.Disconnect()
	}
	if db != nil {
		_ = db.Close()
	}
	if dbPath != "" {
		_ = os.Remove(dbPath)
		_ = os.Remove(dbPath + "-wal")
		_ = os.Remove(dbPath + "-shm")
		_ = os.Remove(dbPath + "-journal")
	}
}

// WhatsmeowBackend implements WhatsApp Linked Devices using go.mau.fi/whatsmeow
// and pure-Go modernc.org/sqlite (CGO_ENABLED=0).
type WhatsmeowBackend struct {
	stateDir string
	proxyURL string
	stateKey [waStateKeyLen]byte

	mu           sync.Mutex
	pending      map[string]*waLiveSession
	sessions     map[string]*waLiveSession
	sessionLocks sync.Map
}

func NewWhatsmeowBackend(stateDir, proxyURL string) (*WhatsmeowBackend, error) {
	defaultKey := DeriveStateKeyFromHMAC([]byte("ucr-whatsapp-local-default-state-key:" + stateDir))
	return NewWhatsmeowBackendWithKey(stateDir, proxyURL, defaultKey)
}

func NewWhatsmeowBackendWithKey(stateDir, proxyURL string, stateKey [waStateKeyLen]byte) (*WhatsmeowBackend, error) {
	if isAllZeroKey(stateKey[:]) {
		return nil, errors.New("whatsapp state encryption key must not be all-zero")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state_dir: %w", err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("protect state_dir: %w", err)
	}
	return &WhatsmeowBackend{
		stateDir: stateDir,
		proxyURL: proxyURL,
		stateKey: stateKey,
		pending:  make(map[string]*waLiveSession),
		sessions: make(map[string]*waLiveSession),
	}, nil
}

// Serialize only the same provider session; independent integrations run concurrently.
func (b *WhatsmeowBackend) lockSession(key string) func() {
	value, _ := b.sessionLocks.LoadOrStore(key, &sync.Mutex{})
	lock := value.(*sync.Mutex)
	lock.Lock()
	return lock.Unlock
}

func (b *WhatsmeowBackend) Close() {
	b.mu.Lock()
	pending := b.pending
	sessions := b.sessions
	b.pending = make(map[string]*waLiveSession)
	b.sessions = make(map[string]*waLiveSession)
	b.mu.Unlock()

	for _, s := range pending {
		s.shutdown()
	}
	for _, s := range sessions {
		s.shutdown()
	}
}

func (b *WhatsmeowBackend) dbPathFor(kind, key string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + key))
	return filepath.Join(b.stateDir, kind+"-"+hex.EncodeToString(sum[:16])+".sqlite3")
}

// The runtime owns the encrypted bootstrap blob; the provider's mutable ratchet
// state must not be overwritten by that older snapshot after reconnect/restart.
// A private reference binds the exact bootstrap to its one live provider database.
type waSessionRef struct {
	File   string `json:"file"`
	Digest string `json:"digest"`
}

func blobDigest(blob []byte) string                   { sum := sha256.Sum256(blob); return hex.EncodeToString(sum[:]) }
func (b *WhatsmeowBackend) refPath(key string) string { return b.dbPathFor("active", key) + ".ref" }
func (b *WhatsmeowBackend) queuePathFor(key string) string {
	sum := sha256.Sum256([]byte("queue\x00" + key))
	return filepath.Join(b.stateDir, "queue-"+hex.EncodeToString(sum[:16])+".enc")
}

func (b *WhatsmeowBackend) persistRef(key string, sess *waLiveSession, blob []byte) error {
	ref := waSessionRef{File: filepath.Base(sess.dbPath), Digest: blobDigest(blob)}
	data, err := json.Marshal(ref)
	if err != nil {
		return err
	}
	if err := writeEncryptedFileAtomic(b.refPath(key), b.stateKey, "wa-ref:"+key, data); err != nil {
		return err
	}
	// Also bind durable queue and encrypted DB path to the promoted active session key.
	sess.mu.Lock()
	sess.key = key
	sess.encDBPath = sess.dbPath + ".enc"
	sess.queuePath = b.queuePathFor(key)
	sess.stateKey = b.stateKey
	sess.bootstrapDigest = ref.Digest
	sess.persistQueueLocked()
	sess.mu.Unlock()
	if err := writeEncryptedFileAtomic(sess.dbPath+".enc", b.stateKey, "wa-db:"+filepath.Base(sess.dbPath), blob); err != nil {
		return err
	}
	return nil
}

func (b *WhatsmeowBackend) loadRef(key string, blob []byte) (string, error) {
	data, err := readEncryptedFile(b.refPath(key), b.stateKey, "wa-ref:"+key)
	if err != nil {
		return "", &BackendError{Kind: ErrUnauthorized, Detail: "whatsapp provider state missing or invalid key; reauthenticate"}
	}
	var ref waSessionRef
	if json.Unmarshal(data, &ref) != nil || ref.Digest != blobDigest(blob) || filepath.Base(ref.File) != ref.File || !strings.HasPrefix(ref.File, "pending-") || !strings.HasSuffix(ref.File, ".sqlite3") {
		return "", &BackendError{Kind: ErrUnauthorized, Detail: "whatsapp session reference mismatch"}
	}
	path := filepath.Join(b.stateDir, ref.File)
	encPath := path + ".enc"
	if info, err := os.Lstat(encPath); err == nil && info.Mode().IsRegular() {
		return path, nil
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", &BackendError{Kind: ErrUnauthorized, Detail: "whatsapp provider database missing; reauthenticate"}
	}
	return path, nil
}

func (b *WhatsmeowBackend) openLiveSession(ctx context.Context, kind, key string, _ []byte) (*waLiveSession, error) {
	return b.openLiveSessionAt(ctx, b.dbPathFor(kind, key), key)
}

func (b *WhatsmeowBackend) openLiveSessionAt(ctx context.Context, dbPath, key string) (*waLiveSession, error) {
	encDBPath := dbPath + ".enc"
	var snapshot []byte
	if plain, decErr := readEncryptedFile(encDBPath, b.stateKey, "wa-db:"+filepath.Base(dbPath)); decErr == nil {
		snapshot = plain
	} else if !errors.Is(decErr, os.ErrNotExist) {
		return nil, &BackendError{Kind: ErrUnauthorized, Detail: "decrypt whatsapp session db failed"}
	} else if leftover, readErr := os.ReadFile(dbPath); readErr == nil && len(leftover) > 0 {
		// One-time import of a leftover plaintext provider DB from older drivers.
		snapshot = leftover
	}
	db, err := sql.Open("sqlite", memorySQLiteDSN(dbPath+"\x00"+key))
	if err != nil {
		return nil, &BackendError{Kind: ErrUnavailable, Detail: "open sqlite store"}
	}
	db.SetMaxOpenConns(1)
	if len(snapshot) > 0 {
		if err := deserializeSQLiteDB(db, snapshot); err != nil {
			_ = db.Close()
			return nil, &BackendError{Kind: ErrUnauthorized, Detail: "restore whatsapp session db failed"}
		}
	}
	_ = os.Remove(dbPath)
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	_ = os.Remove(dbPath + "-journal")
	container := sqlstore.NewWithDB(db, "sqlite3", nil)
	if err := container.Upgrade(ctx); err != nil {
		_ = db.Close()
		return nil, &BackendError{Kind: ErrUnavailable, Detail: "upgrade whatsmeow store"}
	}
	deviceStore, err := container.GetFirstDevice(ctx)
	if err != nil {
		_ = db.Close()
		return nil, &BackendError{Kind: ErrUnavailable, Detail: "load device store"}
	}
	cli := whatsmeow.NewClient(deviceStore, nil)
	if b.proxyURL != "" {
		if err := cli.SetProxyAddress(b.proxyURL); err != nil {
			_ = db.Close()
			return nil, &BackendError{Kind: ErrInvalidInput, Detail: "invalid proxy_url"}
		}
	} else {
		cli.SetProxy(nil)
	}

	sess := &waLiveSession{
		key:          key,
		dbPath:       dbPath,
		encDBPath:    encDBPath,
		queuePath:    b.queuePathFor(key),
		stateKey:     b.stateKey,
		db:           db,
		container:    container,
		client:       cli,
		authorized:   deviceStore.ID != nil,
		dialogs:      make(map[string]*waDialogState),
		seenEventIDs: make(map[string]struct{}),
		eventEpoch:   rand.Text(),
		inboundJobs:  make(chan waInboundJob, 256),
		workerStop:   make(chan struct{}),
		downloader:   cli,
	}
	sess.startInboundWorker()
	go sess.runEncryptedSnapshotLoop()
	sess.mu.Lock()
	sess.persistEncryptedDBLocked()
	sess.mu.Unlock()
	if len(snapshot) > 0 {
		_ = writeEncryptedFileAtomic(encDBPath, b.stateKey, "wa-db:"+filepath.Base(dbPath), snapshot)
	}
	sess.mu.Lock()
	queueErr := sess.loadPersistedQueueLocked()
	sess.mu.Unlock()
	if queueErr != nil {
		sess.shutdown()
		return nil, &BackendError{Kind: ErrUnauthorized, Detail: "decrypt whatsapp inbound queue failed"}
	}
	if deviceStore.ID != nil {
		sess.accountJID = deviceStore.ID.ToNonAD().String()
	}

	cli.AddEventHandler(func(rawEvt any) {
		sess.handleEvent(rawEvt)
	})

	return sess, nil
}

func extractWhatsAppText(msg *waE2E.Message) string {
	if msg == nil {
		return ""
	}
	if c := msg.GetConversation(); c != "" {
		return c
	}
	if ext := msg.GetExtendedTextMessage(); ext != nil && ext.GetText() != "" {
		return ext.GetText()
	}
	if caption := extractWhatsAppCaption(msg); caption != "" {
		return caption
	}
	return ""
}

func (s *waLiveSession) startInboundWorker() {
	s.workerOnce.Do(func() {
		go s.runInboundWorker()
	})
}

func (s *waLiveSession) runEncryptedSnapshotLoop() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.workerStop:
			return
		case <-ticker.C:
			s.mu.Lock()
			if !s.closed && !s.revoked {
				s.persistEncryptedDBLocked()
			}
			s.mu.Unlock()
		}
	}
}

func (s *waLiveSession) runInboundWorker() {
	for {
		select {
		case <-s.workerStop:
			return
		case job, ok := <-s.inboundJobs:
			if !ok {
				return
			}
			if job.meta != nil && job.raw != nil {
				if att := downloadWhatsAppMediaBounded(context.Background(), s.downloader, job.raw, job.meta); att != nil {
					job.event.Attachments = []BackendAttachment{*att}
					job.hasBody = true
				} else if job.event.Text == "" {
					job.event.Text = job.meta.FileName
					job.hasBody = job.event.Text != ""
				}
			}
			if !job.hasBody {
				continue
			}
			s.mu.Lock()
			if !s.closed && !s.revoked {
				s.appendEventLocked(job.event)
			}
			s.mu.Unlock()
		}
	}
}

func (s *waLiveSession) enqueueInboundLocked(job waInboundJob) {
	s.startInboundWorker()
	select {
	case s.inboundJobs <- job:
	default:
		// Never block the WhatsApp websocket handler. If the download queue is full,
		// keep text/caption and drop media bytes for this event.
		if job.event.Text != "" {
			s.appendEventLocked(job.event)
		}
	}
}

func encodeWhatsAppConvID(jid types.JID) []byte {
	return []byte(waJIDPrefix + jid.ToNonAD().String())
}

func decodeWhatsAppConvID(raw []byte) (types.JID, error) {
	s := strings.TrimSpace(string(raw))
	s = strings.TrimPrefix(s, waJIDPrefix)
	if s == "" {
		return types.EmptyJID, &BackendError{Kind: ErrInvalidInput, Detail: "empty whatsapp jid"}
	}
	jid, err := types.ParseJID(s)
	if err != nil || jid.User == "" || jid.Server == "" {
		return types.EmptyJID, &BackendError{Kind: ErrInvalidInput, Detail: "invalid whatsapp jid"}
	}
	return jid.ToNonAD(), nil
}

func formatWhatsAppMsgID(chat types.JID, msgID string) []byte {
	return []byte(fmt.Sprintf("wa:msg:%s:%s", chat.ToNonAD().String(), msgID))
}

func parsePlannedWhatsAppMessageID(externalTarget []byte, plannedExternalID []byte) (string, error) {
	if len(plannedExternalID) == 0 {
		return "", nil
	}
	jid, err := decodeWhatsAppConvID(externalTarget)
	if err != nil {
		return "", err
	}
	prefix := fmt.Sprintf("wa:msg:%s:", jid.ToNonAD().String())
	planned := string(plannedExternalID)
	if !strings.HasPrefix(planned, prefix) {
		return "", &BackendError{Kind: ErrInvalidInput, Detail: "planned whatsapp message id does not match target"}
	}
	msgID := strings.TrimPrefix(planned, prefix)
	if msgID == "" || strings.Contains(msgID, ":") {
		return "", &BackendError{Kind: ErrInvalidInput, Detail: "invalid planned whatsapp message id"}
	}
	return msgID, nil
}

func whatsAppSendExtra(plannedMessageID string) []whatsmeow.SendRequestExtra {
	if plannedMessageID == "" {
		return nil
	}
	return []whatsmeow.SendRequestExtra{{ID: plannedMessageID}}
}

func (s *waLiveSession) handleEvent(rawEvt any) {
	switch evt := rawEvt.(type) {
	case *events.Message:
		text := extractWhatsAppText(evt.Message)
		meta := extractWhatsAppMediaMeta(evt.Message)
		tsMs := evt.Info.Timestamp.UnixMilli()
		s.mu.Lock()
		s.recordDialogLocked(evt.Info.Chat, evt.Info.PushName, tsMs)
		if text != "" || meta != nil {
			var actor []byte
			if evt.Info.IsFromMe {
				actor = []byte(OwnerOutgoingActorSentinel)
			} else if !evt.Info.Sender.IsEmpty() {
				actor = encodeWhatsAppConvID(evt.Info.Sender)
			}
			s.enqueueInboundLocked(waInboundJob{
				event: BackendMessageEvent{
					ExternalEventID:        formatWhatsAppMsgID(evt.Info.Chat, evt.Info.ID),
					ExternalConversationID: encodeWhatsAppConvID(evt.Info.Chat),
					ExternalActorID:        actor,
					Text:                   text,
					OccurredAtUnixMs:       tsMs,
				},
				raw:     cloneWhatsAppMessage(evt.Message),
				meta:    meta,
				hasBody: text != "",
			})
		}
		s.mu.Unlock()
	case *events.HistorySync:
		if evt.Data == nil {
			return
		}
		s.mu.Lock()
		for _, conv := range evt.Data.GetConversations() {
			jid, err := types.ParseJID(conv.GetID())
			if err != nil || jid.IsEmpty() {
				continue
			}
			tsMs := int64(conv.GetConversationTimestamp()) * 1000
			s.recordDialogLocked(jid, conv.GetName(), tsMs)
			for _, hm := range conv.GetMessages() {
				wm := hm.GetMessage()
				if wm == nil || wm.GetKey() == nil {
					continue
				}
				text := extractWhatsAppText(wm.GetMessage())
				meta := extractWhatsAppMediaMeta(wm.GetMessage())
				if text == "" && meta == nil {
					continue
				}
				msgTs := int64(wm.GetMessageTimestamp()) * 1000
				if msgTs == 0 {
					msgTs = tsMs
				}
				var actor []byte
				if wm.GetKey().GetFromMe() {
					actor = []byte(OwnerOutgoingActorSentinel)
				} else if part := wm.GetKey().GetParticipant(); part != "" {
					if pj, err := types.ParseJID(part); err == nil {
						actor = encodeWhatsAppConvID(pj)
					}
				} else {
					actor = encodeWhatsAppConvID(jid)
				}
				s.enqueueInboundLocked(waInboundJob{
					event: BackendMessageEvent{
						ExternalEventID:        formatWhatsAppMsgID(jid, wm.GetKey().GetID()),
						ExternalConversationID: encodeWhatsAppConvID(jid),
						ExternalActorID:        actor,
						Text:                   text,
						OccurredAtUnixMs:       msgTs,
					},
					raw:     cloneWhatsAppMessage(wm.GetMessage()),
					meta:    meta,
					hasBody: text != "",
				})
			}
		}
		s.mu.Unlock()
	case *events.PairSuccess:
		s.mu.Lock()
		s.authorized = true
		s.loggedOut = false
		s.accountJID = evt.ID.ToNonAD().String()
		s.mu.Unlock()
	case *events.LoggedOut:
		s.mu.Lock()
		s.authorized = false
		s.loggedOut = true
		s.mu.Unlock()
	}
}

func (b *WhatsmeowBackend) StartQRLogin(ctx context.Context, pendingKey string) (*QRStartResult, error) {
	defer b.lockSession("pending:" + pendingKey)()
	if i := strings.LastIndexByte(pendingKey, 0); i >= 0 {
		if _, err := os.Lstat(b.refPath(pendingKey[:i])); err == nil {
			return nil, &BackendError{Kind: ErrInvalidInput, Detail: "revoke the existing whatsapp link before pairing again"}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, &BackendError{Kind: ErrUnavailable, Detail: "check existing whatsapp link"}
		}
	}
	b.mu.Lock()
	if old, ok := b.pending[pendingKey]; ok {
		old.mu.Lock()
		paired := old.authorized && !old.loggedOut
		old.mu.Unlock()
		if paired {
			b.mu.Unlock()
			return nil, &BackendError{Kind: ErrInvalidInput, Detail: "confirm or revoke the pending paired device"}
		}
		delete(b.pending, pendingKey)
		old.shutdown()
		_ = os.Remove(old.dbPath)
	}
	b.mu.Unlock()

	sess, err := b.openLiveSession(ctx, "pending", pendingKey+":"+rand.Text(), nil)
	if err != nil {
		return nil, err
	}
	qrChan, err := sess.client.GetQRChannel(context.Background())
	if err != nil {
		sess.shutdown()
		return nil, &BackendError{Kind: ErrUpstream, Detail: "open qr channel"}
	}
	if err := sess.client.Connect(); err != nil {
		sess.shutdown()
		return nil, &BackendError{Kind: ErrUpstream, Detail: "connect whatsapp websocket"}
	}

	firstCode := ""
	select {
	case item, ok := <-qrChan:
		if !ok {
			sess.shutdown()
			return nil, &BackendError{Kind: ErrUpstream, Detail: "qr channel closed"}
		}
		if item.Event == "code" {
			firstCode = item.Code
		} else if item.Event == "success" {
			sess.mu.Lock()
			sess.authorized = true
			sess.mu.Unlock()
		} else {
			sess.shutdown()
			return nil, &BackendError{Kind: ErrUpstream, Detail: "qr start failed: " + item.Event}
		}
	case <-ctx.Done():
		sess.shutdown()
		return nil, &BackendError{Kind: ErrUnavailable, Detail: "timeout waiting for whatsapp qr"}
	}

	sess.mu.Lock()
	sess.latestQR = firstCode
	sess.mu.Unlock()

	go func() {
		for item := range qrChan {
			sess.mu.Lock()
			switch item.Event {
			case "code":
				sess.latestQR = item.Code
			case "success":
				sess.authorized = true
				if sess.client.Store.ID != nil {
					sess.accountJID = sess.client.Store.ID.ToNonAD().String()
				}
			default:
				sess.latestQR = ""
			}
			sess.mu.Unlock()
		}
	}()

	b.mu.Lock()
	b.pending[pendingKey] = sess
	b.mu.Unlock()

	return &QRStartResult{
		QRCode:      firstCode,
		SessionBlob: []byte("pending-qr"),
	}, nil
}

func (b *WhatsmeowBackend) PollQRLogin(ctx context.Context, pendingKey string, sessionKey string, _ []byte) (*QRPollOutcome, error) {
	defer b.lockSession("pending:" + pendingKey)()
	defer b.lockSession("active:" + sessionKey)()
	b.mu.Lock()
	sess := b.pending[pendingKey]
	b.mu.Unlock()
	if sess == nil {
		return nil, &BackendError{Kind: ErrUnauthorized, Detail: "no pending qr login"}
	}
	sess.mu.Lock()
	authorized := sess.authorized
	accountJID := sess.accountJID
	if authorized && accountJID == "" && sess.client.Store.ID != nil {
		accountJID = sess.client.Store.ID.ToNonAD().String()
		sess.accountJID = accountJID
	}
	latestQR := sess.latestQR
	pairing := sess.pairingCode != ""
	if !authorized {
		sess.mu.Unlock()
		if latestQR == "" {
			return nil, &BackendError{Kind: ErrUnauthorized, Detail: "whatsapp pairing expired; restart pairing"}
		}
		return &QRPollOutcome{PendingCode: latestQR, PairingCode: pairing}, nil
	}
	blob, err := sess.snapshotBlobLocked()
	sess.mu.Unlock()
	if err != nil {
		return nil, &BackendError{Kind: ErrUnavailable, Detail: "snapshot session blob"}
	}

	if err := b.persistRef(sessionKey, sess, blob); err != nil {
		return nil, &BackendError{Kind: ErrUnavailable, Detail: "persist whatsapp provider state reference"}
	}
	// Promote the exact same live client. Disconnecting here discards initial history sync.
	b.mu.Lock()
	old := b.sessions[sessionKey]
	b.sessions[sessionKey] = sess
	delete(b.pending, pendingKey)
	b.mu.Unlock()
	if old != nil && old != sess {
		old.shutdown()
		_ = os.Remove(old.dbPath)
	}

	return &QRPollOutcome{
		Authorized: &AuthorizedSession{
			ExternalAccountID: []byte(waJIDPrefix + accountJID),
			SessionBlob:       blob,
		},
	}, nil
}

func (b *WhatsmeowBackend) StartPhonePairing(ctx context.Context, pendingKey string, phone string) (*PhonePairResult, error) {
	defer b.lockSession("pending:" + pendingKey)()
	if i := strings.LastIndexByte(pendingKey, 0); i >= 0 {
		if _, err := os.Lstat(b.refPath(pendingKey[:i])); err == nil {
			return nil, &BackendError{Kind: ErrInvalidInput, Detail: "revoke the existing whatsapp link before pairing again"}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, &BackendError{Kind: ErrUnavailable, Detail: "check existing whatsapp link"}
		}
	}
	cleanPhone := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(phone), "+"))
	if len(cleanPhone) < 6 {
		return nil, &BackendError{Kind: ErrInvalidInput, Detail: "invalid phone number"}
	}
	b.mu.Lock()
	if old, ok := b.pending[pendingKey]; ok {
		old.mu.Lock()
		paired := old.authorized && !old.loggedOut
		old.mu.Unlock()
		if paired {
			b.mu.Unlock()
			return nil, &BackendError{Kind: ErrInvalidInput, Detail: "confirm or revoke the pending paired device"}
		}
		delete(b.pending, pendingKey)
		old.shutdown()
		_ = os.Remove(old.dbPath)
	}
	b.mu.Unlock()

	sess, err := b.openLiveSession(ctx, "pending", pendingKey+":"+rand.Text(), nil)
	if err != nil {
		return nil, err
	}
	qrChan, err := sess.client.GetQRChannel(context.Background())
	if err != nil {
		sess.shutdown()
		return nil, &BackendError{Kind: ErrUpstream, Detail: "open pairing channel"}
	}
	if err := sess.client.Connect(); err != nil {
		sess.shutdown()
		return nil, &BackendError{Kind: ErrUpstream, Detail: "connect whatsapp websocket"}
	}
	// Wait for the initial QR event so the websocket handshake is established before PairPhone.
	select {
	case <-qrChan:
	case <-ctx.Done():
		sess.shutdown()
		return nil, &BackendError{Kind: ErrUnavailable, Detail: "timeout waiting for websocket handshake"}
	}
	code, err := sess.client.PairPhone(ctx, cleanPhone, true, whatsmeow.PairClientChrome, "Chrome (Linux)")
	if err != nil {
		sess.shutdown()
		return nil, &BackendError{Kind: ErrUpstream, Detail: "whatsapp phone pairing failed"}
	}
	sess.mu.Lock()
	sess.pairingCode = code
	sess.latestQR = code
	sess.mu.Unlock()

	go func() {
		for item := range qrChan {
			if item.Event == "success" {
				sess.mu.Lock()
				sess.authorized = true
				if sess.client.Store.ID != nil {
					sess.accountJID = sess.client.Store.ID.ToNonAD().String()
				}
				sess.mu.Unlock()
			}
		}
	}()

	b.mu.Lock()
	b.pending[pendingKey] = sess
	b.mu.Unlock()

	return &PhonePairResult{
		PairingCode: code,
		SessionBlob: []byte("pending-phone-pair"),
	}, nil
}

func (b *WhatsmeowBackend) ensureActiveSession(ctx context.Context, sessionKey string, sessionBlob []byte) (*waLiveSession, error) {
	defer b.lockSession("active:" + sessionKey)()
	return b.ensureActiveSessionLocked(ctx, sessionKey, sessionBlob)
}

func (b *WhatsmeowBackend) ensureActiveSessionLocked(ctx context.Context, sessionKey string, sessionBlob []byte) (*waLiveSession, error) {
	b.mu.Lock()
	existing := b.sessions[sessionKey]
	b.mu.Unlock()
	if existing != nil {
		existing.mu.Lock()
		ok := existing.authorized && !existing.loggedOut && !existing.closed && existing.bootstrapDigest == blobDigest(sessionBlob)
		existing.mu.Unlock()
		if ok {
			return existing, nil
		}
		return nil, &BackendError{Kind: ErrUnauthorized, Detail: "whatsapp session requires reauthentication"}
	}
	if len(sessionBlob) == 0 {
		return nil, &BackendError{Kind: ErrUnauthorized, Detail: "session not hydrated"}
	}
	path, err := b.loadRef(sessionKey, sessionBlob)
	if err != nil {
		return nil, err
	}
	sess, err := b.openLiveSessionAt(ctx, path, sessionKey)
	if err != nil {
		return nil, err
	}
	sess.bootstrapDigest = blobDigest(sessionBlob)
	if !sess.authorized {
		sess.shutdown()
		return nil, &BackendError{Kind: ErrUnauthorized, Detail: "session blob is not authorized"}
	}
	if !sess.client.IsConnected() {
		if err := sess.client.Connect(); err != nil {
			sess.shutdown()
			return nil, &BackendError{Kind: ErrUpstream, Detail: "connect active whatsapp session"}
		}
	}
	// Seed dialogs from whatsmeow's persisted contacts store if available.
	if contacts, err := sess.client.Store.Contacts.GetAllContacts(ctx); err == nil {
		sess.mu.Lock()
		for jid, info := range contacts {
			name := info.FullName
			if name == "" {
				name = info.PushName
			}
			sess.recordDialogLocked(jid, name, 0)
		}
		sess.mu.Unlock()
	}

	b.mu.Lock()
	if old := b.sessions[sessionKey]; old != nil && old != sess {
		old.shutdown()
		_ = os.Remove(old.dbPath)
	}
	b.sessions[sessionKey] = sess
	b.mu.Unlock()
	return sess, nil
}

func (b *WhatsmeowBackend) SessionStatus(ctx context.Context, sessionKey string, sessionBlob []byte) (*BackendSessionStatus, error) {
	sess, err := b.ensureActiveSession(ctx, sessionKey, sessionBlob)
	if err != nil {
		var be *BackendError
		if errors.As(err, &be) && be.Kind == ErrUnauthorized {
			return &BackendSessionStatus{Authorized: false, Detail: be.Detail}, nil
		}
		return nil, err
	}
	sess.mu.Lock()
	auth := sess.authorized && !sess.loggedOut
	jid := sess.accountJID
	sess.mu.Unlock()
	if !auth {
		return &BackendSessionStatus{Authorized: false, Detail: "logged_out"}, nil
	}
	return &BackendSessionStatus{
		Authorized:        true,
		ExternalAccountID: []byte(waJIDPrefix + jid),
		Detail:            "connected",
	}, nil
}

func (b *WhatsmeowBackend) SessionRevoke(ctx context.Context, pendingKey string, sessionKey string, blob []byte) error {
	defer b.lockSession("pending:" + pendingKey)()
	defer b.lockSession("active:" + sessionKey)()
	b.mu.Lock()
	p := b.pending[pendingKey]
	s := b.sessions[sessionKey]
	b.mu.Unlock()
	if s == nil && len(blob) > 0 && string(blob) != "pending-qr" && string(blob) != "pending-phone-pair" {
		var err error
		s, err = b.ensureActiveSessionLocked(ctx, sessionKey, blob)
		if err != nil {
			return err
		}
	}
	if s != nil {
		s.mu.Lock()
		loggedOut := s.loggedOut
		s.mu.Unlock()
		if !loggedOut {
			if !s.client.IsConnected() {
				if err := s.client.Connect(); err != nil {
					return &BackendError{Kind: ErrUnavailable, Detail: "connect for session revocation"}
				}
			}
			if err := s.client.Logout(ctx); err != nil {
				return &BackendError{Kind: ErrUpstream, Detail: "whatsapp revocation failed"}
			}
		}
		s.shutdown()
		if err := os.Remove(s.dbPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return &BackendError{Kind: ErrUnavailable, Detail: "remove revoked local session"}
		}
	}
	if p != nil {
		p.mu.Lock()
		paired := p.authorized && !p.loggedOut
		p.mu.Unlock()
		if paired {
			if !p.client.IsConnected() {
				if err := p.client.Connect(); err != nil {
					return &BackendError{Kind: ErrUnavailable, Detail: "connect pending whatsapp link for revocation"}
				}
			}
			if err := p.client.Logout(ctx); err != nil {
				return &BackendError{Kind: ErrUpstream, Detail: "pending whatsapp revocation failed"}
			}
		}
		p.shutdown()
		if err := os.Remove(p.dbPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return &BackendError{Kind: ErrUnavailable, Detail: "remove pending local session"}
		}
	}
	b.mu.Lock()
	delete(b.pending, pendingKey)
	delete(b.sessions, sessionKey)
	b.mu.Unlock()
	if s != nil {
		s.mu.Lock()
		s.revoked = true
		s.mu.Unlock()
		_ = os.Remove(s.dbPath + ".enc")
	}
	if p != nil {
		p.mu.Lock()
		p.revoked = true
		p.mu.Unlock()
		_ = os.Remove(p.dbPath + ".enc")
	}
	_ = os.Remove(b.queuePathFor(sessionKey))
	if err := os.Remove(b.refPath(sessionKey)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &BackendError{Kind: ErrUnavailable, Detail: "remove revoked provider reference"}
	}
	return nil
}

func (b *WhatsmeowBackend) ListDialogs(ctx context.Context, sessionKey string, sessionBlob []byte, cursor []byte, limit int) (*BackendDialogPage, error) {
	sess, err := b.ensureActiveSession(ctx, sessionKey, sessionBlob)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > maxDialogsPerPage {
		limit = 50
	}
	offset := 0
	if len(cursor) > 0 {
		if parsed, err := strconv.Atoi(string(cursor)); err == nil && parsed >= 0 {
			offset = parsed
		}
	}
	sess.mu.Lock()
	all := make([]*waDialogState, 0, len(sess.dialogs))
	for _, d := range sess.dialogs {
		cp := *d
		all = append(all, &cp)
	}
	sess.mu.Unlock()

	sort.Slice(all, func(i, j int) bool {
		if all[i].LastActivityUnixMs != all[j].LastActivityUnixMs {
			return all[i].LastActivityUnixMs > all[j].LastActivityUnixMs
		}
		return all[i].JID < all[j].JID
	})

	if offset > len(all) {
		offset = len(all)
	}
	end := offset + limit
	if end > len(all) {
		end = len(all)
	}
	page := make([]BackendDialogSummary, 0, end-offset)
	for _, d := range all[offset:end] {
		var ts *int64
		if d.LastActivityUnixMs > 0 {
			v := d.LastActivityUnixMs
			ts = &v
		}
		title := d.Title
		if title == "" {
			title = d.JID
		}
		page = append(page, BackendDialogSummary{
			ExternalConversationID: []byte(waJIDPrefix + d.JID),
			Title:                  title,
			IsGroup:                d.IsGroup,
			LastActivityUnixMs:     ts,
		})
	}
	var next []byte
	if end < len(all) {
		next = []byte(strconv.Itoa(end))
	}
	return &BackendDialogPage{Dialogs: page, NextCursor: next}, nil
}

func (b *WhatsmeowBackend) HistoryBackfill(ctx context.Context, sessionKey string, sessionBlob []byte, externalConversationID []byte, cursor []byte, limit int) (*BackendEventPage, error) {
	sess, err := b.ensureActiveSession(ctx, sessionKey, sessionBlob)
	if err != nil {
		return nil, err
	}
	jid, err := decodeWhatsAppConvID(externalConversationID)
	if err != nil {
		return nil, err
	}
	target := string(encodeWhatsAppConvID(jid))
	if limit <= 0 || limit > maxMessagesPerPage {
		limit = 50
	}
	offset := 0
	if len(cursor) > 0 {
		if parsed, err := strconv.Atoi(string(cursor)); err == nil && parsed >= 0 {
			offset = parsed
		}
	}
	sess.mu.Lock()
	if sess.eventOffset > 0 {
		sess.mu.Unlock()
		return nil, &BackendError{Kind: ErrUnavailable, Detail: "whatsapp_history_gap: retained backfill is incomplete"}
	}
	var filtered []BackendMessageEvent
	for _, ev := range sess.events {
		if string(ev.ExternalConversationID) == target {
			filtered = append(filtered, ev)
		}
	}
	sess.mu.Unlock()
	if offset > len(filtered) {
		offset = len(filtered)
	}
	end := offset + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	var next []byte
	if end < len(filtered) {
		next = []byte(strconv.Itoa(end))
	}
	return &BackendEventPage{Events: filtered[offset:end], NextCursor: next}, nil
}

type waPollCursor struct {
	Epoch     string `json:"epoch"`
	NextIndex uint64 `json:"next_index"`
}

// A cursor is an absolute sequence in one live event epoch, never a slice index.
// A restart or retention gap is explicit, rather than silently skipping messages.
func (s *waLiveSession) readBufferedEvents(cursor []byte, limit int) (*BackendEventPage, error) {
	if limit <= 0 || limit > maxMessagesPerPage {
		limit = maxMessagesPerPage
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := waPollCursor{Epoch: s.eventEpoch}
	if len(cursor) > 0 {
		if err := json.Unmarshal(cursor, &state); err != nil || state.Epoch == "" {
			return nil, &BackendError{Kind: ErrInvalidInput, Detail: "invalid whatsapp cursor"}
		}
	}
	total := s.eventOffset + uint64(len(s.events))
	if state.Epoch != s.eventEpoch || state.NextIndex < s.eventOffset || state.NextIndex > total {
		return nil, &BackendError{Kind: ErrUnavailable, Detail: "whatsapp_history_gap: explicit recovery required"}
	}
	start := int(state.NextIndex - s.eventOffset)
	end := min(start+limit, len(s.events))
	out := make([]BackendMessageEvent, end-start)
	copy(out, s.events[start:end])
	state.NextIndex = s.eventOffset + uint64(end)
	nextBytes, err := json.Marshal(&state)
	if err != nil {
		return nil, err
	}
	return &BackendEventPage{Events: out, NextCursor: nextBytes}, nil
}

func (b *WhatsmeowBackend) PollEvents(ctx context.Context, sessionKey string, sessionBlob []byte, cursor []byte, limit int) (*BackendEventPage, error) {
	sess, err := b.ensureActiveSession(ctx, sessionKey, sessionBlob)
	if err != nil {
		return nil, err
	}
	return sess.readBufferedEvents(cursor, limit)
}

func (b *WhatsmeowBackend) SendText(ctx context.Context, sessionKey string, sessionBlob []byte, externalTarget []byte, text string, plannedMessageID string) ([]byte, error) {
	if text == "" || len([]rune(text)) > 4096 {
		return nil, &BackendError{Kind: ErrInvalidInput, Detail: "invalid text length"}
	}
	sess, err := b.ensureActiveSession(ctx, sessionKey, sessionBlob)
	if err != nil {
		return nil, err
	}
	jid, err := decodeWhatsAppConvID(externalTarget)
	if err != nil {
		return nil, err
	}
	resp, err := sess.client.SendMessage(ctx, jid, &waE2E.Message{
		Conversation: proto.String(text),
	}, whatsAppSendExtra(plannedMessageID)...)
	if err != nil {
		return nil, &BackendError{Kind: ErrUpstream, Detail: "whatsapp send failed"}
	}
	sess.mu.Lock()
	sess.recordDialogLocked(jid, "", time.Now().UnixMilli())
	sess.mu.Unlock()
	return formatWhatsAppMsgID(jid, resp.ID), nil
}

// SendWithAttachments uploads and sends one bounded document/image attachment over WhatsApp.
func (b *WhatsmeowBackend) SendWithAttachments(ctx context.Context, sessionKey string, sessionBlob []byte, externalTarget []byte, text string, attachments []BackendAttachment, plannedMessageID string) ([]byte, error) {
	if len(attachments) == 0 {
		return b.SendText(ctx, sessionKey, sessionBlob, externalTarget, text, plannedMessageID)
	}
	sess, err := b.ensureActiveSession(ctx, sessionKey, sessionBlob)
	if err != nil {
		return nil, err
	}
	jid, err := decodeWhatsAppConvID(externalTarget)
	if err != nil {
		return nil, err
	}
	first := attachments[0]
	mimeType := strings.TrimSpace(first.MediaType)
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	fileName := strings.TrimSpace(first.FileName)
	if fileName == "" {
		fileName = "attachment.bin"
	}
	mediaType := whatsmeow.MediaDocument
	if strings.HasPrefix(mimeType, "image/") {
		mediaType = whatsmeow.MediaImage
	}
	uploaded, err := sess.client.Upload(ctx, first.Data, mediaType)
	if err != nil {
		return nil, &BackendError{Kind: ErrUpstream, Detail: "whatsapp attachment upload failed"}
	}
	var msg *waE2E.Message
	if mediaType == whatsmeow.MediaImage {
		msg = &waE2E.Message{
			ImageMessage: &waE2E.ImageMessage{
				Caption:       proto.String(text),
				Mimetype:      proto.String(mimeType),
				URL:           proto.String(uploaded.URL),
				DirectPath:    proto.String(uploaded.DirectPath),
				MediaKey:      uploaded.MediaKey,
				FileEncSHA256: uploaded.FileEncSHA256,
				FileSHA256:    uploaded.FileSHA256,
				FileLength:    proto.Uint64(uint64(len(first.Data))),
			},
		}
	} else {
		msg = &waE2E.Message{
			DocumentMessage: &waE2E.DocumentMessage{
				Caption:       proto.String(text),
				FileName:      proto.String(fileName),
				Mimetype:      proto.String(mimeType),
				URL:           proto.String(uploaded.URL),
				DirectPath:    proto.String(uploaded.DirectPath),
				MediaKey:      uploaded.MediaKey,
				FileEncSHA256: uploaded.FileEncSHA256,
				FileSHA256:    uploaded.FileSHA256,
				FileLength:    proto.Uint64(uint64(len(first.Data))),
			},
		}
	}
	resp, err := sess.client.SendMessage(ctx, jid, msg, whatsAppSendExtra(plannedMessageID)...)
	if err != nil {
		return nil, &BackendError{Kind: ErrUpstream, Detail: "whatsapp attachment send failed"}
	}
	for _, extra := range attachments[1:] {
		if _, extraErr := b.SendWithAttachments(ctx, sessionKey, sessionBlob, externalTarget, "", []BackendAttachment{extra}, ""); extraErr != nil {
			return nil, extraErr
		}
	}
	return formatWhatsAppMsgID(jid, resp.ID), nil
}
