package main

import (
	"context"
	"strings"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"google.golang.org/protobuf/proto"
)

const (
	maxBridgeAttachmentBytes = 1_048_576
	mediaDownloadTimeout     = 20 * time.Second
)

type waMediaMeta struct {
	MediaType  string
	FileName   string
	FileLength uint64
	Caption    string
}

type waMediaDownloader interface {
	DownloadAny(ctx context.Context, msg *waE2E.Message) ([]byte, error)
}

func extractWhatsAppCaption(msg *waE2E.Message) string {
	if msg == nil {
		return ""
	}
	if img := msg.GetImageMessage(); img != nil && img.GetCaption() != "" {
		return img.GetCaption()
	}
	if vid := msg.GetVideoMessage(); vid != nil && vid.GetCaption() != "" {
		return vid.GetCaption()
	}
	if doc := msg.GetDocumentMessage(); doc != nil && doc.GetCaption() != "" {
		return doc.GetCaption()
	}
	return ""
}

func extractWhatsAppMediaMeta(msg *waE2E.Message) *waMediaMeta {
	if msg == nil {
		return nil
	}
	switch {
	case msg.GetImageMessage() != nil:
		img := msg.GetImageMessage()
		return &waMediaMeta{
			MediaType:  firstNonEmpty(img.GetMimetype(), "image/jpeg"),
			FileName:   "image.jpg",
			FileLength: img.GetFileLength(),
			Caption:    img.GetCaption(),
		}
	case msg.GetVideoMessage() != nil:
		vid := msg.GetVideoMessage()
		return &waMediaMeta{
			MediaType:  firstNonEmpty(vid.GetMimetype(), "video/mp4"),
			FileName:   "video.mp4",
			FileLength: vid.GetFileLength(),
			Caption:    vid.GetCaption(),
		}
	case msg.GetAudioMessage() != nil:
		aud := msg.GetAudioMessage()
		name := "audio.ogg"
		if strings.Contains(aud.GetMimetype(), "mpeg") {
			name = "audio.mp3"
		}
		return &waMediaMeta{
			MediaType:  firstNonEmpty(aud.GetMimetype(), "audio/ogg"),
			FileName:   name,
			FileLength: aud.GetFileLength(),
		}
	case msg.GetDocumentMessage() != nil:
		doc := msg.GetDocumentMessage()
		return &waMediaMeta{
			MediaType:  firstNonEmpty(doc.GetMimetype(), "application/octet-stream"),
			FileName:   firstNonEmpty(doc.GetFileName(), "document.bin"),
			FileLength: doc.GetFileLength(),
			Caption:    doc.GetCaption(),
		}
	case msg.GetStickerMessage() != nil:
		stk := msg.GetStickerMessage()
		return &waMediaMeta{
			MediaType:  firstNonEmpty(stk.GetMimetype(), "image/webp"),
			FileName:   "sticker.webp",
			FileLength: stk.GetFileLength(),
		}
	default:
		return nil
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func cloneWhatsAppMessage(msg *waE2E.Message) *waE2E.Message {
	if msg == nil {
		return nil
	}
	cloned, ok := proto.Clone(msg).(*waE2E.Message)
	if !ok {
		return nil
	}
	return cloned
}

func downloadWhatsAppMediaBounded(ctx context.Context, downloader waMediaDownloader, msg *waE2E.Message, meta *waMediaMeta) *BackendAttachment {
	if downloader == nil || msg == nil || meta == nil {
		return nil
	}
	if meta.FileLength > maxBridgeAttachmentBytes {
		return nil
	}
	dctx, cancel := context.WithTimeout(ctx, mediaDownloadTimeout)
	defer cancel()
	data, err := downloader.DownloadAny(dctx, msg)
	if err != nil || len(data) == 0 || len(data) > maxBridgeAttachmentBytes {
		return nil
	}
	return &BackendAttachment{
		MediaType: meta.MediaType,
		FileName:  meta.FileName,
		Data:      data,
	}
}

var _ waMediaDownloader = (*whatsmeow.Client)(nil)
