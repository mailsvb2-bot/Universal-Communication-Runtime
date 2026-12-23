package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var waStateEnvelopeMagic = []byte("UCRWAE1\x00")

const waStateKeyLen = 32

func isAllZeroKey(k []byte) bool {
	var acc byte
	for _, b := range k {
		acc |= b
	}
	return acc == 0
}

// ParseStateKeyBytes parses a 32-byte raw key or 64-char hex key and rejects all-zero keys.
func ParseStateKeyBytes(raw []byte) ([waStateKeyLen]byte, error) {
	var out [waStateKeyLen]byte
	if len(raw) == waStateKeyLen {
		if isAllZeroKey(raw) {
			return out, errors.New("state_key_file must not be all-zero")
		}
		copy(out[:], raw)
		return out, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == waStateKeyLen*2 {
		decoded, err := hex.DecodeString(trimmed)
		if err != nil || len(decoded) != waStateKeyLen {
			return out, errors.New("invalid hex state_key_file")
		}
		if isAllZeroKey(decoded) {
			return out, errors.New("state_key_file must not be all-zero")
		}
		copy(out[:], decoded)
		return out, nil
	}
	return out, fmt.Errorf("state_key_file must be %d raw bytes or %d hex chars", waStateKeyLen, waStateKeyLen*2)
}

// DeriveStateKeyFromHMAC derives a dedicated 32-byte AES-256-GCM at-rest state key
// using domain-separated HMAC-SHA256 when no explicit state_key_file is configured.
func DeriveStateKeyFromHMAC(hmacSecret []byte) [waStateKeyLen]byte {
	var out [waStateKeyLen]byte
	mac := hmac.New(sha256.New, hmacSecret)
	mac.Write([]byte("UCR-WHATSAPP-STATE-AT-REST-V1"))
	copy(out[:], mac.Sum(nil))
	return out
}

func sealStateBlob(key [waStateKeyLen]byte, aad string, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(waStateEnvelopeMagic)+len(nonce)+len(plaintext)+aead.Overhead())
	out = append(out, waStateEnvelopeMagic...)
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plaintext, []byte(aad))
	return out, nil
}

func openStateBlob(key [waStateKeyLen]byte, aad string, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	minLen := len(waStateEnvelopeMagic) + aead.NonceSize() + aead.Overhead()
	if len(ciphertext) < minLen || !bytes.Equal(ciphertext[:len(waStateEnvelopeMagic)], waStateEnvelopeMagic) {
		return nil, errors.New("invalid encrypted state envelope")
	}
	nonceStart := len(waStateEnvelopeMagic)
	nonceEnd := nonceStart + aead.NonceSize()
	nonce := ciphertext[nonceStart:nonceEnd]
	body := ciphertext[nonceEnd:]
	plain, err := aead.Open(nil, nonce, body, []byte(aad))
	if err != nil {
		return nil, errors.New("decrypt state envelope failed")
	}
	return plain, nil
}

func writeEncryptedFileAtomic(targetPath string, key [waStateKeyLen]byte, aad string, plaintext []byte) error {
	sealed, err := sealStateBlob(key, aad, plaintext)
	if err != nil {
		return err
	}
	dir := filepath.Dir(targetPath)
	f, err := os.CreateTemp(dir, ".wa-enc-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(sealed); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, targetPath)
}

func readEncryptedFile(targetPath string, key [waStateKeyLen]byte, aad string) ([]byte, error) {
	raw, err := os.ReadFile(targetPath)
	if err != nil {
		return nil, err
	}
	return openStateBlob(key, aad, raw)
}
