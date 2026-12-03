// Package secret holds the instance key: it encrypts secrets at rest with
// AES-256-GCM and derives keys for signing.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// Key is the 32-byte instance key.
type Key struct {
	aead cipher.AEAD
	raw  [32]byte
	// legacy, when set, lets Open fall back to a value sealed without a
	// context, and counts how often it did; only WithLegacy sets it.
	legacy *atomic.Int64
}

// LoadOrCreate reads the key file, or generates one with mode 0600 when it
// does not exist. The file holds 32 raw bytes or 64 hex characters.
func LoadOrCreate(path string) (*Key, bool, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path from the operator's own environment
	if errors.Is(err, os.ErrNotExist) {
		k, raw, err := Generate()
		if err != nil {
			return nil, false, err
		}
		if err := WriteFile(path, raw); err != nil {
			return nil, false, err
		}
		return k, true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read secret key: %w", err)
	}
	if s := strings.TrimSpace(string(b)); len(s) == 64 {
		if raw, err := hex.DecodeString(s); err == nil {
			k, err := New(raw)
			return k, false, err
		}
	}
	k, err := New(b)
	return k, false, err
}

// Generate returns a new random key and its raw bytes.
func Generate() (*Key, []byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, nil, err
	}
	k, err := New(raw)
	return k, raw, err
}

// WriteFile writes a key file (hex, mode 0600), creating its directory.
// It refuses to overwrite an existing file.
func WriteFile(path string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- path from the operator's own environment
	if err != nil {
		return fmt.Errorf("write secret key: %w", err)
	}
	if _, err := f.WriteString(hex.EncodeToString(raw) + "\n"); err != nil {
		_ = f.Close()
		return fmt.Errorf("write secret key: %w", err)
	}
	return f.Close()
}

// New builds a key from 32 raw bytes.
func New(raw []byte) (*Key, error) {
	if len(raw) != 32 {
		return nil, fmt.Errorf("secret key must be 32 bytes or 64 hex characters, got %d bytes", len(raw))
	}
	k := &Key{}
	copy(k.raw[:], raw)
	enc := k.derive("encryption")
	block, err := aes.NewCipher(enc)
	if err != nil {
		return nil, err
	}
	k.aead, err = cipher.NewGCM(block)
	return k, err
}

// Token is a stable secret for purpose, derived from the key: the same on
// every start, different on every instance, and new after a key rotation.
func (k *Key) Token(purpose string) string {
	return hex.EncodeToString(k.derive("token " + purpose))
}

func (k *Key) derive(purpose string) []byte {
	m := hmac.New(sha256.New, k.raw[:])
	m.Write([]byte("tlswatch " + purpose))
	return m.Sum(nil)
}

// Seal encrypts plaintext for the place named by context (a table and
// column, a settings key), which is bound to the ciphertext as additional
// data: a sealed value moved to another place no longer opens. The nonce
// is prepended.
func (k *Key) Seal(context string, plaintext []byte) []byte {
	nonce := make([]byte, k.aead.NonceSize(), k.aead.NonceSize()+len(plaintext)+k.aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return k.aead.Seal(nonce, nonce, plaintext, []byte(context))
}

// Open decrypts what Seal produced for context. A value sealed for another
// context, or without one, does not open.
func (k *Key) Open(context string, sealed []byte) ([]byte, error) {
	n := k.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("ciphertext too short")
	}
	pt, err := k.aead.Open(nil, sealed[:n], sealed[n:], []byte(context))
	if err != nil && context != "" && k.legacy != nil {
		if pt, err = k.aead.Open(nil, sealed[:n], sealed[n:], nil); err == nil {
			k.legacy.Add(1)
		}
	}
	return pt, err
}

// WithLegacy returns the key for re-sealing: its Open also opens a value
// sealed by a build before contexts existed (no additional data). Only a
// key rotation, a restore and the upgrade at start use it, each re-sealing
// what it opens with its context.
func (k *Key) WithLegacy() *Key {
	c := *k
	c.legacy = new(atomic.Int64)
	return &c
}

// LegacyOpened returns how many values a key from WithLegacy opened only
// without a context.
func (k *Key) LegacyOpened() int64 {
	if k.legacy == nil {
		return 0
	}
	return k.legacy.Load()
}
