package crypto

import (
	"crypto/rand"
	"strings"
	"testing"
)

func TestSecretBoxRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	box := NewSecretBox(key)
	if !box.Configured() {
		t.Fatal("expected box to be configured")
	}

	original := "https://discord.com/api/webhooks/123456789/secret-token-value"
	enc, err := box.Encrypt(original)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !strings.HasPrefix(enc, "v1.") || len(strings.Split(enc, ".")) != 4 {
		t.Fatalf("unexpected format: %q", enc)
	}

	dec, err := box.Decrypt(enc)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if dec != original {
		t.Fatalf("got %q, want %q", dec, original)
	}
}

func TestSecretBoxUnconfigured(t *testing.T) {
	box := NewSecretBox(nil)
	if box.Configured() {
		t.Fatal("expected box to be unconfigured")
	}
	if _, err := box.Encrypt("hello"); err == nil {
		t.Fatal("expected error when unconfigured")
	}
}

func TestGenerateIngestToken(t *testing.T) {
	raw, prefix, hash, err := GenerateIngestToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, "wdn_") {
		t.Fatalf("expected wdn_ prefix, got %q", raw)
	}
	if prefix != raw[:12] {
		t.Fatalf("prefix mismatch: %q vs %q", prefix, raw[:12])
	}
	if hash != HashToken(raw) || len(hash) != 64 {
		t.Fatalf("invalid hash: %q", hash)
	}
}
