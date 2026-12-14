package httpapi

import (
	"testing"

	"warden/api/internal/crypto"
	"warden/api/internal/posture"
	"warden/api/internal/store/sqlc"
)

func TestParseProjectTargetEnums(t *testing.T) {
	if env, ok := parseTargetEnvironment("PRODUCTION"); !ok || env != sqlc.TargetEnvironmentProduction {
		t.Fatalf("parseTargetEnvironment(PRODUCTION) = %q, %v", env, ok)
	}
	if _, ok := parseTargetEnvironment("dev"); ok {
		t.Fatalf("expected invalid environment to fail")
	}
	if prof, ok := parseTargetScanProfile("zap_baseline"); !ok || prof != sqlc.TargetScanProfileZapBaseline {
		t.Fatalf("parseTargetScanProfile(zap_baseline) = %q, %v", prof, ok)
	}
	if _, ok := parseTargetScanProfile("full_attack"); ok {
		t.Fatalf("expected invalid profile to fail")
	}
	if method, ok := parseTargetVerificationMethod("well_known"); !ok || method != sqlc.TargetVerificationMethodWellKnown {
		t.Fatalf("parseTargetVerificationMethod(well_known) = %q, %v", method, ok)
	}
}

func TestEncryptTargetAuthConfig(t *testing.T) {
	srvNoKey := &Server{}
	if _, _, err := srvNoKey.encryptTargetAuthConfig(&posture.AuthConfig{HeaderName: "Authorization", HeaderValue: "Bearer secret"}); err == nil {
		t.Fatalf("expected error when ENCRYPTION_KEY is not configured")
	}

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	srv := &Server{secrets: crypto.NewSecretBox(key)}

	enc, hint, err := srv.encryptTargetAuthConfig(&posture.AuthConfig{HeaderName: "Authorization", HeaderValue: "Bearer secret-token"})
	if err != nil {
		t.Fatalf("encryptTargetAuthConfig error = %v", err)
	}
	if enc == nil || *enc == "" {
		t.Fatalf("expected non-empty encrypted auth config")
	}
	if hint == nil || *hint != "Authorization header configured" {
		t.Fatalf("unexpected hint: %v", hint)
	}
	if *enc == "Bearer secret-token" {
		t.Fatalf("expected ciphertext, not plaintext")
	}

	// Never expose encrypted value in DTO.
	dto := toProjectTargetDTO(sqlc.ProjectTarget{
		AuthConfigEncrypted: enc,
		AuthConfigHint:      hint,
		VerificationToken:   "abc123",
	})
	if !dto.HasAuthConfig || dto.VerificationRecord != "warden-verify=abc123" {
		t.Fatalf("unexpected target DTO: %+v", dto)
	}
}
