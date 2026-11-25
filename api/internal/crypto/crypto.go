package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// Formato armazenado: v1.<iv>.<authTag>.<ciphertext> (base64url).
	// Compatível com o formato anterior em Node.js (AES-256-GCM, IV de 12 bytes, tag de 16 bytes).
	secretVersion  = "v1"
	gcmNonceSize   = 12
	gcmTagSize     = 16
	tokenPrefixTag = "wdn_"
)

type SecretBox struct {
	key []byte
}

func NewSecretBox(key []byte) *SecretBox {
	if len(key) == 0 {
		return &SecretBox{}
	}
	cp := make([]byte, len(key))
	copy(cp, key)
	return &SecretBox{key: cp}
}

func (b *SecretBox) Configured() bool {
	return b != nil && len(b.key) == 32
}

func (b *SecretBox) Encrypt(plain string) (string, error) {
	if !b.Configured() {
		return "", errors.New("ENCRYPTION_KEY não configurada; necessária para armazenar webhooks de alerta")
	}

	block, err := aes.NewCipher(b.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	iv := make([]byte, gcmNonceSize)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}

	// Go concatena ciphertext || tag; separamos para preservar v1.<iv>.<tag>.<ciphertext>.
	sealed := gcm.Seal(nil, iv, []byte(plain), nil)
	ciphertext := sealed[:len(sealed)-gcmTagSize]
	tag := sealed[len(sealed)-gcmTagSize:]

	enc := base64.RawURLEncoding.EncodeToString
	return strings.Join([]string{secretVersion, enc(iv), enc(tag), enc(ciphertext)}, "."), nil
}

func (b *SecretBox) Decrypt(stored string) (string, error) {
	if !b.Configured() {
		return "", errors.New("ENCRYPTION_KEY não configurada; necessária para ler webhooks de alerta")
	}

	parts := strings.Split(stored, ".")
	if len(parts) != 4 || parts[0] != secretVersion || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", errors.New("formato de segredo criptografado inválido")
	}

	dec := base64.RawURLEncoding.DecodeString
	iv, err := dec(parts[1])
	if err != nil || len(iv) != gcmNonceSize {
		return "", errors.New("formato de segredo criptografado inválido")
	}
	tag, err := dec(parts[2])
	if err != nil || len(tag) != gcmTagSize {
		return "", errors.New("formato de segredo criptografado inválido")
	}
	ciphertext, err := dec(parts[3])
	if err != nil {
		return "", errors.New("formato de segredo criptografado inválido")
	}

	block, err := aes.NewCipher(b.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	combined := make([]byte, 0, len(ciphertext)+len(tag))
	combined = append(combined, ciphertext...)
	combined = append(combined, tag...)

	plain, err := gcm.Open(nil, iv, combined, nil)
	if err != nil {
		return "", fmt.Errorf("falha ao descriptografar segredo: %w", err)
	}
	return string(plain), nil
}

func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func GenerateIngestToken() (rawToken, prefix, hash string, err error) {
	buf := make([]byte, 24)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	rawToken = tokenPrefixTag + base64.RawURLEncoding.EncodeToString(buf)
	prefix = rawToken[:12]
	hash = HashToken(rawToken)
	return rawToken, prefix, hash, nil
}

func GenerateUserAPIToken() (rawToken, prefix, hash string, err error) {
	buf := make([]byte, 24)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	rawToken = "wdn_u_" + base64.RawURLEncoding.EncodeToString(buf)
	prefix = rawToken[:14]
	hash = HashToken(rawToken)
	return rawToken, prefix, hash, nil
}

func GenerateSessionToken() (rawToken, hash string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	rawToken = base64.RawURLEncoding.EncodeToString(buf)
	hash = HashToken(rawToken)
	return rawToken, hash, nil
}

func GenerateRandomBase64URL(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
