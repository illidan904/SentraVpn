package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// PanelCredentials holds decrypted credentials for a donated VPN panel.
// Never log or serialize this struct in error output.
type PanelCredentials struct {
	Username  string `json:"username,omitempty"`
	Password  string `json:"password,omitempty"`
	APIKey    string `json:"api_key,omitempty"`
	AdminPath string `json:"admin_path,omitempty"`
	AdminUUID string `json:"admin_uuid,omitempty"`
}

func deriveVaultAESKey(vaultKey string) ([]byte, error) {
	clean := strings.TrimSpace(vaultKey)
	if len(clean) < 16 {
		return nil, errors.New("PANEL_VAULT_KEY must be at least 16 characters")
	}
	sum := sha256.Sum256([]byte(clean))
	return sum[:], nil
}

// EncryptPanelCredentials encrypts panel credentials using AES-256-GCM in the
// cross-runtime format `v1:<base64url(iv)>:<base64url(ciphertext+tag)>` matching
// cloudflare-worker/src/panelVault.ts.
func EncryptPanelCredentials(creds PanelCredentials, vaultKey string) (string, error) {
	key, err := deriveVaultAESKey(vaultKey)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	plaintext, err := json.Marshal(creds)
	if err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nil, iv, plaintext, nil)
	return "v1:" + base64.RawURLEncoding.EncodeToString(iv) + ":" + base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

// DecryptPanelCredentials decrypts an AES-256-GCM credential blob stored in Turso.
func DecryptPanelCredentials(encryptedBlob, vaultKey string) (PanelCredentials, error) {
	var out PanelCredentials
	parts := strings.Split(strings.TrimSpace(encryptedBlob), ":")
	if len(parts) != 3 || parts[0] != "v1" || parts[1] == "" || parts[2] == "" {
		return out, errors.New("malformed encrypted panel credentials payload")
	}
	key, err := deriveVaultAESKey(vaultKey)
	if err != nil {
		return out, err
	}
	iv, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(iv) != 12 {
		return out, errors.New("invalid AES-256-GCM IV")
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return out, errors.New("invalid AES-256-GCM ciphertext encoding")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return out, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return out, err
	}
	plaintext, err := gcm.Open(nil, iv, ciphertext, nil)
	if err != nil {
		return out, errors.New("failed to decrypt panel credentials (bad key or tampered payload)")
	}
	if err := json.Unmarshal(plaintext, &out); err != nil {
		return out, errors.New("invalid decrypted credentials JSON")
	}
	return out, nil
}

var forbiddenPanelPaths = []*regexp.Regexp{
	regexp.MustCompile(`(?i)/apply(?:/|$)`),
	regexp.MustCompile(`(?i)/restart(?:/|$)`),
	regexp.MustCompile(`(?i)/core/restart`),
	regexp.MustCompile(`(?i)/server/restart`),
	regexp.MustCompile(`(?i)/xray/config`),
	regexp.MustCompile(`(?i)/api/core/config`),
	regexp.MustCompile(`(?i)/panel/api/inbounds/add(?:/|$)`),
	regexp.MustCompile(`(?i)/panel/api/inbounds/update(?:/|$)`),
	regexp.MustCompile(`(?i)/panel/api/inbounds/del/\d+`),
	regexp.MustCompile(`(?i)/panel/api/inbounds/resetAll`),
	regexp.MustCompile(`(?i)/panel/setting/update`),
	regexp.MustCompile(`(?i)/api/v2/admin/config`),
	regexp.MustCompile(`(?i)/api/v2/admin/all-configs`),
}

// AssertNonDestructivePanelRequest guarantees that Go panel adapters NEVER call
// inbound mutation, Xray config edit, or apply/restart endpoints.
func AssertNonDestructivePanelRequest(method string, u *url.URL) error {
	path := u.Path
	for _, re := range forbiddenPanelPaths {
		if re.MatchString(path) {
			return fmt.Errorf("blocked forbidden destructive panel endpoint: %s %s", method, path)
		}
	}
	upper := strings.ToUpper(strings.TrimSpace(method))
	if (upper == "POST" || upper == "PUT" || upper == "PATCH" || upper == "DELETE") &&
		strings.HasPrefix(strings.ToLower(path), "/api/inbounds") {
		return fmt.Errorf("blocked mutating inbound endpoint: %s %s", upper, path)
	}
	return nil
}

// ValidatePanelExternalURL validates scheme and blocks SSRF loopback/private/metadata targets.
// Set allowLoopbackForTests=true strictly in httptest unit tests.
func ValidatePanelExternalURL(raw string, allowLoopbackForTests bool) (*url.URL, error) {
	cleaned := strings.TrimSpace(raw)
	u, err := url.Parse(cleaned)
	if err != nil {
		return nil, fmt.Errorf("invalid panel URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported panel URL scheme: %s", u.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return nil, errors.New("panel URL missing hostname")
	}
	if !allowLoopbackForTests {
		if host == "localhost" || host == "0.0.0.0" || host == "::1" ||
			strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
			strings.HasSuffix(host, ".internal") || host == "metadata.google.internal" {
			return nil, fmt.Errorf("blocked internal panel host: %s", host)
		}
		if ip := net.ParseIP(host); ip != nil {
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
				ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
				return nil, fmt.Errorf("blocked private/loopback panel IP: %s", host)
			}
		}
	}
	return u, nil
}
