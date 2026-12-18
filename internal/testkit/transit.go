package testkit

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TransitStub is a loopback stand-in for the two OpenBao/Vault Transit calls pkg/transit makes (GET keys, POST sign) with one ed25519 key of
// version 1. It holds the private key so tests can register its public key in trust roots; a real Transit never releases it.
type TransitStub struct {
	URL, Token string
	Key        ed25519.PrivateKey
	Name       string
	Signs      atomic.Int64
	// Misbehave, when set, rewrites the "vault:v1:<b64>" signature the stub returns.
	Misbehave func(sig string) string
}

func NewTransitStub(t testing.TB, name string, key ed25519.PrivateKey) *TransitStub {
	s := &TransitStub{Token: "stub-token", Key: key, Name: name}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != s.Token {
			http.Error(w, "permission denied", http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/"+s.Name:
			pub := s.Key.Public().(ed25519.PublicKey)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "ed25519", "latest_version": 1,
				"keys": map[string]any{"1": map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub)}}}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/transit/sign/"+s.Name:
			var in struct {
				Input      string `json:"input"`
				KeyVersion int    `json:"key_version"`
			}
			msg, err := []byte(nil), json.NewDecoder(r.Body).Decode(&in)
			if err == nil {
				msg, err = base64.StdEncoding.DecodeString(in.Input)
			}
			if err != nil || in.KeyVersion != 1 {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			s.Signs.Add(1)
			sig := "vault:v1:" + base64.StdEncoding.EncodeToString(ed25519.Sign(s.Key, msg))
			if s.Misbehave != nil {
				sig = s.Misbehave(sig)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"signature": sig}})
		default:
			http.Error(w, "not found: "+strings.TrimPrefix(r.URL.Path, "/"), http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}
