package e2e

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// transitKeys is a loopback stand-in for the two OpenBao Transit calls skgate makes (GET keys/<name>, POST sign/<name>) with SEVERAL ed25519 keys
// of version 1 at one address: `skgate serve --production` takes the decision key and the evaluation-authorizer key from the same Transit
// (`--decision-key-transit`, `--evaluation-authorizer-key-transit-key`) and refuses file keys. It holds the private keys so the tests can register
// the public halves in the skeval trust roots; a real Transit never releases them. Test-local throw-away keys, never a production root.
type transitKeys struct {
	URL, Token string
}

func newTransitKeys(t *testing.T, keys map[string]ed25519.PrivateKey) *transitKeys {
	t.Helper()
	s := &transitKeys{Token: "transit-stub-token"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != s.Token {
			http.Error(w, "permission denied", http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/transit/keys/"):
			k, ok := keys[strings.TrimPrefix(r.URL.Path, "/v1/transit/keys/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			pub := k.Public().(ed25519.PublicKey)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "ed25519", "latest_version": 1,
				"keys": map[string]any{"1": map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub)}}}})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/transit/sign/"):
			k, ok := keys[strings.TrimPrefix(r.URL.Path, "/v1/transit/sign/")]
			var in struct {
				Input      string `json:"input"`
				KeyVersion int    `json:"key_version"`
			}
			msg, err := []byte(nil), json.NewDecoder(r.Body).Decode(&in)
			if err == nil {
				msg, err = base64.StdEncoding.DecodeString(in.Input)
			}
			if !ok || err != nil || (in.KeyVersion != 0 && in.KeyVersion != 1) {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(ed25519.Sign(k, msg))}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}
