package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// trustFiles are the operator inputs skgate --production needs: a root-signed trust registry, the pinned root key and the state file. Production
// never takes trusted keys from the policy file.
type trustFiles struct{ bundle, roots, state string }

func (f trustFiles) args() []string {
	return []string{"--trust-bundle", f.bundle, "--trust-root-key-file", f.roots, "--trust-state", f.state, "--trust-genesis"}
}

// writeTrustBundle signs a genesis registry (version 1) with a fresh root key. trusted and approvers are key objects as in the policy.
func writeTrustBundle(t *testing.T, dir string, trusted, approvers []map[string]any) trustFiles {
	t.Helper()
	rpub, rpriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	b := map[string]any{"schema_version": "skgate.trust-registry/v1", "version": 1, "previous_digest": "",
		"issued_at": now.Add(-time.Hour).UTC().Format(time.RFC3339), "expires_at": now.Add(24 * time.Hour).UTC().Format(time.RFC3339), "trusted_keys": trusted}
	if len(approvers) > 0 {
		b["approver_keys"] = approvers
	}
	payload, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	const pt = "application/vnd.skgate.trust-registry.v1+json"
	sig := ed25519.Sign(rpriv, []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(pt), pt, len(payload), payload)))
	env, _ := json.Marshal(map[string]any{"payloadType": pt, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": "root", "sig": base64.StdEncoding.EncodeToString(sig)}}})
	f := trustFiles{bundle: filepath.Join(dir, "trust-bundle.json"), roots: filepath.Join(dir, "trust-roots"), state: filepath.Join(dir, "trust-state.json")}
	if err := os.WriteFile(f.bundle, env, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.roots, []byte(hex.EncodeToString(rpub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}
