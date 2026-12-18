// Package transit is a dsse.Signer whose Ed25519 key stays in OpenBao (or Vault) Transit, for the evaluation-runner and evaluation-verifier keys
// (key custody decision D8). It speaks the same two calls, with the same checks, as skgate's TransitKeySigner (internal/contract/transit.go),
// skrun's receipt TransitSigner and skil's TransitSigner. skeval shares no code with them; this is a port.
package transit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Signer keeps a runner or verifier key in OpenBao (or Vault) Transit: the private key never exists in the skeval process (decision D8). It speaks
// the same two calls as skgate's TransitKeySigner and skil's TransitSigner, with the mount path configurable:
//
//	GET  {Addr}/v1/{Mount}/keys/{Key}   -> {"data":{"type":"ed25519","keys":{"<version>":{"public_key":"<base64>"}},"latest_version":N}}
//	POST {Addr}/v1/{Mount}/sign/{Key}   {"input":"<base64 message>","key_version":N} -> {"data":{"signature":"vault:v<N>:<base64>"}}
//
// Requests carry the token in X-Vault-Token. Plain http is accepted only to a loopback address (tests, a local agent); anything else must be https.
// The key version is pinned when the signer is created and named in every sign request; an answer for another version, a signature that does not
// verify under the pinned public key, a non-200 answer, an oversized answer or a malformed one is a refusal, never a retry with another key. A Transit
// key rotation therefore needs a new runner/verifier process and a new entry in every consumer's trust roots (rotation overlap), exactly like a file key.
type Signer struct {
	addr, mount, key, token string
	client                  *http.Client
	version                 int
	pub                     ed25519.PublicKey
}

// Config names the Transit key. Token is the OpenBao token (from an environment variable, never a command-line argument).
type Config struct {
	Addr   string
	Mount  string // default "transit"
	Key    string
	Token  string
	Client *http.Client // default: 10 s timeout, no redirects
}

// maxTransitAnswer bounds every answer read from the custody service.
const maxTransitAnswer = 1 << 20

// New fetches the key's metadata, requires an ed25519 key, and pins its latest version and public key.
func New(c Config) (*Signer, error) {
	u, err := url.Parse(strings.TrimRight(c.Addr, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
		return nil, errors.New("transit: the key custody service must be reached over https (plain http only to a loopback address)")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("transit: the address must not carry credentials, a query or a fragment")
	}
	if c.Mount == "" {
		c.Mount = "transit"
	}
	for what, v := range map[string]string{"mount": c.Mount, "key": c.Key} {
		if v == "" || strings.ContainsAny(v, "/?#%\\ ") || v == "." || v == ".." {
			return nil, fmt.Errorf("transit: invalid %s name %q", what, v)
		}
	}
	if strings.TrimSpace(c.Token) == "" {
		return nil, errors.New("transit: a token is required")
	}
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	// never follow a redirect: the token must not travel to another origin
	cc := *client
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t := &Signer{addr: u.String(), mount: c.Mount, key: c.Key, token: strings.TrimSpace(c.Token), client: &cc}
	req, err := http.NewRequest(http.MethodGet, t.endpoint("keys"), nil)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data struct {
			Type          string                     `json:"type"`
			Keys          map[string]json.RawMessage `json:"keys"`
			LatestVersion int                        `json:"latest_version"`
		} `json:"data"`
	}
	if err := t.do(req, &out); err != nil {
		return nil, err
	}
	if out.Data.Type != "ed25519" {
		return nil, fmt.Errorf("transit: key %q has type %q, the key must be ed25519", c.Key, out.Data.Type)
	}
	if out.Data.LatestVersion < 1 {
		return nil, errors.New("transit: the service reported no key version")
	}
	raw, ok := out.Data.Keys[strconv.Itoa(out.Data.LatestVersion)]
	if !ok {
		return nil, errors.New("transit: the service reported no key for its latest version")
	}
	var k struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, errors.New("transit: malformed key entry")
	}
	pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("transit: the service reported a malformed public key")
	}
	t.pub, t.version = ed25519.PublicKey(pub), out.Data.LatestVersion
	return t, nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (t *Signer) endpoint(op string) string {
	return t.addr + "/v1/" + url.PathEscape(t.mount) + "/" + op + "/" + url.PathEscape(t.key)
}

func (t *Signer) do(req *http.Request, out any) error {
	req.Header.Set("X-Vault-Token", t.token)
	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("transit: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxTransitAnswer+1))
	if err != nil {
		return fmt.Errorf("transit: %w", err)
	}
	if len(b) > maxTransitAnswer {
		return errors.New("transit: answer too large")
	}
	if resp.StatusCode != http.StatusOK {
		// the body of an error answer is not echoed: it is not ours to log and it may be large
		return fmt.Errorf("transit: key custody service answered %s", resp.Status)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return errors.New("transit: malformed answer")
	}
	return nil
}

func (t *Signer) Public() ed25519.PublicKey { return t.pub }

// Version is the pinned Transit key version.
func (t *Signer) Version() int { return t.version }

// SignMessage asks Transit to sign msg with the pinned key version and verifies the answer locally.
func (t *Signer) SignMessage(msg []byte) ([]byte, error) {
	body, _ := json.Marshal(map[string]any{"input": base64.StdEncoding.EncodeToString(msg), "key_version": t.version})
	req, err := http.NewRequest(http.MethodPost, t.endpoint("sign"), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := t.do(req, &out); err != nil {
		return nil, err
	}
	parts := strings.SplitN(out.Data.Signature, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" {
		return nil, errors.New("transit: malformed signature")
	}
	if parts[1] != "v"+strconv.Itoa(t.version) {
		return nil, fmt.Errorf("transit: signature made with key version %s, the pinned version is v%d", parts[1], t.version)
	}
	sig, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(t.pub, msg, sig) {
		return nil, errors.New("transit: the signature does not verify under the pinned public key")
	}
	return sig, nil
}
