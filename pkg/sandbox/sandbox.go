// Package sandbox is the runner's isolation boundary. It does NOT implement isolation: the only production implementation drives skrun's
// sandbox (bubblewrap on linux, Seatbelt on darwin) through its CLI. Anything that cannot give that isolation refuses to run (fail closed).
package sandbox

import (
	"context"
	"time"

	"github.com/domehahn/skeval/pkg/observe"
)

// Job is one command to run against a read-only artifact tree with a runner-owned workspace.
type Job struct {
	ArtifactDir    string // unpacked artifact tree, bound read-only
	ArtifactDigest string // tree digest the sandbox must bind
	PackageDigest  string
	PackageArchive string // optional archive path: skrun re-verifies the archive-to-tree mapping
	Workspace      string // runner-owned scratch directory
	Command        string // basename allowed by policy
	Args           []string
	WorkspaceWrite bool
	TimeoutSeconds int
	MaxMemoryMB    int
	MaxPIDs        int
	MaxOutputBytes int64

	// Native evaluation mode: the skrun-audience Evaluation Authorization (DSSE json) the runner verified, its id and digest, and the grant the runner
	// derived from it (the adapter refuses a job above the grant; skrun re-verifies everything itself).
	Authorization       []byte
	AuthorizationID     string
	AuthorizationDigest string
	Grant               Grant
}

// Grant is the part of the authorization's capabilities the adapter needs to predict what skrun enforces.
type Grant struct {
	TimeoutSeconds, MaxMemoryMB, MaxPIDs, MaxCPUSeconds int
	MaxOutputBytes                                      int64
	WorkspaceWrite                                      bool
	// Executables are the binaries the authorization pins (base name and sha256): the receipt must show that skrun started exactly one of them.
	Executables []Pin
}

// Pin pins one executable.
type Pin struct{ Name, SHA256 string }

// Result is what the sandbox reports back.
type Result struct {
	ExitCode        int
	TimedOut        bool
	OutputTruncated bool
	Stdout, Stderr  []byte
	// Processes is the wrapper's process count probe (nil: not observed).
	Processes    *observe.Processes
	Denials      []Denial
	Backend      string
	Bridge       string
	PolicyDigest string
	ExecutionID  string
	// AuthorizationID/Digest are what skrun's signed receipt says authorized the run.
	AuthorizationID, AuthorizationDigest string
	Receipt                              []byte // signed execution record, verifiable with the runtime-receipt key
	ArtifactPath                         string // path at which the skill sees the artifact
	WorkspacePath                        string // path at which the skill sees the workspace
	Duration                             time.Duration
}

type Denial struct{ Type, Value, Reason string }

type Sandbox interface {
	// Name identifies the backend for the record.
	Name() string
	// Bridge names how the sandbox is driven; only BridgeNative is accepted by the verifier (the fake test sandbox reports its own name).
	Bridge() string
	// Paths returns where the skill sees the artifact and the workspace (for placeholder substitution) before running.
	Paths(j Job) (artifact, workspace string)
	Run(ctx context.Context, j Job) (*Result, error)
}
