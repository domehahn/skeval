// Package sandbox is the runner's isolation boundary. It does NOT implement isolation: the only production implementation drives skrun's
// sandbox (bubblewrap on linux, Seatbelt on darwin) through its CLI. Anything that cannot give that isolation refuses to run (fail closed).
package sandbox

import (
	"context"
	"time"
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
}

// Result is what the sandbox reports back.
type Result struct {
	ExitCode        int
	TimedOut        bool
	OutputTruncated bool
	Stdout, Stderr  []byte
	Denials         []Denial
	Backend         string
	Bridge          string
	PolicyDigest    string
	ExecutionID     string
	Receipt         []byte // signed execution record, verifiable with the runtime-receipt key
	ArtifactPath    string // path at which the skill sees the artifact
	WorkspacePath   string // path at which the skill sees the workspace
	Duration        time.Duration
}

type Denial struct{ Type, Value, Reason string }

type Sandbox interface {
	// Name identifies the backend for the record.
	Name() string
	// Paths returns where the skill sees the artifact and the workspace (for placeholder substitution) before running.
	Paths(j Job) (artifact, workspace string)
	Run(ctx context.Context, j Job) (*Result, error)
}
