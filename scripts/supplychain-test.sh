#!/bin/sh
# usage: SKIL_SRC=... SKRUN_SRC=... SKGATE_SRC=... scripts/supplychain-test.sh [go test args after ./e2e]
#
# Runs the end-to-end supply-chain tests (e2e/supplychain_test.go, e2e/supplychain_negative_test.go) in a Linux container with the privileges bubblewrap needs.
# skil, skrun and skgate are BUILT FROM THE GIVEN SOURCE TREES inside the container (no binary from the host), skeval is the working tree of this repo.
#   SKIL_SRC    skil with the Verified Evaluation adapter (evidence emit --verified-evaluation)
#   SKRUN_SRC   skrun with the prlimit resource limits and `exec --evaluation` (execution budget, narrowing)
#   SKGATE_SRC  skgate with the Evaluation Authorization issuer and require_evaluation
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUN=${ADP_TEST_RUN_ID:-$(basename "$0" .sh)-$$}
for v in SKIL_SRC SKRUN_SRC SKGATE_SRC; do
  eval "p=\$$v"
  [ -n "$p" ] && [ -d "$p" ] || { echo "$v must point at a source tree" >&2; exit 2; }
done
if ! docker image inspect skeval-supplychain-test >/dev/null 2>&1; then
  docker build -q --label adp.test.project=adp --label adp.test.run-id=$RUN --label adp.test.lifecycle=ephemeral -t skeval-supplychain-test -f "$ROOT/scripts/Dockerfile.supplychain-test" "$ROOT/scripts" >/dev/null
fi
C=skeval-sc-$$
docker run -d --name "$C" --label adp.test.project=adp --label adp.test.run-id=$RUN --label adp.test.lifecycle=ephemeral --security-opt seccomp=unconfined --security-opt apparmor=unconfined --security-opt systempaths=unconfined \
  --cap-add SYS_ADMIN --pids-limit 8192 --memory 8g skeval-supplychain-test sleep 7200 >/dev/null
trap 'docker rm -f -v "$C" >/dev/null 2>&1' EXIT
ship() { # name dir
  tar -C "$2" --exclude .git --exclude .agents --exclude .claude --exclude .agentic --exclude .github --exclude .codex -c . | docker exec -i "$C" sh -c "mkdir -p /src/$1 && tar -x -C /src/$1 2>/dev/null"
}
ship skil "$SKIL_SRC"; ship skrun "$SKRUN_SRC"; ship skgate "$SKGATE_SRC"; ship skeval "$ROOT"
docker exec "$C" sh -c 'set -e; cd /src/skil && go build -o /usr/local/bin/skil ./cmd/skil; cd /src/skrun && go build -o /usr/local/bin/skrun ./cmd/skrun; cd /src/skgate && go build -o /usr/local/bin/skgate ./cmd/skgate'
docker exec -e SKEVAL_SKIL_BIN=/usr/local/bin/skil -e SKEVAL_SKRUN_BIN=/usr/local/bin/skrun -e SKEVAL_SKGATE_BIN=/usr/local/bin/skgate "$C" \
  sh -c 'cd /src/skeval && go test -count=1 -v "$@"' sh ${@:-./e2e -run "SupplyChain|FailedEvaluation|IncompleteEvaluation|ForeignSigner|AnotherDigest|Replayed|Tampered|SkgateRefuses"}
