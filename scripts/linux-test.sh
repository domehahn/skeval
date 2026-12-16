#!/bin/sh
# usage: scripts/linux-test.sh [go test args]   (default ./...)
# Streams the working tree into the skeval-linux-test image and runs go test there, with the privileges bubblewrap needs.
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUN=${ADP_TEST_RUN_ID:-$(basename "$0" .sh)-$$}
[ $# -eq 0 ] && set -- ./...
tar -C "$ROOT" --exclude .git -c . | docker run --rm -i --label adp.test.project=adp --label adp.test.run-id=$RUN --label adp.test.lifecycle=ephemeral --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --security-opt systempaths=unconfined --cap-add SYS_ADMIN --pids-limit 4096 --memory 6g \
  -e SKEVAL_SKIL_BIN=/usr/local/bin/skil -e SKEVAL_SKRUN_BIN=/usr/local/bin/skrun \
  skeval-linux-test sh -c 'mkdir /src && tar -x -C /src 2>/dev/null && cd /src && go test "$@"' sh "$@"
