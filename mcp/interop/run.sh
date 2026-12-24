#!/bin/sh
# The interoperability check: the upstream own client code drives this server.
#
# The client is the upstream demo, vendored with three documented edits (see
# the header of client-demo.upstream.mjs). Every check it makes is the
# upstream own.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
server=${1:-"$root/target/debug/zword-receipts-mcp"}

if [ ! -x "$server" ]; then
  echo "the server is not built: cargo build -p zword-receipts-mcp" >&2
  exit 1
fi

# The demo writes its own chain in the working directory, so the working
# directory is a scratch one.
work=$(mktemp -d)
cd "$work"

# The server runs with its default surface: the upstream's own three tools.
# The graph is additive and stays off until it is asked for, so the upstream's
# client never meets a tool it does not know.
RECEIPTS_SERVER_CMD="$server" \
EXPECT_SERVER_NAME=zword-receipts-mcp \
MCP_RECEIPT_SECRET=zword-receipts-interop-secret \
exec node "$here/client-demo.upstream.mjs"