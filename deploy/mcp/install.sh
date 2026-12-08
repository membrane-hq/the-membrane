#!/usr/bin/env bash
# Install the Membrane MCP adapter next to an operator-run gate.
# Creates the service user, directories and file modes; it does not enable
# or start anything. Enablement is the operator's deliberate step.
set -euo pipefail

BIN_SRC="${1:?usage: install.sh /path/to/membrane-mcp-binary}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

id membrane &>/dev/null || useradd --system --shell /usr/sbin/nologin membrane

install -m 0755 "$BIN_SRC" /usr/bin/membrane-mcp
install -d -m 0750 -o membrane -g membrane /etc/membrane-mcp
install -d -m 0750 -o membrane -g membrane /var/lib/membrane-mcp

# Secrets land here by hand (caller key, IAC, pinned JWKS). Force the modes
# the adapter's `check` enforces, for anything already present.
for f in /etc/membrane-mcp/caller.key /etc/membrane-mcp/iac.json /etc/membrane-mcp/jwks.json; do
  [[ -f "$f" ]] && chmod 0600 "$f" && chown membrane:membrane "$f" || true
done

install -m 0644 "$(dirname "$0")/membrane-mcp.service" /etc/systemd/system/membrane-mcp.service
systemctl daemon-reload

echo "installed. next: gen-config, review, 'membrane-mcp check', then"
echo "systemctl enable --now membrane-gate membrane-mcp when you are ready."
