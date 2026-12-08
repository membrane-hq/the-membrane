# MCP adapter deployment

Packaging for `membrane-mcp`, the OAuth-protected MCP adapter that sits in
front of an operator-run Membrane gate. The full operator guide is
`docs/mcp-chatgpt.md`.

- `membrane-mcp.service` — systemd unit. Starts after `membrane-gate.service`
  and runs `membrane-mcp check` before every start, so a stale config, a
  loose file mode or a dead gate keeps the adapter down.
- `install.sh` — installs the binary, creates the `membrane` user and the
  `/etc/membrane-mcp` and `/var/lib/membrane-mcp` directories, and forces
  secret files to mode 0600. It enables and starts nothing.

```
sudo ./install.sh target/release/membrane-mcp
# place caller.key, iac.json, jwks.json in /etc/membrane-mcp, then:
membrane-mcp gen-config ... --out /etc/membrane-mcp/adapter.yaml
membrane-mcp check --config /etc/membrane-mcp/adapter.yaml
sudo systemctl enable --now membrane-gate membrane-mcp
```
