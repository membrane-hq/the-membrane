# Membrane gate + model backend (<deploy-host>)

IAC-gated model API proxy on `<deploy-host>` (self-hosted gate). The reference deploy runs a local llama.cpp server as one example backend; any allowed chat/completions-compatible endpoint works.

| Service | Port | Access |
|---------|------|--------|
| model backend (example: llama.cpp) | `8080` | `127.0.0.1` on host (gate only) |
| membrane gate | `8787` | `http://<deploy-host>:8787` (Tailscale) |

## Deploy

1. Create the local signing-key file and `.env` (never commit either). The key
   travels only as a mode-0600 file; it never appears in a flag or an
   environment value:

```bash
doppler run --project <your-project> --config <your-config> -- bash -c '
  printf "%s\n" "$NOSTR_NSEC" > deploy/gate/operator.nsec
  chmod 600 deploy/gate/operator.nsec
'
printf "MEMBRANE_RELAY_URL=wss://relay.example.com\n" > deploy/gate/.env
```

2. Deploy the exact tested gate image. Take the digest-pinned reference
from the signed run manifest of a green pilot run (`run-manifest.json`,
`inputs.gate_image`):

```bash
chmod +x deploy/gate/deploy.sh
MEMBRANE_GATE_IMAGE=ghcr.io/membrane-hq/the-membrane/membrane-gate@sha256:... ./deploy/gate/deploy.sh
```

The host pulls that digest and docker verifies the content against it;
mutable tags are refused. While the ghcr.io package is private, the host
needs `docker login ghcr.io` with a token that can read packages.
`./deploy/gate/deploy.sh --build-local` rebuilds from synced source
instead, for development only; the result is not the tested image.

First run downloads **Qwen2.5-0.5B-Instruct Q4** (~400MB) and pulls the gate image.

## Verify

```bash
curl -s http://<deploy-host>:8787/health | python3 -m json.tool
curl -s http://<deploy-host>:8787/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -H "X-Membrane-IAC: $(python3 -c 'import json; print(json.dumps(json.load(open("/tmp/session-iac.json"))))')" \
  -d '{"model":"qwen2.5-0.5b-instruct","messages":[{"role":"user","content":"membrane gate check"}]}'
```

Use compact JSON (single line) or base64 in `X-Membrane-IAC` — pretty-printed JSON breaks HTTP headers.

On <deploy-host> host, set `MEMBRANE_RELAY_URL=ws://127.0.0.1:7778` for `membrane iac issue` / rollup (the gate container uses `ws://host.docker.internal:7778`).

Each chat request validates session IAC, publishes `membrane.cp.router` (chained via `parent_cp_hash` + Nostr `e` tags), then proxies to the configured model API backend.

For production traffic after the chain has left genesis, issue a fresh session IAC:

```bash
ssh <deploy-host> 'doppler run --project <your-project> --config <your-config> -- \
  /opt/membrane/bin/membrane iac issue \
    --model qwen2.5-0.5b-instruct \
    --ttl-secs 3600 \
    --out /tmp/session-iac.json'
```
