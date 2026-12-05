# Quickstart: from clone to a refused call

Runs a real gate locally, sends one signed call that is allowed, then replays it and sends one without a caller proof. Both are refused.

**No Rust toolchain?** Each version tag's [GitHub Release](https://github.com/membrane-hq/the-membrane/releases) carries prebuilt `membrane` binaries for Linux and macOS (x86_64 and arm64) with `.sha256` files. Download, verify (`shasum -a 256 -c <file>.sha256`), unpack, and put `membrane` on your `PATH`. The `operator-request` helper used in steps 2 and 4 is not in the archive; with the prebuilt binary, use `membrane init --local-eval` (below) for setup, and build the helper from source for step 4.

Building from source requires Rust (stable), a C toolchain, `git`, `jq` and `curl`. No Docker and no paid API. First build takes one to two minutes.

```bash
# 1. build
git clone https://github.com/membrane-hq/the-membrane.git && cd the-membrane
cargo build --locked -p membrane-cli --bin membrane --example operator-request
export PATH="$PWD/target/debug:$PATH" PILOT_DIR="$(mktemp -d)"

# 2. create operator and caller keys, plus an exact grant for the caller
cargo run --locked -q -p membrane-cli --example operator-request -- setup "$PILOT_DIR"
# Bootstrap only this freshly generated test registry.
membrane registry migrate --to "$PILOT_DIR/registry.yaml"
export GATE_PUBKEY="$(jq -r .operator_pubkey $PILOT_DIR/keys.json)"
export CALLER_PUBKEY="$(jq -r .caller_pubkey $PILOT_DIR/keys.json)"

# 3. issue a 15-minute signed scope and start the gate (mock model, local only)
export NOSTR_NSEC_FILE="$PILOT_DIR/operator.nsec"
membrane iac issue --caller-pubkey "$CALLER_PUBKEY" --scope-id pilot-scope \
  --model sha256:demo-model --ttl-secs 900 --out "$PILOT_DIR/iac.json"
MEMBRANE_DEV_MOCK_MODEL=1 membrane gate start --registry "$PILOT_DIR/registry.yaml" \
  --iac "$PILOT_DIR/iac.json" --listen 127.0.0.1:8787 > "$PILOT_DIR/gate.log" 2>&1 &
until curl -fsS http://127.0.0.1:8787/health >/dev/null; do sleep 1; done

# 4. sign as the caller and send
export NOSTR_NSEC_FILE="$PILOT_DIR/caller.nsec"
echo '{"model":"sha256:demo-model","messages":[{"role":"user","content":"hi"}],"stream":false}' > "$PILOT_DIR/chat.json"
cargo run --locked -q -p membrane-cli --example operator-request -- sign \
  http://127.0.0.1:8787 "$GATE_PUBKEY" "$PILOT_DIR/iac.json" /v1/chat/completions \
  "$PILOT_DIR/chat.json" "$PILOT_DIR/request"
send() { curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8787/v1/chat/completions \
  --header @"$PILOT_DIR/request/headers.txt" --data-binary @"$PILOT_DIR/request/body.json"; }
send   # 200: signed, in scope, receipt written
send   # 403: same proof replayed, refused
```

Expected: `200`, then `403` with `caller authentication failed: replay or replay capacity exceeded`. Sending the scope header with no `X-Membrane-Caller-Proof` is also refused (`missing caller proof`).

Send each signed request within 60 seconds of signing. Each request needs a new proof.

## Faster path: `membrane init --local-eval`

Steps 2 and 3's setup in one command. It generates throwaway operator and caller keys (mode 0600), an exact grant for the caller, runs `registry migrate`, and issues a 15-minute signed scope, all with no relay:

```bash
membrane init --local-eval --dir ./ev      # add --repo owner/name to allow a GitHub repo
NOSTR_NSEC_FILE=./ev/operator.nsec MEMBRANE_DEV_MOCK_MODEL=1 \
  membrane --no-relay gate start --registry ./ev/registry.yaml --iac ./ev/iac.json
```

The output directory carries `LOCAL-EVAL-ONLY.txt` and the registry a `LOCAL-EVAL` header comment: generated test keys, mock model, local bus. Not for production. Then continue at step 4 above. It refuses to overwrite an existing setup.

## Notes

- The initial `registry migrate` records a fresh policy epoch for the generated
  test registry. It is an explicit trust reset, not a routine production update.
  Later updates use `registry apply` with an advancing revision; see
  [policy as code](policy-as-code.md).
- For an automated check with bounded readiness, assertions and cleanup, use
  `bash scripts/evaluate-local.sh` ([evaluation notes](agent-evaluation.md)).

- This quickstart runs without a relay. With no relay listening on the default `ws://127.0.0.1:7777`, `iac issue`, `iac reissue` and `gate start` detect that in about a second, print a one-line notice, and run local-only (events are signed but not published). Pass `--no-relay` (or set `MEMBRANE_NO_RELAY=1`) to choose local mode explicitly and skip the probe. A relay you name with `--relay` is never swapped out silently. A relay adds receipt publishing, ending sessions and evidence export. To run one locally, use the [operator walkthrough](operator-walkthrough.md).
- `MEMBRANE_DEV_MOCK_MODEL=1` returns a canned model reply. It is for local checks only.
- Clean up with `kill %1` and `rm -r "$PILOT_DIR"`.
- Next: [caller identity](caller-identity.md) and the [GitHub connector](github-connector.md).
