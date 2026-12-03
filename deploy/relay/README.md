# Membrane attestation relay (production)

Dedicated [nostr-rs-relay](https://github.com/scsibug/nostr-rs-relay) for The Membrane
attestation bus — **kinds 31990 and 31991 only**. Separate from
[nostr-pop relay](https://github.com/Z0rlord/nostr-pop/tree/main/relay).

| | |
|---|---|
| **Host** | `<deploy-host>` |
| **Port** | `7778` (keep clear of any other relay on `7777`) |
| **Tailnet** | `ws://<deploy-host>:7778` |
| **Public** | `wss://relay.example.com` |
| **Remote path** | `/opt/membrane/relay` |

## Deploy relay

```bash
chmod +x deploy.sh
./deploy.sh              # default: <deploy-host>
./deploy.sh <deploy-host>
```

## Expose wss (Cloudflare Tunnel)

The script uses `docker compose -p membrane` so it does not collide with other
relay stacks on the host at `/opt/membrane/relay` (compose project `relay`, port 7777).

```bash
# From your Doppler project (Cloudflare API token):
cd deploy/relay
doppler run --project <your-project> --config <your-config> -- ./update-tunnel-ingress.sh
```

Or export `CLOUDFLARE_DNS_TOKEN` manually.

## Verify

```bash
curl -s -H 'Accept: application/nostr+json' https://relay.example.com | python3 -m json.tool
curl -s -H 'Accept: application/nostr+json' http://<deploy-host>:7778 | python3 -m json.tool
```

Publish test (whitelisted key only):

```bash
export MEMBRANE_RELAY_URL='wss://relay.example.com'
export NOSTR_NSEC_FILE=/run/secrets/nostr-nsec
cd ../.. && cargo run -- bus publish-test
```

## Client config

```bash
export MEMBRANE_RELAY_URL='wss://relay.example.com'
# tailnet-only:
export MEMBRANE_RELAY_URL='ws://<deploy-host>:7778'
```

## Adding pubkeys

Edit `config.toml` `[authorization].pubkey_whitelist`, then rerun `./deploy.sh`.
