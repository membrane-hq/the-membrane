#!/usr/bin/env bash
# Add grasp.example.com → localhost:7334 to your Cloudflare Tunnel.
#
# Requires CLOUDFLARE_DNS_TOKEN (or CLOUDFLARE_API_TOKEN).
# Usage: doppler run -- ./update-tunnel-ingress.sh
set -euo pipefail

TOKEN="${CLOUDFLARE_DNS_TOKEN:-${CLOUDFLARE_API_TOKEN:-}}"
TUNNEL_ID="${CLOUDFLARE_TUNNEL_ID:?set CLOUDFLARE_TUNNEL_ID}"
ACCOUNT_ID="${CLOUDFLARE_ACCOUNT_ID:?set CLOUDFLARE_ACCOUNT_ID}"
ZONE_ID="${CLOUDFLARE_ZONE_ID:?set CLOUDFLARE_ZONE_ID}"
GRASP_HOST="${MEMBRANE_GRASP_HOST:-grasp.example.com}"
GRASP_PORT="${MEMBRANE_GRASP_PORT:-7334}"

if [[ -z "$TOKEN" ]]; then
  echo "ERROR: CLOUDFLARE_DNS_TOKEN or CLOUDFLARE_API_TOKEN required"
  exit 1
fi

echo "==> Fetching current tunnel ${TUNNEL_ID} configuration..."
curl -sS -H "Authorization: Bearer $TOKEN" \
  "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/cfd_tunnel/${TUNNEL_ID}/configurations" \
  -o /tmp/cf-tunnel-current.json

python3 - /tmp/cf-tunnel-current.json /tmp/cf-tunnel-merged.json "$GRASP_HOST" "$GRASP_PORT" <<'PY'
import json, sys
src, dst, host, port = sys.argv[1:5]
data = json.load(open(src))
cfg = data.get("result", {}).get("config", {})
ingress = cfg.get("ingress", [])
service = f"http://localhost:{port}"
filtered = [r for r in ingress if r.get("hostname") != host]
catch = [r for r in filtered if "hostname" not in r]
rest = [r for r in filtered if "hostname" in r]
rest.insert(0, {"hostname": host, "service": service})
if not catch:
    catch = [{"service": "http_status:404"}]
merged = {"config": {"ingress": rest + catch}}
json.dump(merged, open(dst, "w"))
print(f"merged ingress: {host} -> {service}")
PY

echo "==> Updating tunnel ingress..."
HTTP=$(curl -sS -o /tmp/cf-tunnel-resp.json -w "%{http_code}" \
  -X PUT \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/cfd_tunnel/${TUNNEL_ID}/configurations" \
  -d @/tmp/cf-tunnel-merged.json)

if [[ "$HTTP" != "200" ]]; then
  echo "ERROR: Cloudflare API returned HTTP $HTTP"
  python3 -m json.tool /tmp/cf-tunnel-resp.json || cat /tmp/cf-tunnel-resp.json
  exit 1
fi

echo "==> Tunnel ingress updated."

TARGET="${TUNNEL_ID}.cfargotunnel.com"
echo "==> DNS CNAME membrane-grasp (zone ${ZONE_ID})..."
DNS_RESP=$(curl -sS -X POST "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/dns_records" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"type\":\"CNAME\",\"name\":\"membrane-grasp\",\"content\":\"${TARGET}\",\"proxied\":true}")
python3 -c "
import json, sys
d = json.loads(sys.argv[1])
if d.get('success'):
    print('  membrane-grasp: ok')
else:
    errors = d.get('errors') or []
    msg = errors[0].get('message', 'failed') if errors else 'failed'
    if 'already exists' in msg.lower():
        print('  membrane-grasp: already exists (ok)')
    else:
        print('  membrane-grasp:', msg)
        sys.exit(1)
" "$DNS_RESP"

echo ""
echo "Verify:"
echo "  curl -s -H 'Accept: application/nostr+json' https://${GRASP_HOST} | python3 -m json.tool"
