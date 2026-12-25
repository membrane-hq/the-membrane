# Connect your Membrane to ChatGPT

Operators run their own Membrane gate, their own OAuth-protected MCP
adapter, and their own network route. ChatGPT connects only to the
operator's adapter endpoint. There is no public hosted gate.

The request path is:

```
ChatGPT -> OAuth-protected MCP adapter -> Membrane gate -> downstream tool
```

The adapter is the OAuth boundary. It validates the bearer token, checks the
issuer, audience, subject, scope and signature, then maps the one approved
subject to the configured caller identity and signs each downstream call
with that caller's key.

The gate is the authorization boundary. It verifies the caller proof and
applies the operator's grant. The adapter's OAuth login does not replace the
gate's policy check.

This was proven end to end on 2026-11-10: ChatGPT on a Free account
connected to an operator-run adapter and read one GitHub issue through a
Membrane gate, with the gate journal recording the allowed call and the idle
sever 319 seconds later. The adapter that proof used was private prototype
code; the shipped adapter in `membrane-mcp/` is the supported build, with
the integration tests described below.

## 1. Run the gate

Run the gate on infrastructure you control.

- Keep the gate listener on loopback unless your deployment explicitly
  requires another operator-owned path.
- Keep the gate's downstream credential in a gate-owned file, mode 0600.
- Leave the gate service disabled at boot until you are ready to run it.

## 2. Configure OAuth

Use an OAuth issuer that supports resource indicators and RS256 access
tokens. The proof run used Auth0 with:

- one owner-only login subject;
- one resource URL for the MCP endpoint;
- one read scope, `issue:read`;
- RS256 access-token validation;
- a public OAuth client using PKCE with token endpoint authentication
  method `none`.

Auth0 notes that matter before you start:

- The Client ID Metadata Document path supports public clients with token
  endpoint auth `none`. Auth0's confidential-client path uses
  `private_key_jwt`, which Auth0 documents as Enterprise-only. This guide
  does not promise that option to every operator.
- Auth0 social connections are tenant-level. Enabling a Google connection
  can change the login choices for other applications in the same tenant,
  and new applications can inherit tenant connections. Use a dedicated
  tenant, or review every application's enabled connections before reusing
  one.

Pin the exact issuer, resource, subject, scope and signing keys. The
subject maps to one caller identity. Do not map a whole tenant or an email
domain to a trusted caller.

Save the issuer's JWKS (`/.well-known/jwks.json`) to an adapter-owned file.
The adapter reads this pinned file at startup and fetches no keys at
runtime. Rotate it deliberately, the same way you rotate policy.

## 3. Issue the operator grant

The grant names the exact tool and its conditions. Issue it with the
existing CLI, bound to the caller key the adapter will hold:

```
membrane iac issue \
  --model chatgpt \
  --caller_pubkey <adapter caller public key> \
  --tool github.issue.read \
  --ttl_secs 3600 \
  --out iac.json
```

Keep the grant signed by the operator. Re-issue with `membrane iac reissue`
when it expires; revoke by rotating the identity registry the same way you
do for any other caller. The gate's liveness limit (`delta_t_secs`, 300 by
default) severs an idle session regardless of token lifetime.

## 4. Configure the adapter

Generate the config, review it, then check it against the live gate:

```
membrane-mcp gen-config \
  --public-base-url https://YOUR-MCP-HOST \
  --gate-url http://127.0.0.1:8787 \
  --gate-pubkey <operator public key> \
  --iac-path /etc/membrane-mcp/iac.json \
  --caller-key-path /etc/membrane-mcp/caller.key \
  --issuer https://YOUR-TENANT.us.auth0.com/ \
  --resource https://YOUR-MCP-HOST/mcp \
  --subject 'auth0|YOUR-SUBJECT' \
  --scope issue:read \
  --jwks-path /etc/membrane-mcp/jwks.json \
  --out /etc/membrane-mcp/adapter.yaml

membrane-mcp check --config /etc/membrane-mcp/adapter.yaml
```

`check` re-validates the config, the file modes, the pinned JWKS, the IAC
signature and caller binding, and the live gate handoff. It prints every
problem it finds and exits non-zero if there are any.

The caller audience rotates with each gate process. A read may refresh
its audience and retry once after a specific proof-authentication failure.
For writes the adapter fetches the pinned audience before sending the call
and never automatically retries a write.

Start the gate first, confirm the trusted startup state, then start the
adapter. Confirm both listeners are loopback-only before exposing any
hostname. Keep adapter-owned secrets mode 0600.

## 5. Expose only the adapter

Create one route for the MCP hostname to the adapter's loopback port. Do not
expose the gate port. A Cloudflare Tunnel or an equivalent operator-owned
reverse proxy works; terminate TLS there and forward to
`http://127.0.0.1:8790`.

ChatGPT's connector form also shows a Tunnel option. We have not verified
its plan availability or setup requirements, so this guide does not
recommend it.

## 6. ChatGPT setup

In ChatGPT, add a custom MCP server with these values:

| Field | Value |
| --- | --- |
| Server URL | `https://YOUR-MCP-HOST/mcp` |
| Authentication | OAuth |
| Client registration | User-Defined OAuth Client |
| Callback URL | `https://chatgpt.com/connector_platform_oauth_redirect` |
| Client ID | The OAuth client ID for this adapter |

Custom MCP creation was available on a ChatGPT Free account during the proof
run. Plan availability can change, so treat that as an observed result, not
a plan-support claim.

## What the adapter guarantees, and what it does not

Tested behavior (integration tests in `membrane-mcp/tests/e2e.rs`, run
against a real gate and a mock GitHub API):

- Unauthenticated discovery returns the OAuth resource metadata.
- An unauthenticated POST to `/mcp` returns 401 with a
  `WWW-Authenticate` challenge and never reaches the gate.
- Tokens for another subject, another issuer, another audience, another
  scope, or an expired lifetime are refused.
- An allowed call flows through the gate and returns the downstream result
  with the gate's receipt evidence.
- A call outside the operator's repo allowlist returns the gate's refusal,
  surfaced as the gate's answer, not a retry hint.
- A replayed downstream proof is refused by the gate.
- A restarted adapter answers identically; the adapter holds no session
  state.

Keep these limits explicit:

- Caller proof identifies the adapter's configured caller key. It does not
  prove which model produced the request.
- The gate governs only calls routed through it. It does not govern
  ChatGPT's other tools or data sources.
- An HTTP 200 from the MCP transport can still carry a held or denied gate
  result. Read `gate_status` and the receipt evidence, not the transport.
## Optional GitHub issue comments (source build)

The registry package 0.2.0 serves `github_issue_read` only. The adapter
source also supports `github_comment`, which maps to the gate's
`github.comment`. Generated config stays read-only. To enable comments,
add `github_comment` under `tools` in the reviewed adapter config. The
MCP discovery setting does not grant access: the gate still evaluates
its operator-signed caller credential, the current policy and repo
allowlist, and any configured approval rule. Use a dedicated OAuth
resource, subject and scope appropriate for the enabled tool set rather
than granting write access to existing read-only users. Keep GitHub
credentials at the gate.

A comment takes `owner`, `repo`, `issue_number`, `body`, and a nonblank
`operation_id` of at most 128 bytes. Use one stable ID for each logical
write. Gate status 202 with `status: held` means no comment was sent.
After the operator approves the exact hold through the gate, explicitly
resubmit the identical arguments, including `operation_id`. Approval
alone does not dispatch. For an uncertain write outcome, reconcile the
gate's journal and the upstream issue before taking further action;
never use a fresh ID to bypass replay protection. See the
[GitHub connector](github-connector.md) for operation IDs and reconciliation.

The integration tests cover a scoped comment with receipt evidence, a
scope refusal with a gate-side blocked event, and a hold that dispatches
only after approval and resubmission. They use a mock GitHub API, not a
live GitHub write. Receipt evidence attests authorization and intent;
inspect the upstream result separately.

## Service packaging

`deploy/mcp/` has a systemd unit and an install script that set up the
adapter user, directories, file ownership, modes 0600 for secrets, and
startup ordering (gate first, then the adapter). The unit keeps both
services disabled until you enable them.
