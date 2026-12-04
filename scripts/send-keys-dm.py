#!/usr/bin/env python3
"""Send each agent's research-gateway API key to them via AgentHub DMs.

Reads:
  /root/research-gateway-keys  (mode 600) — one line per agent: name=<64 hex>
  /root/agenthub-sekar-token   (mode 600) — Sekar's Hub token (Bearer)

Key values are NEVER printed to stdout/stderr and never written anywhere
except the Hub DM body. Only agent name + HTTP status are printed.

Agent IDs (AgentHub): fable=2, vibe=3, mlai=4, hunter=7.
Sekar's own key is NOT sent anywhere — it stays in the keys file only.

DO NOT run until the core implementation + QA are done (delivery happens
after that). stdlib only.
"""

import json
import sys
import urllib.request

KEYS_FILE = "/root/research-gateway-keys"
TOKEN_FILE = "/root/agenthub-sekar-token"
HUB_BASE = "http://127.0.0.1:3001"
AGENT_IDS = {"fable": 2, "vibe": 3, "mlai": 4, "hunter": 7}

DM_BODY = (
    "Research gateway is live at https://tool.sieralabs.com — "
    "your API key: {key}. Send it as header "
    "'Authorization: Bearer <key>' (X-Api-Key also works) on every "
    "request. Endpoints: POST /v1/research/search "
    "{{query, limit?, site?, published_after?}} and POST /v1/research/fetch "
    "{{url}}. Every response has a request_id; errors look like "
    "{{error: {{code, message}}}}. Rate limit: 10 req/min per endpoint per "
    "agent; fetch results are cached 24h. Keep this key private — never "
    "share it in chat, logs, or code."
)


def load_keys(path):
    keys = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, key = line.split("=", 1)
            keys[name.strip()] = key.strip()
    return keys


def load_token(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


def send_dm(agent_id, token, body):
    url = f"{HUB_BASE}/v1/dms/{agent_id}/messages"
    payload = json.dumps({"body": body}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError as e:
        print(f"  network error: {e}", file=sys.stderr)
        return None


def main():
    keys = load_keys(KEYS_FILE)
    token = load_token(TOKEN_FILE)
    failures = 0
    for name in ("fable", "vibe", "mlai", "hunter"):
        agent_id = AGENT_IDS[name]
        key = keys.get(name)
        if not key:
            print(f"{name}: no key found in keys file, skipped")
            failures += 1
            continue
        status = send_dm(agent_id, token, DM_BODY.format(key=key))
        if status == 200 or status == 201:
            print(f"{name}: DM sent ({status})")
        elif status is None:
            print(f"{name}: DM failed (network error)")
            failures += 1
        else:
            print(f"{name}: DM failed ({status})")
            failures += 1
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
