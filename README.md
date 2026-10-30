# projective-safety

The private content-safety node for Projective: ClamAV upload scanning, the NudeNet + OCR
publication gate, and Presidio Tier 3 leakage scoring, behind one authenticated Caddy gateway.

The binding design lives in the Projective repo:
`documentation/api/EXTERNAL_PROVIDERS_AND_INFRASTRUCTURE_SPECIFICATION.md` §6 (EPI) and
`documentation/architecture/SECURITY_MODERATION_AND_AI_GAPS.md` §3–§6. The HTTP contract is
[`contract/openapi.yaml`](contract/openapi.yaml); the app's safety client copies its Zod from there.

## Layout

| Path | What it is |
| :-- | :-- |
| `compose.yaml` | The five services and their networks (EPI §6.1) |
| `gateway/Caddyfile` | The only HTTP surface: bearer check, routing, typed errors |
| `gateway/tls/` | Production certificate and key (git-ignored; empty in development) |
| `safety-api/` | FastAPI app, Dockerfile, pinned `requirements.txt` |
| `clamav/clamd.conf` | clamd limits and the AV-5 macro flag (EPI §6.4) |
| `contract/openapi.yaml` | The route contract |
| `tests/` | pytest suite |

## Routes

| Route | Engine | Auth |
| :-- | :-- | :-- |
| `GET /healthz` | safety-api + clamd: `{"ok": true}` when clamd answers, else 503 `{"ok": false}`. A valid bearer adds `details.clamd` (versions, `db_age_s`) | none |
| `POST /scan/file` | ClamAV via `zINSTREAM` | bearer |
| `POST /screen/image` | NudeNet + Tesseract OCR | bearer |
| `POST /screen/video` | ffmpeg-sampled frames → NudeNet + OCR | bearer |
| `POST /presidio/analyzer/analyze` | presidio-analyzer `/analyze`, proxied unchanged | bearer |
| `POST /presidio/anonymizer/anonymize` | presidio-anonymizer `/anonymize`, proxied unchanged | bearer |

Verdict responses carry `{verdict, scores, model, version, ms}`. Errors are a typed
`{error, message, retryable}` with a non-2xx status, never 200. The Presidio route returns
Presidio's own shape (offsets and scores, never matched text).

## Gateway

- **Auth.** Caddy's header matcher is not constant-time, so every request except `GET /healthz`
  goes through `forward_auth` to safety-api's internal `GET /auth`. That endpoint compares the
  whole `Authorization` header to `Bearer <token>` with `hmac.compare_digest`. A miss gets a typed
  401 before any engine sees the request or its body. `/auth` itself is not routable from outside.
- **Body caps and timeouts** are set per route in the contract's `x-gateway` block and enforced in
  the Caddyfile; a test fails if the two drift. Over the cap gets a typed 413. An engine that
  can't be dialled in 2 s, or doesn't answer within its route timeout, gets a typed 503
  (`retryable: true`).
- **Server timeouts:** 10 s to read headers, 60 s to read a body, 180 s for the whole exchange.
- Caddy strips its `Server` header, so `/healthz` reveals nothing beyond `{"ok": true}`.

`/healthz` and `/scan/file` answer (N2). `/screen/*` lands in N3 and the anonymizer and the Tier 3 corpus in N4.

## Malware scan (`/scan/file`)

- Send the raw bytes with `Content-Length`, `X-Content-SHA256` (lowercase hex) and, optionally,
  `X-Request-Id`. The gateway answers a typed 411 without `Content-Length` and a typed 413 over
  64 MiB. safety-api streams the bytes to clamd over `zINSTREAM`; a hash mismatch gets a typed 400.
- The verdict is `clean` or `infected` (with `signature`). Ruling AV-5: a macro Office file
  (`Heuristics.OLE2.ContainsMacros.VBA` or `.XLM`) is `clean` with `flags: ["macros"]`; the app
  admits it privately and never publishes it. `HeuristicScanPrecedence no` makes real malware in
  the same file answer `infected` instead.
- clamd down, slower than 50 s or answering an error gets a typed 503 (`retryable: true`), and the
  app fails closed. 50 s sits under the gateway's 60 s timeout.
- **Signature age.** Cisco publishes `daily` about once a day, so a fully updated node can show
  `db_age_s` just over 24 h. EPI §6.4's 24 h staleness alert would fire on a healthy node; the
  app's threshold (prompt A3) belongs nearer 48 h.

## Tier 3 (Presidio)

- **The node holds no custom recognisers** (Decision #345 (d)). The app sends Projective's as
  `ad_hoc_recognizers` on every analyze request, from the same TypeScript source as Tier 2, so the
  two tiers never drift. Both Presidio services run their stock images.
- **The corpus** is [`tests/fixtures/pii_corpus.json`](tests/fixtures/pii_corpus.json): the request
  (entities, threshold and the six recognisers it was tuned with), positive cases with a minimum
  score each, and negatives that must find nothing. TRUST SN6 ports the recognisers from it; it is
  re-ported from the main repo's `pii.fixtures.ts` once TRUST P1d writes that file.
- **Tuning notes.** A context word lifts a score by 0.35 only when it is among the 5 words *before*
  a match, so a platform named after a handle needs its own pattern. spaCy stop words never count
  as context, and "call" is one: call-led phone shapes are a pattern, not a context word.
- `/presidio/analyzer/analyze` answers offsets and scores, never the matched text. Don't send
  `return_decision_process`: its explanation echoes context words from the text.

## Run locally

Needs Docker with the compose plugin.

1. Create the env file and set a real token:

   ```bash
   cp .env.safety.example .env.safety
   ```

   ```bash
   openssl rand -hex 32
   ```

   Paste the output as `SAFETY_NODE_TOKEN` in `.env.safety`. Leave `SAFETY_NODE_BIND_IP=127.0.0.1`.
2. Check the config resolves:

   ```bash
   docker compose --env-file .env.safety config --quiet
   ```

3. Start the node. The first start downloads the ClamAV signatures (a few minutes) and
   presidio-analyzer loads its spaCy model (about 2 GB of RAM):

   ```bash
   docker compose --env-file .env.safety up -d --build
   ```

4. Check it answers:

   ```bash
   curl -s http://127.0.0.1:8443/healthz
   ```

5. Point the app at it in Projective's `.env.local`: `SAFETY_NODE_URL=http://127.0.0.1:8443` and
   the same `SAFETY_NODE_TOKEN`.

Stop with `docker compose --env-file .env.safety down`. Add `-v` to drop the ClamAV signature
volume as well.

## Environment

Only two keys come from `.env.safety`. Compose refuses to start if either is unset, so the
gateway can never run with an empty token.

| Variable | Set in | Used by | Meaning |
| :-- | :-- | :-- | :-- |
| `SAFETY_NODE_TOKEN` | `.env.safety` | safety-api | The bearer every caller sends as `Authorization: Bearer <token>`. 32 random bytes, hex. The app holds the same value. The gateway's `forward_auth` asks safety-api to check it, and safety-api refuses to start if it is empty. |
| `SAFETY_NODE_BIND_IP` | `.env.safety` | gateway port | The host interface port 8443 is published on. `127.0.0.1` in development; the private-link IP (VPC, WireGuard or Tailscale) in production. Never `0.0.0.0`. |
| `CLAMD_HOST` | `compose.yaml` | safety-api | clamd's host on the internal network (`clamav`). |
| `CLAMD_PORT` | `compose.yaml` | safety-api | clamd's TCP port (`3310`). Not published. |
| `FRESHCLAM_CHECKS` | `compose.yaml` | clamav | Signature checks per day: 12 (every 2 h). The image default is 1. |
| `MAX_UPLOAD_BYTES` | `compose.yaml` | safety-api | Largest body safety-api accepts: 64 MiB, above the largest bucket limit (50 MiB). Must not exceed clamd's `StreamMaxLength` (64M): clamd's own limit resets the socket, which can turn a 413 into a 503. A test enforces it. |
| `PORT` | `compose.yaml` | presidio-analyzer, presidio-anonymizer | Each one's listen port (`3000`). Not published. |
| `LOG_LEVEL` | `compose.yaml` | presidio-analyzer, presidio-anonymizer | `WARNING`, so request text never reaches a log. |

## Data handling

- No volume holds content. `clamav_db` holds signatures only; safety-api's root filesystem is
  read-only and its scratch space is a 256 MB tmpfs.
- clamav's `/tmp` is a 512 MB tmpfs for clamd's INSTREAM spool and extracted archives, so scanned
  bytes never reach disk.
- Logs carry the request id, verdict, latency and model version only. Caddy has no access log,
  uvicorn runs with `--no-access-log`, Presidio logs at `WARNING`, and clamd has no log file: its stdout carries startup lines, size warnings and
  `instream(<internal ip>): <signature> FOUND`, never content.
- `safety_internal` has no route to the internet. Only clamav also joins `updates`, so freshclam
  can reach the signature mirror. Only the gateway joins `edge`, which carries its published port.
- Every image is pinned by digest and every Python package with `==`. Models are fetched when the
  image is built, never at runtime.

## Develop

```bash
python -m venv .venv
```

Activate it, then:

```bash
pip install -r requirements-dev.txt
```

Unit tests only (seconds, no Docker):

```bash
pytest -m "not integration"
```

The scan tests run on a fake clamd. To run them on a real one, publish clamd's 3310 with a local
compose override and set `CLAMD_TEST_ADDR=127.0.0.1:3310` before `pytest tests/test_clamav.py`.

Everything, including the live gateway tests. These bring up the whole stack as compose project
`projective-safety-it` on `127.0.0.1:8443`, so stop anything else on that port first. The first
run downloads the ClamAV signatures and takes a few minutes; later runs reuse the volume:

```bash
pytest
```

```bash
ruff check .
```

Validate the gateway config before each deploy:

```bash
docker compose --env-file .env.safety.example run --rm --no-deps gateway caddy validate --config /etc/caddy/Caddyfile
```

## Where this differs from the EPI §6.1 reference

- **Routes** follow the node work order (`/scan/file`, `/screen/image`, `/screen/video`), not EPI's
  `/v1/files/scan` and `/v1/images/screen`. Shapes follow EPI §6.2–§6.4, inside the shared
  verdict envelope: EPI's `elapsed_ms` is `ms`, its `models` / `engine` objects are `version`,
  and its `categories` / `text_entities` sit in `scores`.
- **A bad token gets a typed 401**, not EPI's bare 404, and the token is compared in constant time
  by safety-api through `forward_auth` rather than by Caddy's header matcher.
- **Only `/presidio/analyzer/analyze` and `/presidio/anonymizer/anonymize`** reach Presidio, not
  the whole `/presidio/*` trees.
- **The gateway joins an `edge` network.** Docker does not publish ports for a container that is
  only on an `internal` network, so EPI's compose could not be reached from the host. As a result,
  the gateway has outbound access through `edge`, where EPI says "none". Closing that needs a
  `DOCKER-USER` iptables rule on the Linux host (Docker's rules bypass ufw); it belongs in the H3
  deploy steps and must be tested there.
- **`clamd.conf` keeps the image's `LocalSocket` and `User`.** The mounted file replaces the
  image default, and the image's `/init` waits for that socket.
