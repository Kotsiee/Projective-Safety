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

Every route answers: `/healthz` and `/scan/file` (N2), `/screen/*` (N3) and the Presidio routes (N4).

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
  `db_age_s` just over 24 h. EPI §6.4's 24 h staleness alert would fire on a healthy node, so the
  app alerts at 48 h (Decision #345; TRUST SN1 builds the alert).

## Publication gate (`/screen/*`)

- Send multipart `purpose` plus `image` (a decoded PNG or WebP) or `video` (MP4/MOV,
  Matroska/WebM or GIF). The gateway caps them at 8 MiB / 15 s and 64 MiB / 110 s.
- **Images** are re-decoded with Pillow. More than `MAX_IMAGE_PIXELS` is refused with 413 before
  a pixel is decoded (the decompression-bomb guard). An animated image gets 415 and belongs on
  `/screen/video`.
- **Video and GIF** follow ruling T2: one frame every 2 s from the first, spread wider so a long
  video still fits in 30, and the last frame always (a separate pass over the final 3 s). Only the
  first video stream is screened. A video with no known duration gets 415, because sampling only
  its start would let the rest through. ffmpeg reads local files through the mov, matroska and gif
  demuxers only: no playlists, concat or network protocols.
- **Each frame** goes through NudeNet 320n and Tesseract. OCR text goes to presidio-analyzer for
  its built-in entities, plus any `ad_hoc_recognizers` the request carries. The verdict is the
  worst frame. `ocr_text` comes back for the app's Tier 1/2 checks and is never logged. OCR or the
  analyzer down, or the budget (12 s / 100 s) spent, gets a typed 503.
- **Thresholds** (Decision #345 (e)): the app sends its `moderation_image_thresholds` platform
  param as an optional JSON form field. When sent, it replaces the node's defaults entirely; when
  absent, `MODERATION_IMAGE_THRESHOLDS` applies. An unknown key or a value outside 0–1 gets 400.
- **Recognisers** (Decision #345 (d)): the app may send Projective's Presidio recognisers as an
  optional `ad_hoc_recognizers` JSON form field, the same shape it sends for Tier 3. The node
  keeps none. Each recogniser's entity must have a threshold in the same request's
  `moderation_image_thresholds`, so one can't silently not count. The node compiles every pattern
  with Presidio's own engine (`regex`, pinned to the presidio-analyzer image's version; bump the
  two together), because Presidio answers a bad pattern with a 500 the app would keep retrying.
  A shape the node or Presidio refuses gets 400, and retrying won't help.
- **Phone numbers.** Presidio's built-in phone recogniser scores 0.4 unless a context word (phone,
  mobile, telephone; not "call") comes before the number, under EPI §6.3's 0.60. Send the
  corpus's `pj_phone_digits` recogniser (its call-led pattern scores 0.75) with a
  `PJ_PHONE_DIGITS` threshold to catch "CALL 07700 900123" on the node. The app's Tier 1/2 over
  `ocr_text` catches it either way.
- Files exist only on tmpfs, inside a temporary directory that is gone before the answer.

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
- **A pattern that doesn't compile gets Presidio's own 500**, passed through the gateway unchanged
  (only an unreachable or slow engine becomes the typed 503). It is permanent, so never retry it:
  compile patterns with `regex` at the analyzer image's version before sending. Neither the 500
  nor Presidio's log line carries the text.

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
| `MODERATION_IMAGE_THRESHOLDS` | optional, unset | safety-api | The node's default thresholds, as JSON of NudeNet label or OCR entity type → 0–1, the same shape as the per-request field. Unset means the EPI §6.3 values: genitalia and anus exposed 0.45; breast and buttocks exposed 0.60; `EMAIL_ADDRESS`, `PHONE_NUMBER`, `URL`, `CREDIT_CARD`, `IBAN_CODE` 0.60. A label left out is ignored. An unknown label stops the service at startup. |
| `FRAME_EVERY_S` | optional, unset | safety-api | Seconds between sampled frames: 2 (ruling T2). |
| `MAX_FRAMES` | optional, unset | safety-api | Most frames screened per video, the first and last included: 30 (ruling T2). At least 2. |
| `MAX_IMAGE_PIXELS` | optional, unset | safety-api | Largest image or video frame, in pixels: 16777216 (4096 × 4096). Larger gets 413 before decoding. |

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

The screening tests mock NudeNet and Tesseract. The real-NudeNet, Tesseract and ffmpeg tests skip
unless those are installed, so run them inside the safety-api image:

```bash
docker build -t projective-safety/safety-api:test safety-api
```

```bash
docker run --rm --user root -e SAFETY_NODE_TOKEN=test-token -v "$PWD:/src" -w /src --entrypoint sh projective-safety/safety-api:test -c "pip install -q -r requirements-dev.txt && python -m pytest -p no:cacheprovider tests/test_screen.py"
```

Rebuild the fixtures with `python tests/fixtures/make_fixtures.py`.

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
- **OCR entities come from the presidio-analyzer service**, not an in-process Presidio Image
  Redactor, so safety-api carries no second spaCy model (about 1 GB of RAM). The engines are the
  same: Tesseract, then Presidio Analyzer.
- **The node samples video frames itself** (ruling T2: one per 2 s, at most 30, the first and
  last). EPI §6.3 has the app send up to 16 `frames[]`. The work order's "1 fps, max 60" is
  superseded by the ruling.
