# projective-safety

The private content-safety node for Projective: ClamAV upload scanning, the NudeNet + OCR
publication gate, the video metadata remux, and Presidio Tier 3 leakage scoring, behind one
authenticated Caddy gateway.

The binding design lives in the Projective repo:
`documentation/api/EXTERNAL_PROVIDERS_AND_INFRASTRUCTURE_SPECIFICATION.md` §6 (EPI) and
`documentation/architecture/SECURITY_MODERATION_AND_AI_GAPS.md` §3–§6. The HTTP contract is
[`contract/openapi.yaml`](contract/openapi.yaml); the app's safety client copies its Zod from there.

## Layout

| Path | What it is |
| :-- | :-- |
| `compose.yaml` | The five services and their networks (EPI §6.1), sized for a development machine |
| `compose.vm.yaml` | What differs on the production VM: clamd's spool on the encrypted volume, clamav at 3072m |
| `deploy/` | The encrypted spool's script and its systemd unit (N10) |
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
| `POST /scan/large` | The same scan for a file sold as a product, up to 2147483645 bytes, streamed (chunked is fine); one at a time | bearer |
| `POST /screen/image` | NudeNet + Tesseract OCR | bearer |
| `POST /screen/video` | ffmpeg-sampled frames → NudeNet + OCR. `return_frames=webp` also answers the screened frames | bearer |
| `POST /remux/video` | ffmpeg `-c copy` into a fresh container: one video and one audio stream, no metadata. Answers the file | bearer |
| `POST /presidio/analyzer/analyze` | presidio-analyzer `/analyze`, proxied unchanged | bearer |
| `POST /presidio/anonymizer/anonymize` | presidio-anonymizer `/anonymize`, proxied unchanged | bearer |

Verdict responses carry `{verdict, scores, model, version, ms}`. Errors are a typed
`{error, message, retryable}` with a non-2xx status, never 200. The Presidio route returns
Presidio's own shape (offsets and scores, never matched text). `/remux/video` answers the remuxed
file itself.

## Gateway

- **Auth.** Caddy's header matcher is not constant-time, so every request except `GET /healthz`
  goes through `forward_auth` to safety-api's internal `GET /auth`. That endpoint compares the
  whole `Authorization` header to `Bearer <token>` with `hmac.compare_digest`. A miss gets a typed
  401 before any engine sees the request or its body. `/auth` itself is not routable from outside.
- **Body caps and timeouts** are set per route in the contract's `x-gateway` block and enforced in
  the Caddyfile; a test fails if the two drift. Over the cap gets a typed 413. An engine that
  can't be dialled in 2 s, or doesn't answer within its route timeout, gets a typed 503
  (`retryable: true`).
- **Server timeouts:** 10 s to read headers, 900 s to read a body, 1020 s for the whole exchange.
  Caddy sets these per server, not per route, so they fit `/scan/large`; every other route keeps its
  own response timeout, and only an authenticated caller reaches a body read (`forward_auth`
  answers first).
- **Lengths.** Every route needs a `Content-Length` (a typed 411 without one) except `/scan/large`,
  whose `proxy_stream` snippet takes a chunked body: the app streams a large object straight from
  storage. A declared length over its cap is still refused first, and `max_size` caps a chunked one.
- Caddy strips its `Server` header, so `/healthz` reveals nothing beyond `{"ok": true}`.

Every route answers: `/healthz` and `/scan/file` (N2), `/screen/*` and `/remux/video` (N3), the
Presidio routes (N4) and `/scan/large` (N10, with the app's MARKETPLACE SC9 phase 2, Decision #659).

## Malware scan (`/scan/file`)

- Send the raw bytes with `Content-Length`, `X-Content-SHA256` (lowercase hex) and, optionally,
  `X-Request-Id`. The gateway answers a typed 411 without `Content-Length` and a typed 413 over
  64 MiB. safety-api streams the bytes to clamd over `zINSTREAM`; a hash mismatch gets a typed 400.
- The verdict is `clean` or `infected` (with `signature`). Ruling AV-5: a macro Office file
  (`Heuristics.OLE2.ContainsMacros.VBA` or `.XLM`) is `clean` with `flags: ["macros"]`; the app
  admits it privately and never publishes it. `HeuristicScanPrecedence no` makes real malware in
  the same file answer `infected` instead.
- **Password-protected files** (Projective #662). `AlertEncrypted yes` makes clamd raise
  `Heuristics.Encrypted.*` (Zip, RAR, 7Zip, PDF and others) for an archive or document it could not
  read inside. That is `clean` with `flags: ["encrypted"]`, never a plain `clean`: the app admits it
  and warns whoever downloads it. Real malware in a readable member still answers `infected`. clamd
  reports one heuristic per scan, so a file carries at most one flag. **Deploy order:** the app must
  accept the `encrypted` flag before the node sends it, because the app reads a flag it does not know
  as a broken answer and fails closed.
- clamd down, slower than 50 s or answering an error gets a typed 503 (`retryable: true`), and the
  app fails closed. 50 s sits under the gateway's 60 s timeout.
- **Signature age.** Cisco publishes `daily` about once a day, so a fully updated node can show
  `db_age_s` just over 24 h. EPI §6.4's 24 h staleness alert would fire on a healthy node, so the
  app alerts at 48 h (Decision #345; TRUST SN1 builds the alert).
- **Limits passed are never `clean`.** `AlertExceedsMax yes` makes clamd raise
  `Heuristics.Limits.Exceeded.*` when a file passes `MaxFileSize`, `MaxScanSize`, `MaxFiles`,
  `MaxRecursion` or `MaxScanTime`, and safety-api answers it as a typed 413 ("too large to scan in
  full"), on this route and `/scan/large` alike: part of the input went unscanned.

## Large files (`/scan/large`, N10)

- A file sold as a product (the app's ruling A7: 2 GiB). The same verdicts and flags as
  `/scan/file`, with its own limits: `MAX_LARGE_UPLOAD_BYTES` (2147483645) and an 870 s clamd
  timeout under the gateway's 900 s.
- **The real ceiling.** For `MaxFileSize 2048M` clamd logs "File size limit set to 2147483645
  bytes": it cannot scan a file of 2 GiB or more in full, so the node's limit is exactly that.
  Measured on the pinned 1.5.4 image (2026-12-01): 1 GiB of random bytes scans clean in 39 s, a file
  of 2147483645 bytes in 82 s, and one of 2147483648 bytes gets the 413.
- **One at a time.** A large file fills the spool, so a second `/scan/large` while one runs gets a
  typed 503 (`retryable: true`) before its body is read. An exclusive `flock` on
  `LARGE_SCAN_LOCK` holds the slot across both uvicorn workers. `/scan/file` is never held up.
- **The spool.** clamd spools the stream and each archive member it unpacks in `/spool`, the
  `clamd_spool` volume (in development a 5 GB tmpfs: the stream plus the largest member, each
  removed once scanned). After a scan the spool is empty. **On the production VM** (TRUST N10,
  Projective Decisions #660, #661) it is an encrypted scratch volume instead: see On the VM and Data
  handling.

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
- **Returned frames** (T&S SN4): `/screen/video` with the optional form field `return_frames=webp`
  adds `frames` to the verdict: the frames the node sampled and screened, in the order `frame`
  indexes them, each a base64 WebP (longest edge at most 1280 px, at most `MAX_FRAMES`). The app
  sends exactly that set to its hosted classifier. Any other value gets 400. The node answers
  them once and keeps none.
- Files exist only on tmpfs, inside a temporary directory that is gone before the answer.

## Video remux (`/remux/video`)

A public video is served as a screened, metadata-stripped copy (CAS F13, ruling T3 (a)). The app
remuxes it here, then screens the remuxed file on `/screen/video` before publishing it (T&S SN5).

- Send multipart `purpose` plus `video` (MP4/MOV or Matroska/WebM). The gateway caps it at
  64 MiB / 110 s, as for `/screen/video`. The answer is the file, with its `Content-Type` and the
  headers `X-Content-SHA256`, `X-Request-Id`, `X-Remux-Version` (ffmpeg's) and `X-Remux-Ms`.
- **Kept:** the first video stream that isn't cover art and the first audio stream, packet for
  packet (`-c copy`, no re-encode). Matroska may shift every stream's timestamps by the same few
  milliseconds so none starts below zero, which keeps A/V sync.
- **Removed:** every format, stream and chapter tag (GPS location, creation time, make and model,
  the device's handler name such as "Core Media Video", the encoder), chapters, and every other
  stream: a second video, subtitles, data (timecode) and attachments, each of which could carry
  text the OCR never saw. MP4 and MOV get `+faststart`, so the moov atom comes before mdat.
- **The ffmpeg call:** `-map 0:V:0 -map 0:a:0? -map_metadata -1 -map_chapters -1 -fflags +bitexact
  -c copy`, plus `-movflags +faststart` for MP4/MOV. No stream-level flag is needed:
  `-map_metadata -1` already stops ffmpeg copying stream tags, and adding `-map_metadata:s:v -1`,
  `-map_metadata:s:a -1`, `-flags:v +bitexact` and `-flags:a +bitexact` writes a byte-identical
  file. `-fflags +bitexact` drops the muxer's own `encoder` tag (`Lavf` plus its version).
- **Container:** the input's own family. MP4 stays MP4 and MOV (the `qt` brand) stays MOV.
  Matroska becomes WebM when its video is VP8, VP9 or AV1 and its audio, if any, Opus or Vorbis;
  otherwise it stays Matroska. ffmpeg reads the local file through the mov and matroska demuxers
  only, so a GIF (which publishes as a still), a playlist or a text file gets 415. So does a file
  with no video stream, or one whose streams its family's muxer can't hold.
- **Re-sniff.** ffprobe reads the output before it is answered: the input's family, one video
  stream, at most one audio stream, no chapters, and only these tags, each with the value shown.
  Anything else gets 415, so an unchecked body is never answered.

  | Level | Tag | Allowed value | Written by |
  | :-- | :-- | :-- | :-- |
  | format | `major_brand`, `minor_version`, `compatible_brands` | brand codes, a number | the MP4/MOV muxer |
  | format | `encoder` | `Lavf` exactly | Matroska's mandatory muxing app (bitexact drops the version) |
  | stream | `handler_name` | `VideoHandler` or `SoundHandler` | the MP4/MOV muxer's defaults |
  | stream | `language` | `und` | MP4's media header |
  | stream | `vendor_id` | `[0][0][0][0]` or `FFMP` | the MOV sample entry |
  | stream | `DURATION` | `H:MM:SS.nnnnnnnnn` | the Matroska muxer |

- **Not stripped:** bytes inside the packets themselves, such as an H.264 SEI message or the AAC
  encoder's name in its first frame. `-c copy` keeps packets unchanged by design; the published
  frames are still screened on `/screen/video`.
- **Budget:** 100 s for the whole remux, inside the gateway's 110 s; ffprobe gets 15 s per probe.
  ffmpeg missing, past its budget, or tmpfs full gets a typed 503 (`retryable: true`). Measured on
  the built image with compose's limits (read-only root, 256 MB tmpfs, 2 GB, 2 CPUs): a 60.4 MiB
  1080p H.264 + AAC phone-style MP4 remuxes in 0.43–0.53 s (`X-Remux-Ms`), 0.8–0.9 s door to door,
  far inside half the 110 s timeout, so the timeout stays.
- **Data handling.** The upload is copied into a temporary directory on tmpfs, the input is deleted
  as soon as the output is written, and the directory is removed once the answer has been sent or
  the send fails. A remux briefly holds about three times the upload on safety-api's 256 MB tmpfs
  (the multipart spool, the copy and the output), so two 60 MiB remuxes at once run it out of
  space, and both get the retryable 503, never a 415.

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

## On the VM

The production node (4 vCPU / 8 GB, ruling T5) runs the same stack with `compose.vm.yaml` on top:
clamd's spool becomes an encrypted scratch volume, and clamav goes back to 3072m, so the caps add up
to the VM's 8 GiB (TRUST N10, Projective Decisions #660, #661). TRUST N5's deploy script automates
this. By hand, as root, from the checkout at `/opt/projective-safety` (the unit's path):

1. Install the volume's unit. It runs before Docker at every boot and tears the volume down at
   shutdown:

   ```bash
   cp deploy/projective-safety-spool.service /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now projective-safety-spool
   ```

2. Confirm it. `status` names the cipher, key size and discards, never the key:

   ```bash
   deploy/encrypted-spool.sh check && deploy/encrypted-spool.sh status
   ```

3. Start the stack with both files:

   ```bash
   docker compose -f compose.yaml -f compose.vm.yaml --env-file .env.safety up -d
   ```

The script needs `cryptsetup`, `e2fsprogs` and `util-linux`, and 6 GB free for its backing file
(`SPOOL_SIZE`, under `/var/lib/projective-safety`). Run the VM without swap, or with encrypted swap,
so a scanned file's pages in memory never reach a disk in the clear. A `clamd_spool` volume made by a
development `up` on the same host is a tmpfs: `docker volume rm projective-safety_clamd_spool`
before the first VM start.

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
| `MAX_UPLOAD_BYTES` | `compose.yaml` | safety-api | Largest body `/scan/file` and the media routes accept: 64 MiB, above the app's 50 MiB library limit. Must not exceed clamd's `StreamMaxLength`: clamd's own limit resets the socket, which can turn a 413 into a 503. A test enforces it. |
| `MAX_LARGE_UPLOAD_BYTES` | `compose.yaml` | safety-api | Largest body `/scan/large` accepts: 2147483645 bytes, ClamAV's own ceiling (see Large files). Must not exceed `StreamMaxLength` (2048M). A test enforces both. |
| `LARGE_SCAN_LOCK` | optional, unset | safety-api | The file whose `flock` keeps `/scan/large` to one scan at a time: `/tmp/scan-large.lock`, on safety-api's own tmpfs. |
| `PORT` | `compose.yaml` | presidio-analyzer, presidio-anonymizer | Each one's listen port (`3000`). Not published. |
| `LOG_LEVEL` | `compose.yaml` | presidio-analyzer, presidio-anonymizer | `WARNING`, so request text never reaches a log. |
| `MODERATION_IMAGE_THRESHOLDS` | optional, unset | safety-api | The node's default thresholds, as JSON of NudeNet label or OCR entity type → 0–1, the same shape as the per-request field. Unset means the EPI §6.3 values: genitalia and anus exposed 0.45; breast and buttocks exposed 0.60; `EMAIL_ADDRESS`, `PHONE_NUMBER`, `URL`, `CREDIT_CARD`, `IBAN_CODE` 0.60. A label left out is ignored. An unknown label stops the service at startup. |
| `FRAME_EVERY_S` | optional, unset | safety-api | Seconds between sampled frames: 2 (ruling T2). |
| `MAX_FRAMES` | optional, unset | safety-api | Most frames screened per video, the first and last included: 30 (ruling T2). At least 2. |
| `MAX_IMAGE_PIXELS` | optional, unset | safety-api | Largest image or video frame, in pixels: 16777216 (4096 × 4096). Larger gets 413 before decoding. |

## Data handling

- No volume holds content, with one exception on the production VM (below). `clamav_db` holds
  signatures only; safety-api's root filesystem is read-only and its scratch space is a 256 MB tmpfs.
- In development, clamav's `/tmp` is a 5 GB tmpfs for clamd's INSTREAM spool and extracted
  archives, so scanned bytes never reach disk. Its pages count against clamav's `mem_limit` (7168m,
  with about 1.5 GB of signatures), so it holds a 2 GiB stream and the largest member it unpacks.
- **On the production VM** (TRUST N10, ruled 2026-12-01, Projective Decision #660), an 8 GB VM cannot
  spool 2 GiB in RAM, so clamd's `TemporaryDirectory` is an **encrypted scratch volume**: its key is
  drawn at boot from the kernel's random source and held only in memory (never written to a disk,
  an env file or a secret store), clamd removes each stream and member once scanned, and the volume
  is wiped after each scan, so a restart or a lost disk leaves nothing readable. One large scan at
  a time (`/scan/large`'s lock) bounds it to one 2 GiB stream plus the largest member it unpacks.
  This is the one place a scanned file touches a disk. Built (#661): `deploy/encrypted-spool.sh`
  and its unit make it, and `compose.vm.yaml` binds it and returns clamav to 3072m, inside the VM's
  8 GiB of caps (#580). If the volume is not mounted, its bare mount point is immutable, so clamd
  cannot spool and every scan fails closed. `tests/test_spool.py` proves each claim (see Develop).
- `/remux/video`'s input and output live only on safety-api's tmpfs, in a temporary directory removed once
  the file has been sent. Its log line is the request id, outcome, latency and ffmpeg's version.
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
docker run --rm --user root -e SAFETY_NODE_TOKEN=test-token -v "$PWD:/src" -w /src --entrypoint sh projective-safety/safety-api:test -c "pip install -q -r requirements-dev.txt && python -m pytest -p no:cacheprovider tests/test_screen.py tests/test_remux.py"
```

The encrypted spool's test (`tests/test_spool.py`, marked integration) runs
`deploy/encrypted-spool.sh` in a privileged Alpine container, which has the VM's kernel features:
the volume is AES-XTS-512 dm-crypt owned by clamd, a file on it is ciphertext on the backing file,
removing it discards its blocks, and once stopped the mount point refuses writes. By hand:

```bash
docker run --rm --privileged -v "$PWD:/src:ro" alpine:3.22 sh -c "sed -i 's#^http:#https:#' /etc/apk/repositories && apk add -q bash cryptsetup device-mapper e2fsprogs e2fsprogs-extra util-linux util-linux-misc setpriv coreutils grep && bash /src/tests/spool_check.sh"
```

Rebuild the fixtures with `python tests/fixtures/make_fixtures.py`. `phone.mp4` needs ffmpeg with
libx264, so rebuild it inside the image; elsewhere the script leaves it as it is.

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
