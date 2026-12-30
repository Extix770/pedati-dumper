# pedati-dumper

End-to-end dumper for **Sistem Pedati V.3.0** (PHP 8 / LiteSpeed / Hostinger-style
deployment — the `pedati.*.kemenag.net` planning-billing systems).

Authorized security assessments only. The operator supplies explicit credentials
and an explicit target; the tool refuses to run without them.

Works on **Linux, macOS and Windows**, Python **3.8+**, standard library only
(no pip install, no external binaries).

## Quick start — one command, no arguments

```bash
git clone https://github.com/Extix770/pedati-dumper.git
cd pedati-dumper

./dump.sh          # or ./start.sh — identical
```

That is the whole workflow. It self-checks, then dumps to `./pedati-loot`
(`data/*.csv`, `documents/**`, `MANIFEST.json`). Re-run it any time — files
already fetched are skipped, so it resumes instead of duplicating.

`start.sh` and `dump.sh` are the same thing; either name works.

```bash
./dump.sh --dry-run        # plan only, write nothing
./dump.sh --max-docs 50    # cap document fetches
./dump.sh --help           # all tool options
```

### Target / account

The default target and account are baked into `dump.sh`, so nothing has to be
typed. To change them without editing the script:

```bash
cp config.sh.example config.sh    # then edit config.sh
./dump.sh
```

or override per run:

```bash
PEDATI_OUT=/tmp/x PEDATI_PACE=1 ./dump.sh --max-docs 10
```

Precedence: **environment > `config.sh` > built-in default.**
Variables: `PEDATI_BASE`, `PEDATI_USER`, `PEDATI_PASSWORD`, `PEDATI_TAHUN`,
`PEDATI_OUT`, `PEDATI_PACE`, `PEDATI_RETRIES`, `PEDATI_SELFTEST`.

### What `dump.sh` does for you

| step | behaviour |
|---|---|
| locate python | tries `python3`, `python3.13`…`python3.9`, `python`; accepts only ≥ 3.8; prints the install command if none |
| work from its own directory | works from any cwd, any folder name |
| self-check | runs `--selftest` first and **aborts** if it fails (~1 s, `PEDATI_SELFTEST=0` to skip) |
| single-instance lock | refuses to start a second concurrent dump; a stale lock from a killed run is auto-removed |
| environment | forces `PYTHONUTF8=1` / `PYTHONIOENCODING=utf-8` / unbuffered output so a `C`/`POSIX` locale on a headless box cannot crash |
| clean exit | lock removed on normal exit, `Ctrl-C`, `kill` and hangup; exit code of the dump is preserved |
| passthrough | any extra arguments go straight to `pedati_dumper.py` |

`config.sh` is git-ignored so credentials never get committed if you create one.

## What it does

| Phase | Coverage |
|---|---|
| 1. auth | `POST /public/ceklogin {username,password,tahun}` → session cookie |
| 2. data | all 21 admin modules — endpoint discovery from live page + module JS (literals **and** `routePath + "data"` concat forms), plus every verified detail chain (`trxm*` penyusunan, `pny*` data-dukung, `pjd*` perjadin, arsip-master UUID → `data-master-arsip`, identitas/user-profil forms) → CSV |
| 3. documents | every `/public/upload/` link seen in any response (PDF/XLSX/RAR/PNG/photos) → downloaded to `documents/` |
| 4. manifest | `MANIFEST.json` — per-CSV rows/columns, per-document URL/path/bytes/sha256/status |

## No-duplication guarantees

- **Requests** deduped by `(path, sorted params)` — a chain endpoint hit once.
- **URLs** deduped by set — a file linked from 10 pages downloads once.
- **Downloads** skipped when a valid local file already exists → safe to re-run,
  resume a partial dump, or re-fetch after a crash.
- **CSVs** written once per `(module, endpoint, tampil)`.

## Usage

```bash
# full dump
python3 pedati_dumper.py \
  --base https://pedati.example.kemenag.net/public \
  --user admin --password '***' --tahun 2026 \
  --out ./pedati-loot

# discover + plan only, write nothing
python3 pedati_dumper.py --base ... --user ... --password ... --out /tmp/x --dry-run

# phases separately
python3 pedati_dumper.py ... --data-only
python3 pedati_dumper.py ... --docs-only
python3 pedati_dumper.py ... --max-docs 50          # cap document fetches
```

Options: `--pace` (seconds between requests, default 0.5), `--retries` (default 4),
`--dry-run`, `--data-only`, `--docs-only`, `--max-docs`, `--selftest`.

## Transport-layer resilience (the reported fix)

Earlier builds died mid-run with a raw socket traceback ending in

```
  File ".../http/client.py", line ..., in _send_output
    self.send(msg)
ConnectionResetError / RemoteDisconnected / BrokenPipeError ...
```

Causes: `resp.read()` was **outside** the retry loop, so a body truncated
mid-chunk was never retried; the loop then re-raised the bare socket
exception, which propagated out of `Dumper.run()` and killed the whole dump.

Now:

- **Retryable set** — `http.client.HTTPException` (incl. `RemoteDisconnected`,
  `IncompleteRead`, `BadStatusLine`), `ConnectionError` (reset / refused /
  broken pipe), `TimeoutError`, `ssl.SSLError`, `OSError`.
- **`resp.read()` inside the `try`** — truncated chunked bodies are retried.
- **Exponential backoff + jitter**, capped (`--pace` still paces successes).
- **Typed `TransportError(url, attempts, last)`** instead of a bare socket error.
  `Dumper.call()` logs `[warn] …`, records the endpoint in
  `MANIFEST.json → failed_endpoints` and **continues**; document downloads
  record `error:<ExcName>` per URL; only `login()` gives up (no session, nothing
  to do). A top-level handler still saves `MANIFEST.json` and exits with a
  one-line message if anything ever escapes.
- **Manifest checkpoints** are written after the data phase and every 100
  documents, so an interrupted run keeps its record.

Verified against a local server that drops connections: transient drops are
retried to success, a permanently dead endpoint raises `TransportError` (no
traceback), and the old code crashes on the same server.

## Verify offline (no network)

```bash
python3 pedati_dumper.py --selftest
# SELFTEST OK: tables/links/ids/kv/discovery/dedupe/sha256/sha256_file/
#              utf8-csv/transport-retry/transport-error/call-skip/manifest
```

Tests: table parser, upload-link harvest (absolute + relative), `trxm*`/`pny*`
id extraction, form-field extraction, JS endpoint discovery (literal + concat),
request dedupe, sha256 vector, `sha256_file`, UTF-8 CSV under `LC_ALL=C`,
and the live transport suite (drop/recover, dead-endpoint typing,
`call()` skip-on-failure, atomic manifest).

## Output layout

```
out/
  data/<module>__<endpoint>__<tampil>.csv   # tabular dumps
  data/<name>__form.csv                     # field/value forms (identitas, profil)
  documents/<upload/dir>/<file>             # PDFs, RAR, XLSX, photos (mirrors URL path)
  MANIFEST.json                             # complete inventory + checksums
```

## Notes

- Re-run at any time: existing files are skipped, new links are picked up.
- LiteSpeed resets under volume — pacing and retry/backoff are built in.
- Python 3.8+ standard library only; no dependencies.
