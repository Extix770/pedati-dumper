# pedati-dumper

End-to-end dumper for **Sistem Pedati V.3.0** (PHP 8 / LiteSpeed / Hostinger-style
deployment — the `pedati.*.kemenag.net` planning-billing systems).

Authorized security assessments only. The operator supplies explicit credentials
and an explicit target; the tool refuses to run without them.

Works on **Linux and macOS**, Python **3.8+**, standard library only (no pip install).

## Quick start (Linux)

```bash
git clone https://github.com/Extix770/pedati-dumper.git
cd pedati-dumper

# 1) offline self-check (no network, no files written)
python3 pedati_dumper.py --selftest

# 2) plan only — discovers endpoints + document URLs, writes nothing
python3 pedati_dumper.py \
  --base https://pedati.example.kemenag.net/public \
  --user USER --password 'PASS' --tahun 2026 \
  --out ./pedati-loot --dry-run

# 3) full dump (data CSVs + all documents + MANIFEST.json)
python3 pedati_dumper.py \
  --base https://pedati.example.kemenag.net/public \
  --user USER --password 'PASS' --tahun 2026 \
  --out ./pedati-loot
```

If `python3` is missing: `sudo apt install python3` (Debian/Ubuntu) — nothing else is needed.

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

## Verify offline (no network)

```bash
python3 pedati_dumper.py --selftest
# SELFTEST OK: tables/links/ids/kv/discovery/dedupe/sha256
```

Tests: table parser, upload-link harvest (absolute + relative), `trxm*`/`pny*`
id extraction, form-field extraction, JS endpoint discovery (literal + concat),
request dedupe, sha256 vector.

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
