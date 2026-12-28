#!/usr/bin/env python3
"""
pedati_dumper.py — End-to-end dumper for Sistem Pedati V.3.0 (PHP 8 / LiteSpeed).

Authorized security assessments only. Explicit target required.

Phases:
  1. auth       POST /public/ceklogin {username,password,tahun}
  2. data       per-module list endpoints (JS-discovered) + verified detail chains
  3. documents  harvest every /public/upload/ link from every response,
                dedupe (unique URL set), download with resume-skip
  4. manifest   MANIFEST.json — CSV rows/columns, per-document bytes + sha256

No-duplication guarantees:
  * requests deduped by (path, sorted params)
  * URLs deduped by set
  * downloads skipped when a valid local file already exists (idempotent re-run)
  * CSVs written once per (module, endpoint, tampil)

Usage:
  python3 pedati_dumper.py --base https://host/public --user u --password p \
      --tahun 2026 --out ./pedati-loot [--dry-run] [--pace 0.5] [--data-only|--docs-only]

Offline verification:
  python3 pedati_dumper.py --selftest
"""
import argparse, csv, hashlib, http.cookiejar, json, os, re, sys, time
import urllib.parse, urllib.request

MODULES = [
    "arsip-data", "arsip-master", "bensin-harga", "bensin-spbu",
    "bensin-transaksi", "biodata", "data-kegiatan", "identitas",
    "pagu-pendis", "pegawai", "pejabat-satker", "perencana-baseline-data",
    "perencana-data-dukung", "perencana-rencana-anggaran",
    "perencana-usulan-anggaran", "perjadin-anggaran", "perjadin-data",
    "realisasi-anggaran", "satker", "user-account", "user-profil",
]

# Proven detail chains (params verified against live app).
CHAIN_YEARS = (2022, 2023, 2024, 2025, 2026, 2027)
CHAIN_ESELON = range(1, 9)
CHAIN_JENIS_ARSIP = ("1", "2", "3", "4", "5", "6", "7", "99")

PATH_RE = re.compile(
    r"""["'](/?(?:admin|superadmin|user-satker|apk-sbsn)/[A-Za-z0-9\-/]+)["']""")
TAMPIL_RE = re.compile(r"""tampil\s*[:=]\s*["']([A-Za-z0-9\-_]+)["']""")
JS_SRC_RE = re.compile(r"""src=["']([^"']+\.js[^"']*)["']""")
TABLE_TH_RE = re.compile(r"<th[^>]*>(.*?)</th>", re.S | re.I)
TABLE_TD_RE = re.compile(r"<td[^>]*>(.*?)</td>", re.S | re.I)
UPLOAD_RE = [
    re.compile(r'href="(https?://[^"]*/public/upload/[^"]+)"'),
    re.compile(r'href="(/public/upload/[^"]+)"'),
]
LOGIN_PAGE_SIZE = 14670  # size of the login HTML served for denied/invalid URLs


def strip_tags(s):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", s)).strip()


def sha256_file(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(chunk), b""):
            h.update(blk)
    return h.hexdigest()


class Client:
    """Cookie-keeping HTTP client with pacing + retry/backoff."""

    def __init__(self, pace=0.5, retries=4, timeout=45):
        self.pace, self.retries, self.timeout = pace, retries, timeout
        self.cj = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.ua = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")
        self.requests = 0

    def request(self, url, data=None, raw=False):
        body = urllib.parse.urlencode(data).encode() if isinstance(data, dict) else data
        last = None
        for attempt in range(self.retries):
            try:
                r = urllib.request.Request(
                    url, data=body, method="POST" if body is not None else "GET",
                    headers={"User-Agent": self.ua, "X-Requested-With": "XMLHttpRequest",
                             "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"})
                with self.op.open(r, timeout=self.timeout) as resp:
                    payload = resp.read()
                self.requests += 1
                time.sleep(self.pace)
                return payload if raw else payload.decode("utf-8", "ignore")
            except Exception as e:
                last = e
                time.sleep(2 * (attempt + 1))
        raise last

    def post(self, base, path, params):
        return self.request(base + path, data=params)

    def get(self, url, raw=False, timeout=None):
        old = self.timeout
        if timeout:
            self.timeout = timeout
        try:
            return self.request(url, raw=raw)
        finally:
            self.timeout = old


def parse_tables(html):
    """[(header[], rows[[]])] from every <table> in html."""
    out = []
    for tm in re.finditer(r"<table[^>]*>(.*?)</table>", html, re.S | re.I):
        seg = tm.group(1)
        hm = re.search(r"<thead[^>]*>(.*?)</thead>", seg, re.S | re.I)
        header = [strip_tags(th) for th in TABLE_TH_RE.findall(hm.group(1))] if hm else []
        bm = re.search(r"<tbody[^>]*>(.*?)</tbody>", seg, re.S | re.I)
        rows = []
        for tr in re.finditer(r"<tr[^>]*>(.*?)</tr>", bm.group(1) if bm else seg, re.S | re.I):
            cells = [strip_tags(td) for td in TABLE_TD_RE.findall(tr.group(1))]
            if cells:
                rows.append(cells)
        if rows or header:
            out.append((header, rows))
    return out


def extract_kv(html):
    """Form field -> value pairs (identitas / user-profil forms)."""
    vals = {}
    for m in re.finditer(r'<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"', html):
        vals[m.group(1)] = m.group(2)
    for m in re.finditer(r'<input[^>]*value="([^"]*)"[^>]*name="([^"]+)"', html):
        vals.setdefault(m.group(2), m.group(1))
    for m in re.finditer(r'<textarea[^>]*name="([^"]+)"[^>]*>(.*?)</textarea>', html, re.S):
        vals[m.group(1)] = strip_tags(m.group(2))
    return vals


def harvest_links(html, base):
    urls = set()
    for m in UPLOAD_RE[0].finditer(html):
        urls.add(m.group(1).rstrip('"'))
    # relative links need the origin: strip the trailing "/public" safely
    # (str.rstrip() would eat any of the letters p,u,b,l,i,c from the path)
    root = base[:-len("/public")] if base.endswith("/public") else base
    for m in UPLOAD_RE[1].finditer(html):
        urls.add(root + m.group(1))
    return urls


class Dumper:
    def __init__(self, args):
        self.a = args
        self.base = args.base.rstrip("/")
        self.c = Client(pace=args.pace, retries=args.retries)
        self.seen_reqs = set()       # (path, tuple(sorted params))
        self.links = set()           # unique upload URLs
        self.csv_rows = []           # manifest csv entries
        self.doc_rows = []           # manifest doc entries
        self.level = None

    # ---------- phase 1: auth ----------
    def login(self):
        html = self.c.post(self.base, "/ceklogin", {
            "username": self.a.user, "password": self.a.pw, "tahun": self.a.tahun})
        info = json.loads(html) if html.strip().startswith("{") else {}
        if info.get("status") != "sukses":
            sys.exit(f"[auth] FAILED: {html[:200]}")
        self.level = info.get("level")
        print(f"[auth] OK level={self.level}", flush=True)

    # ---------- request dedupe + harvest ----------
    def call(self, path, params):
        key = (path, tuple(sorted(params.items())))
        if key in self.seen_reqs:
            return None
        self.seen_reqs.add(key)
        html = self.c.post(self.base, path, params)
        self.links |= harvest_links(html, self.base)
        return html

    def save_tables(self, name, html):
        total = 0
        for i, (hdr, rows) in enumerate(parse_tables(html)):
            if not rows:
                continue
            total += len(rows)
            fn = f"data/{name}__{i}.csv"
            if self.a.dry_run or self.a.docs_only:
                self.csv_rows.append({"file": fn, "rows": len(rows), "columns": hdr})
                continue
            path = os.path.join(self.a.out, fn)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                if hdr:
                    w.writerow(hdr)
                w.writerows(rows)
            self.csv_rows.append({"file": fn, "rows": len(rows), "columns": hdr})
        if total:
            print(f"[data] {name}: {total} rows", flush=True)
        return total

    def save_kv(self, name, html):
        vals = extract_kv(html)
        if not vals:
            return 0
        fn = f"data/{name}__form.csv"
        if self.a.dry_run or self.a.docs_only:
            self.csv_rows.append({"file": fn, "rows": len(vals), "columns": ["field", "value"]})
            return len(vals)
        path = os.path.join(self.a.out, fn)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["field", "value"])
            w.writerows(sorted(vals.items()))
        self.csv_rows.append({"file": fn, "rows": len(vals), "columns": ["field", "value"]})
        print(f"[data] {name}: {len(vals)} form fields", flush=True)
        return len(vals)

    # ---------- phase 2a: module discovery ----------
    def module_sources(self, mod):
        """page html + page-specific js texts for a module."""
        page = self.c.get(f"{self.base}/admin/{mod}")
        self.links |= harvest_links(page, self.base)
        texts = [page]
        for src in JS_SRC_RE.findall(page):
            if "/plugins/" in src:
                continue
            url = src if src.startswith("http") else (
                self.base.split("/public")[0] + src if src.startswith("/") else self.base + "/" + src)
            if "adm-" in url or "su-" in url:
                try:
                    texts.append(self.c.get(url))
                except Exception:
                    pass
        return texts

    def discover(self, mod, texts):
        """Candidate (path, tampil) pairs from page + module JS.

        Handles both literals (`url: "/admin/x/data"`) and concat forms
        (`routePath = base_url + "/admin/x/"; url: routePath + "data"`).
        """
        paths, tampil = set(), set()
        for t in texts:
            paths.update(PATH_RE.findall(t))
            tampil.update(TAMPIL_RE.findall(t))
            # resolve `var = base_url + "/..."` then `url: var + "..."`
            vars_ = dict(re.findall(r"""(\w+)\s*=\s*base_url\s*\+\s*["']([^"']+)["']""", t))
            for var, suf in re.findall(r"""url\s*:\s*(\w+)\s*\+\s*["']([^"']*)["']""", t):
                if var in vars_:
                    paths.add(vars_[var] + suf)
        # prefer data-ish endpoints/tampil first
        pairs = []
        for p in sorted(paths, key=lambda x: ("data" not in x, x)):
            for tv in sorted(tampil, key=lambda x: ("data" not in x, x)):
                pairs.append((p, {"tampil": tv}))
        return pairs

    def dump_module(self, mod):
        texts = self.module_sources(mod)
        got = 0
        for path, params in self.discover(mod, texts):
            html = self.call(path, params)
            if html is None:
                continue
            got += self.save_tables(f"{mod}__{path.rstrip('/').split('/')[-1]}__{params['tampil']}", html)
        if not got:
            print(f"[data] {mod}: no tables from discovery", flush=True)

    # ---------- phase 2b: verified detail chains ----------
    def chains(self):
        # rencana-anggaran
        for u in CHAIN_ESELON:
            for th in CHAIN_YEARS:
                for jenis in ("master", "master-detail", "data-anggaran"):
                    html = self.call("/admin/perencana-rencana-anggaran/detail-data",
                                     {"unit_es": str(u), "tahun_ang": str(th), "jenis": jenis})
                    if not html:
                        continue
                    if jenis == "master":
                        self.save_tables(f"rencana__u{u}_y{th}_master", html)
                        continue
                    ep = ("detail-master-anggaran" if jenis == "master-detail"
                          else "detail-usulan-anggaran")
                    for pid in sorted(set(re.findall(r'<option value="(trxm[^"]+)"', html))):
                        h2 = self.call(f"/admin/perencana-rencana-anggaran/{ep}",
                                       {"penyusunan_id": pid})
                        if h2:
                            self.save_tables(f"rencana__u{u}_y{th}_{ep[:6]}_{pid[:20]}", h2)
        # data-dukung
        for u in CHAIN_ESELON:
            html = self.call("/admin/perencana-data-dukung/detail",
                             {"tampil": "detail", "unit_es": str(u)})
            if not html:
                continue
            self.save_tables(f"data-dukung__list_u{u}", html)
            for pid in sorted(set(re.findall(r'data-id="(pny[^"]+)"', html))):
                h2 = self.call("/admin/perencana-data-dukung/detail-penyusunan",
                               {"tampil": "detail-penyusunan", "data_id": pid, "unit_es": str(u)})
                if h2:
                    self.save_tables(f"data-dukung__u{u}_{pid[:24]}", h2)
        # usulan proposals
        for u in CHAIN_ESELON:
            html = self.call("/admin/perencana-usulan-anggaran/detail",
                             {"tampil": "detail-usulan", "unit_es": str(u)})
            if html:
                self.save_tables(f"usulan__list_u{u}", html)
        # perjadin
        html = self.call("/admin/perjadin-data/data", {"tampil": "perjadin-data"})
        if html:
            self.save_tables("perjadin__list", html)
            for pid in sorted(set(re.findall(r'data-id="(pjd[^"]+)"', html))):
                h2 = self.call("/admin/perjadin-data/data",
                               {"tampil": "perjadin-detail", "data_id": pid})
                if h2:
                    self.save_tables(f"perjadin__{pid[:26]}", h2)
        # arsip masters (UUID ids)
        for j in CHAIN_JENIS_ARSIP:
            html = self.call("/admin/arsip-master/jenis", {"jenis": j, "id_master": ""})
            if not html:
                continue
            for oid, label in re.findall(r'<option value="([^"]+)"[^>]*>([^<]*)', html):
                h2 = self.call("/admin/arsip-master/data",
                               {"tampil": "data-master-arsip", "data_id": oid})
                safe = re.sub(r"[^A-Za-z0-9]+", "_", label.strip())[:24]
                if h2:
                    self.save_tables(f"arsip-master__{safe}", h2)
        # forms
        self.save_kv("identitas",
                     self.call("/admin/identitas/data", {"tampil": "form-data", "data_id": "1"}) or "")
        self.save_kv("user-profil",
                     self.call("/superadmin/userprofil/data", {"tampil": "data-userprofil"}) or "")

    # ---------- phase 3: documents ----------
    def download_docs(self):
        from urllib.parse import urlparse
        os.makedirs(os.path.join(self.a.out, "documents"), exist_ok=True)
        urls = sorted(self.links)
        if self.a.max_docs:
            urls = urls[: self.a.max_docs]
        print(f"[docs] {len(urls)} unique URLs (deduped)", flush=True)
        ok = skip = fail = bad = 0
        total_bytes = 0
        for i, u in enumerate(urls, 1):
            rel = "/".join(urlparse(u).path.split("/")[3:])  # drop /public/upload
            path = os.path.join(self.a.out, "documents", rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            sha = None
            if os.path.exists(path) and 0 < os.path.getsize(path) != LOGIN_PAGE_SIZE:
                skip += 1
                sha = sha256_file(path)
                sz = os.path.getsize(path)
                total_bytes += sz
                self.doc_rows.append({"url": u, "file": f"documents/{rel}",
                                      "bytes": sz, "sha256": sha, "status": "exists"})
                continue
            try:
                data = self.c.get(u, raw=True, timeout=180)
                if len(data) == LOGIN_PAGE_SIZE or data[:20].lstrip().startswith((b"<!DOC", b"<html")):
                    bad += 1
                    self.doc_rows.append({"url": u, "file": None, "bytes": len(data),
                                          "sha256": None, "status": "html-blocked"})
                    continue
                with open(path, "wb") as f:
                    f.write(data)
                ok += 1
                total_bytes += len(data)
                self.doc_rows.append({"url": u, "file": f"documents/{rel}",
                                      "bytes": len(data),
                                      "sha256": hashlib.sha256(data).hexdigest(),
                                      "status": "downloaded"})
            except Exception as e:
                fail += 1
                self.doc_rows.append({"url": u, "file": None, "bytes": 0,
                                      "sha256": None, "status": f"error:{type(e).__name__}"})
            if i % 100 == 0:
                print(f"[docs] {i}/{len(urls)} ok={ok} skip={skip} fail={fail} "
                      f"bad={bad} {total_bytes // 1048576}MB", flush=True)
        print(f"[docs] done ok={ok} skip={skip} fail={fail} blocked={bad} "
              f"{total_bytes // 1048576}MB", flush=True)

    # ---------- phase 4: manifest ----------
    def manifest(self):
        m = {
            "target": self.base,
            "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "level": self.level,
            "http_requests": self.c.requests,
            "unique_endpoints": len(self.seen_reqs),
            "csv_files": len(self.csv_rows),
            "csv_rows": sum(r["rows"] for r in self.csv_rows),
            "document_urls": len(self.links),
            "document_files": len([d for d in self.doc_rows if d["file"]]),
            "document_bytes": sum(d["bytes"] for d in self.doc_rows),
            "csv": self.csv_rows,
            "documents": self.doc_rows,
        }
        path = os.path.join(self.a.out, "MANIFEST.json")
        os.makedirs(self.a.out, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(m, f, indent=1)
        print(f"[manifest] {path}: {m['csv_files']} csv / {m['csv_rows']} rows, "
              f"{m['document_files']} docs / {m['document_bytes'] // 1048576}MB", flush=True)

    # ---------- orchestration ----------
    def run(self):
        self.login()
        # module discovery + chains always run: they are the link harvest.
        # CSV writes are gated inside save_tables/save_kv (--docs-only = harvest only).
        for mod in MODULES:
            self.dump_module(mod)
        self.chains()
        if not self.a.data_only and not self.a.dry_run:
            self.download_docs()
        if self.a.dry_run:
            print(f"[dry-run] no files written; plan: {len(self.seen_reqs)} endpoints, "
                  f"{sum(r['rows'] for r in self.csv_rows)} csv rows (preview), "
                  f"{len(self.links)} document URLs", flush=True)
            return
        self.manifest()


# ---------- verification (offline) ----------
def selftest():
    sample = """
    <table id="t1"><thead><tr><th>NO</th><th>NAMA</th></tr></thead>
    <tbody><tr><td>1</td><td>Andi</td></tr><tr><td>2</td><td>Sari</td></tr></tbody></table>
    <a href="https://x/public/upload/arsip/1/a.pdf">p</a>
    <a href="/public/upload/penyusunan/b.pdf">q</a>
    <option value="trxm123">prog</option>
    <button data-id="pnyabc-123">view</button>
    <input name="nama" value="Kemenag">
    """
    tbls = parse_tables(sample)
    assert len(tbls) == 1 and len(tbls[0][1]) == 2 and tbls[0][0] == ["NO", "NAMA"], "table parse"
    links = harvest_links(sample, "https://x/public")
    assert links == {"https://x/public/upload/arsip/1/a.pdf",
                     "https://x/public/upload/penyusunan/b.pdf"}, f"links {links}"
    assert re.findall(r'<option value="(trxm[^"]+)"', sample) == ["trxm123"], "trxm ids"
    assert re.findall(r'data-id="(pny[^"]+)"', sample) == ["pnyabc-123"], "pny ids"
    kv = extract_kv(sample)
    assert kv.get("nama") == "Kemenag", "kv"
    # discovery: literal + concat forms
    js = ('var routePath = base_url + "/admin/biodata/";'
          '$.ajax({url: routePath + "data", data:{tampil: \'data-biodata\'}});'
          'url: base_url +"/admin/satker/data"')
    paths, tampil = set(), set()
    paths.update(PATH_RE.findall(js))
    tampil.update(TAMPIL_RE.findall(js))
    vars_ = dict(re.findall(r"""(\w+)\s*=\s*base_url\s*\+\s*["']([^"']+)["']""", js))
    for var, suf in re.findall(r"""url\s*:\s*(\w+)\s*\+\s*["']([^"']*)["']""", js):
        if var in vars_:
            paths.add(vars_[var] + suf)
    assert "/admin/biodata/data" in paths, f"concat resolve {paths}"
    assert "/admin/satker/data" in paths, f"literal {paths}"
    assert "data-biodata" in tampil, "tampil"
    # request dedupe
    seen = set()
    for p, pr in [("/a", {"tampil": "x"}), ("/a", {"tampil": "x"}), ("/b", {"tampil": "x"})]:
        seen.add((p, tuple(sorted(pr.items()))))
    assert len(seen) == 2, "request dedupe"
    # sha256 known vector
    assert hashlib.sha256(b"abc").hexdigest() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256"
    # sha256_file (resume path — was undefined, crashed re-runs with NameError)
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        fp = os.path.join(td, "probe.bin")
        with open(fp, "wb") as f:
            f.write(b"abc")
        assert sha256_file(fp) == hashlib.sha256(b"abc").hexdigest(), "sha256_file"
        # UTF-8 CSV write must work regardless of OS locale (Linux C/POSIX)
        args = type("A", (), {"out": td, "dry_run": False, "docs_only": False,
                              "base": "https://x/public", "pace": 0, "retries": 1})()
        d = Dumper(args)
        html = ("<table><thead><tr><th>NAMA</th></tr></thead><tbody>"
                "<tr><td>Pemeliharaan — Gedung “A” °C café</td></tr></tbody></table>")
        assert d.save_tables("locale_probe", html) == 1, "save_tables"
        raw = open(os.path.join(td, "data", "locale_probe__0.csv"), "rb").read()
        assert "café".encode("utf-8") in raw and "—".encode("utf-8") in raw, "utf-8 bytes on disk"
        assert d.doc_rows == [] or isinstance(d.doc_rows, list)
    print("SELFTEST OK: tables/links/ids/kv/discovery/dedupe/sha256/sha256_file/utf8-csv")


def main():
    # Linux servers often run with C/POSIX locale (ASCII stdout/files).
    # Force UTF-8 everywhere so dumps and logs never crash on non-ASCII data.
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="Sistem Pedati V.3.0 end-to-end dumper (authorized use)")
    ap.add_argument("--base", help="e.g. https://host/public")
    ap.add_argument("--user")
    ap.add_argument("--password", dest="pw")
    ap.add_argument("--tahun", default="2026")
    ap.add_argument("--out", help="output directory")
    ap.add_argument("--pace", type=float, default=0.5, help="seconds between requests")
    ap.add_argument("--retries", type=int, default=4)
    ap.add_argument("--dry-run", action="store_true", help="discover + plan only, write nothing")
    ap.add_argument("--data-only", action="store_true")
    ap.add_argument("--docs-only", action="store_true")
    ap.add_argument("--max-docs", type=int, default=0, help="cap documents (0=all)")
    ap.add_argument("--selftest", action="store_true", help="offline unit test, no network")
    a = ap.parse_args()

    if a.selftest:
        selftest()
        return
    missing = [n for n, v in [("--base", a.base), ("--user", a.user),
                              ("--password", a.pw), ("--out", a.out)] if not v]
    if missing:
        sys.exit(f"missing required: {', '.join(missing)} (explicit target required)")
    if not a.base.startswith("http"):
        sys.exit("--base must be a full URL")

    Dumper(a).run()


if __name__ == "__main__":
    main()
