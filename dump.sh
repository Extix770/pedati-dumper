#!/bin/sh
# ---------------------------------------------------------------------------
# dump.sh - one-command runner for pedati_dumper.py
#
#     ./dump.sh              full dump  ->  ./pedati-loot
#     ./start.sh             identical (alias)
#     ./dump.sh --dry-run    plan only, write nothing
#     ./dump.sh --help       tool options
#
# No arguments, no typing: the target and account below are used automatically.
# Override any value without editing this file:
#
#     PEDATI_OUT=/tmp/x ./dump.sh --max-docs 10
#
# or drop a ./config.sh next to this script (see config.sh.example).
# Precedence:  environment  >  config.sh  >  built-in default.
#
# POSIX sh only (tested with dash and bash), Python 3.8+ standard library.
# Linux and macOS. Nothing else to install.
# ---------------------------------------------------------------------------
set -eu

# --- work from our own directory so the tool is always found ---------------
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$HERE"

# --- remember values exported by the caller BEFORE config.sh is sourced -----
E_BASE=${PEDATI_BASE-}
E_USER=${PEDATI_USER-}
E_PASS=${PEDATI_PASSWORD-}
E_TAHUN=${PEDATI_TAHUN-}
E_OUT=${PEDATI_OUT-}
E_PACE=${PEDATI_PACE-}
E_RETRIES=${PEDATI_RETRIES-}
E_SELFTEST=${PEDATI_SELFTEST-}

if [ -f "$HERE/config.sh" ]; then
    # shellcheck disable=SC1091
    . "$HERE/config.sh"
fi

# environment wins over config.sh
[ -n "$E_BASE" ]     && PEDATI_BASE=$E_BASE
[ -n "$E_USER" ]     && PEDATI_USER=$E_USER
[ -n "$E_PASS" ]     && PEDATI_PASSWORD=$E_PASS
[ -n "$E_TAHUN" ]    && PEDATI_TAHUN=$E_TAHUN
[ -n "$E_OUT" ]      && PEDATI_OUT=$E_OUT
[ -n "$E_PACE" ]     && PEDATI_PACE=$E_PACE
[ -n "$E_RETRIES" ]  && PEDATI_RETRIES=$E_RETRIES
[ -n "$E_SELFTEST" ] && PEDATI_SELFTEST=$E_SELFTEST

# --- built-in defaults -----------------------------------------------------
: "${PEDATI_BASE:=https://pedati.bantenkemenag.net/public}"
: "${PEDATI_USER:=admin}"
: "${PEDATI_PASSWORD:=adminpedati32}"
: "${PEDATI_TAHUN:=2026}"
: "${PEDATI_OUT:=$HERE/pedati-loot}"
: "${PEDATI_PACE:=0.5}"
: "${PEDATI_RETRIES:=4}"
: "${PEDATI_SELFTEST:=1}"

# --- sanity checks ---------------------------------------------------------
if [ ! -f "$HERE/pedati_dumper.py" ]; then
    echo "error: pedati_dumper.py not found next to $0" >&2
    echo "       (clone the whole repository, not just this script)" >&2
    exit 1
fi

# find a Python >= 3.8 (never assume `python3` is new enough, never assume
# `python` exists - on many Linux boxes it is Python 2 or missing entirely)
PY=
for cand in python3 python3.13 python3.12 python3.11 python3.10 python3.9 python; do
    if command -v "$cand" >/dev/null 2>&1; then
        if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,8) else 1)' \
                >/dev/null 2>&1; then
            PY=$cand
            break
        fi
    fi
done
if [ -z "$PY" ]; then
    echo "error: Python 3.8+ not found on PATH" >&2
    echo "       Debian/Ubuntu : sudo apt install python3" >&2
    echo "       RHEL/CentOS   : sudo yum install python3" >&2
    exit 1
fi

# --- single-instance lock (two concurrent dumps would fight over the same
#     files; a stale lock from a killed run must not block the next one) -----
mkdir -p "$PEDATI_OUT"
LOCK="$PEDATI_OUT/.dump.lock"
if [ -f "$LOCK" ]; then
    OLD=$(cat "$LOCK" 2>/dev/null || true)
    if [ -n "$OLD" ] && kill -0 "$OLD" 2>/dev/null; then
        echo "error: a dump is already running (pid $OLD, lock $LOCK)" >&2
        echo "       wait for it, or delete the lock if that pid is really gone" >&2
        exit 1
    fi
    echo "[*] removing stale lock (pid ${OLD:-?} is no longer running)"
    rm -f "$LOCK"
fi
printf '%s\n' "$$" > "$LOCK"
# fire on normal exit, Ctrl-C, kill and hangup
trap 'rm -f "$LOCK"' 0
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# --- optional pre-flight self-check (offline, ~1s, aborts on failure) ------
if [ "$PEDATI_SELFTEST" = "1" ]; then
    echo "[*] selftest ..."
    if ! "$PY" pedati_dumper.py --selftest; then
        echo "error: selftest FAILED - dump not started" >&2
        exit 1
    fi
fi

echo "[*] target : $PEDATI_BASE"
echo "[*] account: $PEDATI_USER (tahun $PEDATI_TAHUN)"
echo "[*] output : $PEDATI_OUT"
echo "[*] python : $PY ($("$PY" -V 2>&1))"
echo "[*] starting dump - re-run any time, finished files are skipped"
echo

# unbuffered stdout so the log is live; explicit UTF-8 so a C/POSIX locale
# on a headless Linux box can never crash on non-ASCII data
PYTHONUNBUFFERED=1
PYTHONIOENCODING=utf-8
PYTHONUTF8=1
export PYTHONUNBUFFERED PYTHONIOENCODING PYTHONUTF8

# extra arguments are passed straight through, e.g. ./dump.sh --dry-run
"$PY" pedati_dumper.py \
    --base     "$PEDATI_BASE" \
    --user     "$PEDATI_USER" \
    --password "$PEDATI_PASSWORD" \
    --tahun    "$PEDATI_TAHUN" \
    --out      "$PEDATI_OUT" \
    --pace     "$PEDATI_PACE" \
    --retries  "$PEDATI_RETRIES" \
    "$@"

# the exit trap above removes the lock either way
