#!/bin/sh
# start.sh - alias for dump.sh. Runs the full dump with no arguments.
# Everything lives in dump.sh; this file exists so either name works.
exec sh "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/dump.sh" "$@"
