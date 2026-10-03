#!/bin/sh
# Make 'grandmashield' available as a command (works with sudo too).
set -e
DIR="$(cd "$(dirname "$0")/.." && pwd)"
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || { echo "Python 3.10+ required"; exit 1; }
ln -sf "$DIR/grandmashield-run" /usr/local/bin/grandmashield
echo "Installed: $(command -v grandmashield) -> $DIR/grandmashield-run"
grandmashield --version
