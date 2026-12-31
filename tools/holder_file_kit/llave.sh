#!/bin/bash
# Runs the programs of the opened key file from memory: nothing is installed.
set -eu
umask 077
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if [ "$(uname -sm)" != "Linux x86_64" ]; then
  echo "Hace falta una computadora con Linux de 64 bits (Intel o AMD)." >&2; exit 2
fi
echo "Preparando, esperá..." >&2
work=$(mktemp -d /dev/shm/llave-XXXXXXXX)
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT TERM
tar -xzf "$here/programas.tar.gz" -C "$work"
"$work/python/bin/python3" -I "$work/run.py" --opened "$here" --work "$work" "$@"
