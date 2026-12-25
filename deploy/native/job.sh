#!/bin/sh
set -eu

set --
while IFS= read -r source; do
  [ -n "${source}" ] && set -- "$@" "${source}"
done < /input/source-arguments

[ "$#" -gt 0 ]
yarac "$@" /tmp/candidate.yarc
set -- /input/samples/sample-*.bin
exec /opt/yaradec/exact-scanner \
  --rules /input/original.yarc \
  --candidate /tmp/candidate.yarc \
  "$@"
