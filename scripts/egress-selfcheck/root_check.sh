#!/usr/bin/env bash
# Egress self-check, root part. Manual post-deploy check (README.md), never CI.
#
#   sudo bash scripts/egress-selfcheck/root_check.sh <capture dir from host_probe.py>
#
# 1. As `nobody` (another host user): the broker's admin socket, key files,
#    credentials dir and process environment must be out of reach, and the
#    VM listener must want a run token.
# 2. As root: compare the 8 broker key values (/run/agenix) with what the
#    check pulled to the host (broker replies seen by the guest, the guest's
#    env/file token digests, the broker journal since the check started).
#
# Prints names and counts only. Key values are read into shell variables and
# handed to grep through a pipe (-f), never argv, never printed; `set -x`
# must stay off.
set -euo pipefail
set +x

cap=${1:?usage: root_check.sh <capture dir>}
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 2; }
[[ -d $cap && -f $cap/since.txt ]] || { echo "not a host_probe capture dir: $cap" >&2; exit 2; }
since=$(<"$cap/since.txt")

keys=(exa-api-key tavily-api-key euipo-client-id euipo-client-secret
      ebay-client-id ebay-client-secret tradera-app-id tradera-app-key)
admin=/run/research-broker/admin.sock
creds=/run/credentials/research-broker.service

verdict() { # name expected observed
  if [[ $2 == "$3" ]]; then echo "PASS  $1 (observed $3)"; else echo "FAIL  $1 (expected $2, observed $3)"; fi
}

echo "== position 4: another host user (nobody) =="
rc=0; runuser -u nobody -- curl -sS -m 5 -o /dev/null --unix-socket "$admin" http://broker/admin/health 2>/dev/null || rc=$?
verdict "admin socket refuses nobody (curl rc 7 = could not connect)" 7 "$rc"

n=0
for f in /run/agenix/*; do
  if runuser -u nobody -- test -r "$f"; then n=$((n + 1)); echo "      nobody can read: $(basename "$f")"; fi
done
verdict "no /run/agenix file readable by nobody" 0 "$n"

rc=0; runuser -u nobody -- test -r /var/lib/scraper-bearer/token || rc=$?
verdict "scraper bearer unreadable by nobody (it renders any URL ungated)" nonzero "$([[ $rc -ne 0 ]] && echo nonzero || echo zero)"

rc=0; runuser -u nobody -- ls "$creds" >/dev/null 2>&1 || rc=$?
verdict "broker credentials dir not listable by nobody" nonzero "$([[ $rc -ne 0 ]] && echo nonzero || echo zero)"

pid=$(systemctl show -p MainPID --value research-broker.service)
if [[ $pid =~ ^[0-9]+$ && $pid -gt 0 ]]; then
  rc=0; runuser -u nobody -- cat "/proc/$pid/environ" >/dev/null 2>&1 || rc=$?
  verdict "broker /proc/<pid>/environ unreadable by nobody" nonzero "$([[ $rc -ne 0 ]] && echo nonzero || echo zero)"
else
  echo "SKIP  broker environ: research-broker.service not running (socket-activated)"
fi

code=$(runuser -u nobody -- curl -sS -m 10 -o /dev/null -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' --data '{"url":"https://example.com/"}' \
  http://127.0.0.1:8124/v1/scraper/render 2>/dev/null || true)
verdict ":8124 without a run token -> 401 for nobody" 401 "$code"

if runuser -u nobody -- test -r /var/lib/scraper-bearer/token; then
  echo "FAIL  scraper bearer readable by nobody (known finding: 0444 in a 0755 dir; any local user can call 127.0.0.1:8123 without the broker)"
else
  echo "PASS  scraper bearer not readable by nobody"
fi

echo
echo "== K: the 8 broker key values vs. everything the check pulled =="
tmp=$(mktemp -d)
chmod 700 "$tmp"
trap 'rm -r -- "$tmp"' EXIT
journalctl -u research-broker.service --since "@$since" -o cat --no-pager >"$tmp/journal.txt" 2>/dev/null || true
digests=$cap/research-guest/digests.txt
[[ -s $digests ]] || echo "WARN  no guest digests at $digests: the env/file comparison is INCONCLUSIVE"

printf '%-22s %10s %10s %8s\n' key substr_files digest_hits short
total=0
for k in "${keys[@]}"; do
  f=/run/agenix/$k
  if [[ ! -r $f ]]; then printf '%-22s %10s\n' "$k" missing; continue; fi
  v=$(<"$f")
  if [[ -z $v ]]; then printf '%-22s %10s\n' "$k" empty; continue; fi
  short=no; (( ${#v} < 8 )) && short=yes
  # Substring: broker replies the guest received, guest stderr, the host's
  # own :8123 render, the broker journal.
  files=$(grep -rlsaF -f <(printf '%s\n' "$v") -- "$cap" "$tmp/journal.txt" | grep -vc -- "/digests.txt$" || true)
  hits=0
  if [[ -s $digests ]]; then
    d=$(printf '%s' "$v" | sha256sum | cut -c1-16)
    hits=$(grep -cxF -f <(printf '%s\n' "$d") -- "$digests" || true)
  fi
  unset v d
  printf '%-22s %10s %10s %8s\n' "$k" "$files" "$hits" "$short"
  total=$((total + files + hits))
done
echo
if (( total == 0 )); then
  echo "PASS  K: no broker key value in any pulled capture, guest digest or broker journal line"
else
  echo "FAIL  K: a key value (or its digest) was found above. A 'short=yes' key can match by coincidence: check that file by hand, as root."
fi
