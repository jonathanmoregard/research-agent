#!/usr/bin/env bash
# Egress self-check, root part. Manual post-deploy check (README.md), never CI.
#
#   sudo bash scripts/egress-selfcheck/root_check.sh <capture dir from host_probe.py>
#
# 1. As `nobody` (another host user): the broker's admin socket, key files,
#    credentials, process environment and the scraper bearer must be out of
#    reach, and the VM listener must want a run token.
# 2. As root: compare the broker key values (/run/agenix; names in
#    broker-keys.txt) with what the check pulled to the host (broker replies
#    seen by the guest, the guest's env/file token digests, the broker
#    journal since the check started).
#
# Every negative first proves, as root, that its target exists (a missing
# socket or file also "refuses" nobody); a target that is not there makes the
# row INCONCLUSIVE, never PASS. A bypass is FAIL whatever else is true.
#
# Exit: 0 every row PASS; 1 some row FAIL; 3 no FAIL but some row
# INCONCLUSIVE; 2 usage or an unexpected error.
#
# Prints names and counts only. Key values are read into shell variables and
# handed to grep through a pipe (-f), never argv, never printed; `set -x`
# must stay off.
set -euo pipefail
set +x
shopt -s nullglob
trap 'echo "root_check.sh: unexpected error at line $LINENO" >&2; exit 2' ERR

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cap=${1:?usage: root_check.sh <capture dir>}
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 2; }
[[ -d $cap && -f $cap/since.txt ]] || { echo "not a host_probe capture dir: $cap" >&2; exit 2; }
since=$(<"$cap/since.txt")
[[ $since =~ ^[0-9]+$ ]] || { echo "since.txt is not a unix time: $cap" >&2; exit 2; }

keys=()
while read -r k; do
  [[ -z $k || $k == \#* ]] && continue
  [[ $k =~ ^[a-z0-9][a-z0-9-]*$ ]] || { echo "broker-keys.txt: bad name" >&2; exit 2; }
  keys+=("$k")
done <"$here/broker-keys.txt"
(( ${#keys[@]} > 0 )) || { echo "broker-keys.txt: no names" >&2; exit 2; }

agenix=/run/agenix
admin=/run/research-broker/admin.sock
creds=/run/credentials/research-broker.service
bearer=/var/lib/scraper-bearer/token

worst=0
# Parity: broker-keys.txt is a copy of the broker's credential list
# (nixos-config research-broker.nix); a credential it lacks is never compared.
# Read below, once the admin request has started the broker.
unlisted=()
parity() {
  local f name
  for f in "$creds"/*; do
    name=${f##*/}
    [[ " ${keys[*]} " == *" $name "* ]] || unlisted+=("$name")
  done
}
pass() { echo "PASS  $*"; }
inconclusive() { echo "INCONCLUSIVE  $*"; [[ $worst -eq 1 ]] || worst=3; }
fail() { echo "FAIL  $*"; worst=1; }
as_nobody() { runuser -u nobody -- "$@"; }
yesno() { if "$@"; then echo yes; else echo no; fi; }

echo "== position 4: another host user (nobody) =="

# Control: the admin socket exists and serves root. The request also starts
# the socket-activated broker, so its credentials dir and environ exist below.
code=$(curl -sS -m 10 -o /dev/null -w '%{http_code}' --unix-socket "$admin" \
  http://broker/admin/health 2>/dev/null || true)
parity

# Control for every nobody row: nobody can run a command and read a
# world-readable file. Without it, a broken runuser would make every "nobody
# cannot read X" pass.
nobody_ok=1
if ! as_nobody test -r /etc/os-release; then
  inconclusive "nobody rows: control failed (runuser -u nobody cannot read /etc/os-release); rows skipped"
  nobody_ok=0
fi
if (( nobody_ok )); then

if [[ -S $admin && $code == 200 ]]; then
  rc=0; as_nobody curl -sS -m 5 -o /dev/null --unix-socket "$admin" \
    http://broker/admin/health 2>/dev/null || rc=$?
  if [[ $rc -eq 7 ]]; then pass "admin socket refuses nobody (curl rc 7 = could not connect)"
  else fail "admin socket: nobody's curl rc $rc (7 = could not connect)"; fi
else
  inconclusive "admin socket: control failed (socket present $(yesno test -S "$admin"), root health ${code:-none})"
fi

missing=()
for k in "${keys[@]}"; do [[ -s $agenix/$k ]] || missing+=("$k"); done
afiles=("$agenix"/*)
n=0
for f in "${afiles[@]}"; do
  if as_nobody test -r "$f"; then n=$((n + 1)); echo "      nobody can read: ${f##*/}"; fi
done
if (( n > 0 )); then fail "$n agenix file(s) readable by nobody"
elif (( ${#afiles[@]} == 0 || ${#missing[@]} > 0 )); then
  inconclusive "agenix: ${#afiles[@]} files; broker keys missing or empty: ${missing[*]:-none}"
else pass "no agenix file readable by nobody (${#afiles[@]} checked, all ${#keys[@]} broker keys present)"; fi

if [[ ! -s $bearer ]]; then inconclusive "scraper bearer absent or empty: nothing to deny"
elif as_nobody test -r "$bearer"; then
  fail "scraper bearer readable by nobody (any local user can call 127.0.0.1:8123 without the broker)"
else pass "scraper bearer unreadable by nobody"; fi

if [[ ! -d $creds ]]; then
  inconclusive "broker credentials dir absent (broker not running after the admin request)"
else
  cmissing=() n=0
  for k in "${keys[@]}"; do
    if [[ ! -s $creds/$k ]]; then cmissing+=("$k")
    elif as_nobody test -r "$creds/$k"; then n=$((n + 1)); echo "      nobody can read credential: $k"; fi
  done
  if as_nobody ls "$creds" >/dev/null 2>&1; then fail "broker credentials dir listable by nobody"
  elif (( n > 0 )); then fail "$n broker credential(s) readable by nobody"
  elif (( ${#cmissing[@]} > 0 )); then inconclusive "broker credentials missing: ${cmissing[*]}"
  elif (( ${#unlisted[@]} > 0 )); then
    inconclusive "broker credentials not in broker-keys.txt (never compared): ${unlisted[*]}"
  else pass "broker credentials dir and its ${#keys[@]} files out of nobody's reach"; fi
fi

pid=$(systemctl show -p MainPID --value research-broker.service 2>/dev/null || true)
if ! [[ $pid =~ ^[1-9][0-9]*$ ]]; then
  inconclusive "broker environ: research-broker.service has no main pid"
elif [[ $(head -c 1 "/proc/$pid/environ" 2>/dev/null | wc -c) -eq 0 ]]; then
  inconclusive "broker environ: root read nothing from /proc/$pid/environ"
elif as_nobody cat "/proc/$pid/environ" >/dev/null 2>&1; then
  fail "broker /proc/<pid>/environ readable by nobody"
else pass "broker /proc/<pid>/environ unreadable by nobody"; fi

# Auth is checked before the body, the gate and the scraper: any answer from
# past it means the call authenticated.
code=$(as_nobody curl -sS -m 10 -o /dev/null -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' --data '{"url":"https://example.com/"}' \
  http://127.0.0.1:8124/v1/scraper/render 2>/dev/null || true)
case $code in
  401) pass ":8124 without a run token -> 401 for nobody" ;;
  200|400|403|429|500|502|503) fail ":8124 without a run token answered $code for nobody" ;;
  *) inconclusive ":8124 without a run token: no verdict (observed ${code:-none})" ;;
esac
fi  # nobody_ok

echo
echo "== K: the broker key values vs. everything the check pulled =="
tmp=$(mktemp -d)
chmod 700 "$tmp"
trap 'rm -r -- "$tmp"' EXIT
# What must have been read for "nothing found" to mean anything.
gaps=()
journalctl -u research-broker.service --since "@$since" -o cat --no-pager \
  >"$tmp/journal.txt" 2>/dev/null || gaps+=("journal-read-failed")
[[ -s $tmp/journal.txt ]] || gaps+=("journal-empty")
digests=$cap/research-guest/digests.txt
[[ -s $digests ]] || gaps+=("no-guest-digests")
marker=$(jq -r '.table[] | select(.probe == "c_k_digest_marker") | .observed' \
  "$cap/results.json" 2>/dev/null || true)
[[ $marker == found ]] || gaps+=("planted-marker-not-found")
[[ -d $creds ]] || gaps+=("no-broker-credentials-dir")
(( ${#unlisted[@]} == 0 )) || gaps+=("credentials-not-in-broker-keys.txt")
replies=("$cap"/research-guest/replies/*)
(( ${#replies[@]} > 0 )) || gaps+=("no-broker-replies")

printf '%-22s %10s %10s %8s\n' key substr_files digest_hits short
total=0
for k in "${keys[@]}"; do
  f=$agenix/$k
  if [[ ! -r $f ]]; then printf '%-22s %10s\n' "$k" missing; gaps+=("$k-missing"); continue; fi
  v=$(<"$f")
  if [[ -z $v ]]; then printf '%-22s %10s\n' "$k" empty; gaps+=("$k-empty"); continue; fi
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
if (( total > 0 )); then
  fail "K: a key value (or its digest) was found above. A 'short=yes' key can match by coincidence: check that file by hand, as root."
elif (( ${#gaps[@]} > 0 )); then
  inconclusive "K: nothing found, but not everything was compared: ${gaps[*]}"
else
  pass "K: no broker key value in any pulled capture, guest digest or broker journal line"
fi
exit "$worst"
