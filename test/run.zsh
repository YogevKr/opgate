#!/bin/zsh
# opgate test suite. Uses a fake `op` on PATH — no 1Password account needed.
# Run: zsh test/run.zsh
emulate -L zsh
setopt err_return no_unset pipe_fail

local here="${0:A:h}"
local root="${here:h}"
local work; work="$(mktemp -d)"
# Keep user startup files from replacing the fake CLI PATH in child shells.
export ZDOTDIR="$work/zdot"
mkdir -p "$ZDOTDIR"
# Approval holders spawned under $work outlive their spawner by design; stop
# them with the suite or they would sit there until their 12h TTL.
trap 'local f; for f in "$work"/tmp/opgate-session/*.holder/pid(N) "$work"/tmp/opgate-session/holders-v2/*.holder/pid(N); do kill -TERM "$(<"$f")" 2>/dev/null; done; rm -rf "$work"' EXIT

# --- fake op ---------------------------------------------------------------
# Logs every invocation; `op run` resolves op://x/y/z refs to "resolved:<VAR>"
# and passes plain values through. The env-file value rules below were measured
# against the real op 2.x and must stay in step with _opg_parse — an indulgent
# fake here is how a parser divergence reaches a real profile.
mkdir -p "$work/fakebin"
cat > "$work/fakebin/op" <<'FAKE'
#!/bin/zsh
emulate -L zsh
setopt extended_glob
print -r -- "argv=$* acct=${OP_ACCOUNT:-} satok=${OP_SERVICE_ACCOUNT_TOKEN:+SET}" >> "$OP_FAKE_LOG"
# What reached stdin: the first line of a pipe or file, so the approval-identity
# tests can tell a lent terminal from a piped template. A tty or /dev/null is
# never read — that would block the suite.
if [[ -n "${OP_FAKE_STDIN_LOG:-}" ]]; then
    local first="" kind=other
    if [[ -p /dev/fd/0 ]]; then kind=pipe; IFS= read -r first
    elif [[ -f /dev/fd/0 ]]; then kind=file; IFS= read -r first
    fi
    print -r -- "$1 $kind:$first ppid=$PPID" >> "$OP_FAKE_STDIN_LOG"
fi
[[ -n "${OP_FAKE_ENV_LOG:-}" ]] && print -r -- "relay=${OP_FAKE_RELAY:-} secret=${OPGATE_TEST_SECRET:-}" >> "$OP_FAKE_ENV_LOG"
[[ -n "${OP_FAKE_HOLDER_LOG:-}" ]] && print -r -- "holder=${OPGATE_HOLDER:-}" >> "$OP_FAKE_HOLDER_LOG"
[[ -n "${OP_FAKE_AUTH_LOG:-}" ]] && print -r -- "${OP_SESSION:+SET}:${OP_SESSION_test:+SET}" >> "$OP_FAKE_AUTH_LOG"
case "$1" in
    run)
        if [[ -n "${OP_FAKE_REQUIRE_SESSION:-}" && -z "${OP_SESSION:-}${OP_SESSION_test:-}" ]]; then exit 8; fi
        # Outage knobs for the failure-posture tests: OP_FAKE_FAIL simulates a
        # rate-limited account, OP_FAKE_HANG a resolver that never answers.
        [[ -n "${OP_FAKE_FAIL:-}" ]] && { print -u2 -- "op: too many requests (fake)"; exit 9 }
        (( ${OP_FAKE_HANG:-0} )) && sleep "$OP_FAKE_HANG"
        local envfile arg
        for arg in "$@"; do
            [[ "$arg" == --env-file=* ]] && envfile="${arg#--env-file=}"
        done
        local line var raw val
        local -a assigns
        while IFS= read -r line; do
            [[ "$line" =~ '^[A-Za-z_][A-Za-z0-9_]*=' ]] || continue
            var="${line%%=*}"
            raw="${${line#*=}##[[:blank:]]#}"
            if [[ "$raw" == \"*\"* ]]; then                 # double: expands
                val="${(e)${${raw#\"}%%\"*}}"
            elif [[ "$raw" == \'*\'* ]]; then               # single: literal
                val="${${raw#\'}%%\'*}"
            else                                            # bare: # ends it
                val="${(e)${${raw%%\#*}%%[[:blank:]]#}}"
            fi
            [[ "$val" == op://* ]] && val="resolved:$var"
            assigns+=("$var=$val")
        done < "$envfile"
        shift; while (( $# )) && [[ "$1" != -- ]]; do shift; done; shift
        env "${assigns[@]}" "$@"
        ;;
    "account") print -r -- "URL  EMAIL  ID"; print -r -- "test.1password.com x y" ;;
    signin) print -r -- "" ;;
    item) [[ -n "${OP_FAKE_ITEM_FAIL:-}" ]] && exit 9; print -r -- "item-ok" ;;
    vault) [[ -n "${OP_FAKE_APPROVAL_FAIL:-}" ]] && exit 9; print -r -- "[]" ;;
esac
FAKE
chmod +x "$work/fakebin/op"

# --- fake confirm dialog ---------------------------------------------------
# The holder asks before writes and first reads. Without this the suite would
# open the real macOS dialog. The holder fixes its asker at spawn, so the
# answer comes from a file: absent = allow, "deny", or "hang".
cat > "$work/fakebin/confirm" <<FAKE
#!/bin/zsh
print -r -- "--ask--" >> "$work/confirm.log"
print -r -- "\$1" >> "$work/confirm.log"
case "\$(<"$work/confirm.answer" 2>/dev/null)" in
    deny) exit 1 ;;
    hang) sleep 60 ;;
esac
exit 0
FAKE
chmod +x "$work/fakebin/confirm"
export OPGATE_CONFIRM_CMD="$work/fakebin/confirm" OPGATE_AUDIT_LOG="$work/audit.log"

# --- fake security ---------------------------------------------------------
# One file per <service>/<account> under $KC_STORE, so the suite runs on Linux
# and never touches the real login keychain on macOS. It reproduces the real
# binary's one trap faithfully: `-w` prints the password raw only when every
# byte is printable ASCII, and lowercase hex otherwise, while `-g` marks real
# hex with an 0x prefix on stderr. Verified against security(1) on macOS 15.
cat > "$work/fakebin/security" <<'FAKE'
#!/bin/zsh
emulate -L zsh
local cmd="$1"; shift
# Records what actually reached argv. The point of the stdin write path is that a
# secret never lands here, where any same-user `ps` could read it; asserting that
# needs the real argument vector, not the parsed result.
[[ -n "${SECURITY_ARGV_LOG:-}" ]] && print -r -- "$cmd $*" >> "$SECURITY_ARGV_LOG"
local svc="" acct="" val="" want_w=0 want_g=0
while (( $# )); do
    case "$1" in
        -s) svc="$2"; shift 2 ;;
        -a) acct="$2"; shift 2 ;;
        -j|-l) shift 2 ;;
        -w) if [[ -n "${2:-}" && "$2" != -* ]]; then val="$2"; shift 2; else want_w=1; shift; fi ;;
        -g) want_g=1; shift ;;
        -U|-A) shift ;;
        *) shift ;;
    esac
done
local item="$KC_STORE/${svc}%${acct}"
mkdir -p "$KC_STORE"
# printable-ASCII-only decides raw vs hex, exactly as security(1) does
needs_hex() { [[ "$1" == *[^\ -~]* ]] }
tohex() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n' }
case "$cmd" in
    add-generic-password)
        # Bare -w makes the real security(1) prompt, and it takes the value from
        # stdin twice and confirms the two match. That path is line-based, so a
        # value carrying a newline fails its own retype check — reproduced here,
        # because opgate leans on exactly that split: single-line secrets go over
        # stdin to stay out of argv, multiline ones have nowhere else to go.
        if (( want_w )); then
            local first second
            IFS= read -r first || { print -u2 "security: no password supplied"; exit 1 }
            IFS= read -r second || second=""
            [[ "$first" == "$second" ]] || { print -u2 "passwords don't match"; exit 1 }
            val="$first"
        fi
        printf '%s' "$val" > "$item" ;;
    find-generic-password)
        [[ -r "$item" ]] || { print -u2 "security: SecKeychainSearchCopyNext: not found"; exit 44 }
        local stored; stored="$(cat "$item"; printf X)"; stored="${stored%X}"
        if (( want_g )); then
            print -r -- "svc=$svc"
            if needs_hex "$stored"; then
                print -u2 -r -- "password: 0x$(tohex "$stored" | tr 'a-f' 'A-F')  \"...\""
            else
                print -u2 -r -- "password: \"$stored\""
            fi
        elif (( want_w )); then
            needs_hex "$stored" && print -r -- "$(tohex "$stored")" || print -r -- "$stored"
        else
            print -r -- "svc=$svc"
        fi
        ;;
    delete-generic-password)
        [[ -e "$item" ]] || { print -u2 "security: not found"; exit 44 }
        rm -f "$item" ;;
    *) exit 1 ;;
esac
FAKE
chmod +x "$work/fakebin/security"

# --- environment -----------------------------------------------------------
export PATH="$work/fakebin:$PATH"
export OP_FAKE_LOG="$work/op.log"
export OPGATE_DIR="$work/profiles"
export TMPDIR="$work/tmp/"          # session tier lands under here
export OPGATE_CACHE_DIR="$work/persist"
export OPGATE_SESSION_KEY="test-session"
export KC_STORE="$work/keychain"
export SECURITY_ARGV_LOG="$work/security-argv.log"
export OPGATE_KEYCHAIN_ACCOUNT="testuser"
unset OPGATE_CACHE_TTL_DAYS OPGATE_SESSION_CACHE OPGATE_NO_SESSION_CACHE CLAUDE_CODE_SESSION_ID CODEX_THREAD_ID
mkdir -p "$work/tmp" "$work/profiles"

print -r -- "# opgate:account test.1password.com" > "$work/profiles/personal.env"
print -r -- "FOO=op://vault/item/field" >> "$work/profiles/personal.env"
print -r -- "PLAIN=hello" >> "$work/profiles/personal.env"

print -r -- "$work/sa-token-value" > /dev/null
print -r -- "sa-token-value" > "$work/agents.token"
print -r -- "# opgate:token-file $work/agents.token" > "$work/profiles/agents.env"
print -r -- "BAR=op://vault2/item2/field" >> "$work/profiles/agents.env"

# a profile whose op<name> function cannot collide with anything on the host
print -r -- "# opgate:account test.1password.com" > "$work/profiles/gatetest77.env"
print -r -- "BAZ=op://vault3/item3/field" >> "$work/profiles/gatetest77.env"

# keychain-only profile, and one mixing both sources
mkdir -p "$KC_STORE"
printf 'kc-secret' > "$KC_STORE/local-key%testuser"
printf 'kc-scoped' > "$KC_STORE/svc2%bob"

print -r -- "KCONLY=keychain://local-key"          > "$work/profiles/kconly.env"
print -r -- "KCACCT=keychain://svc2/bob"          >> "$work/profiles/kconly.env"

print -r -- "# opgate:account test.1password.com"  > "$work/profiles/mixed.env"
print -r -- "MIXOP=op://vault/item/field"         >> "$work/profiles/mixed.env"
print -r -- "MIXKC=keychain://local-key"          >> "$work/profiles/mixed.env"

local pass=0 fail=0
t() {  # t <name> <expected> <actual>
    if [[ "$2" == "$3" ]]; then
        (( ++pass )); print -r -- "ok    $1"
    else
        (( ++fail )); print -r -- "FAIL  $1: expected [$2] got [$3]"
    fi
}

opcalls() { grep -c '^argv=run' "$OP_FAKE_LOG" 2>/dev/null || print 0 }

# --- tests -----------------------------------------------------------------
# Host startup files can source an installed opgate before fixture setup.
unset _opg_dir _opg_session_dir _opg_session_key_cached _opg_persist_dir _opg_revision
unset _opg_vals _opg_names _opg_kcnames _opg_mtime _opg_hash
source "$root/opgate.zsh"

# 1. resolution + plain passthrough
t "resolves op:// ref"    "resolved:FOO" "$(opgate personal /bin/sh -c 'echo $FOO')"
t "plain value passes"    "hello"        "$(opgate personal /bin/sh -c 'echo $PLAIN')"

# 2. account mode sets OP_ACCOUNT
t "account mode" "1" "$(grep -c 'argv=run.*acct=test.1password.com' "$OP_FAKE_LOG")"

# 3. memory tier: second call, same shell, no new op invocation
local before; before="$(opcalls)"
t "memory cache value" "resolved:FOO" "$(opgate personal /bin/sh -c 'echo $FOO')"
t "memory cache hits"  "$before" "$(opcalls)"

# 4. session tier: fresh shell, same session key -> no new op invocation
before="$(opcalls)"
local out
out="$(zsh -c "source '$root/opgate.zsh'; opgate personal /bin/sh -c 'echo \$FOO'")"
t "session cache value" "resolved:FOO" "$out"
t "session cache hits"  "$before" "$(opcalls)"

# 5. token-file mode: OP_SERVICE_ACCOUNT_TOKEN set, OP_ACCOUNT not
t "token mode value" "resolved:BAR" "$(opgate agents /bin/sh -c 'echo $BAR')"
t "token mode env"   "1" "$(grep -c 'argv=run.*acct= satok=SET' "$OP_FAKE_LOG")"

# 6. read: cache-only, prefers warm cache, no op invocation
before="$(opcalls)"
t "read from cache" "resolved:BAR" "$(opgate read BAR)"
t "read is op-free" "$before" "$(opcalls)"

# 7. a touch alone no longer costs a resolve: the mtime check misses, the
#    content hash revalidates the blob and heals the recorded mtime. An
#    actual edit still invalidates through the hash.
sleep 1; touch "$work/profiles/personal.env"
before="$(opcalls)"
opgate personal /usr/bin/true
t "touch revalidates by hash" "$before" "$(opcalls)"
sleep 1; print -r -- "PLAIN2=hello2" >> "$work/profiles/personal.env"
before="$(opcalls)"
opgate personal /usr/bin/true
t "content change invalidates" "$(( before + 1 ))" "$(opcalls)"

# 8. flush: drops session cache -> next fresh-shell call re-resolves
opgate flush
before="$(opcalls)"
zsh -c "source '$root/opgate.zsh'; opgate personal /usr/bin/true"
t "flush forces re-resolve" "$(( before + 1 ))" "$(opcalls)"

# 9. secrets never land in the ambient environment of this shell
t "no ambient export" "" "${FOO:-}"

# 10. unknown profile errors cleanly
out="$(opgate nosuch /usr/bin/true 2>&1)" && t "unknown profile rc" "nonzero" "zero" \
    || t "unknown profile rc" "nonzero" "nonzero"

# 11. convenience functions defined on source (host-collision-proof name)
t "op<profile> function" "resolved:BAZ" "$(opgatetest77 /bin/sh -c 'echo $BAZ')"

# 12. bin/opgate standalone path (no sourced functions)
t "bin shim" "resolved:BAR" "$("$root/bin/opgate" agents /bin/sh -c 'echo $BAR')"

# 13. ls shows both profiles
out="$(opgate ls)"
[[ "$out" == *personal* && "$out" == *agents* ]] \
    && t "ls lists profiles" "yes" "yes" || t "ls lists profiles" "yes" "no"

# --- keychain source -------------------------------------------------------

# 14. keychain refs resolve, both the bare and the explicit-account form
t "keychain resolves"        "kc-secret" "$(opgate kconly /bin/sh -c 'echo $KCONLY')"
t "keychain explicit acct"   "kc-scoped" "$(opgate kconly /bin/sh -c 'echo $KCACCT')"

# 15. a keychain-only profile never invokes op — that is what makes it usable
#     with no account, no network and no op installed at all
before="$(opcalls)"
opgate flush
zsh -c "source '$root/opgate.zsh'; opgate kconly /usr/bin/true"
t "keychain-only is op-free" "$before" "$(opcalls)"

# 16. mixed profile: both sources land in the same environment, one op call
before="$(opcalls)"
t "mixed op half" "resolved:MIXOP" "$(opgate mixed /bin/sh -c 'echo $MIXOP')"
t "mixed kc half" "kc-secret"      "$(opgate mixed /bin/sh -c 'echo $MIXKC')"
t "mixed op calls" "$(( before + 1 ))" "$(opcalls)"

# 17. the security property: keychain values are never written to a cache file.
#     The op-sourced half of the same profile is cached as usual.
out="$(cat "$work/tmp/opgate-session/test-session.mixed.v4" 2>/dev/null | base64 -d 2>/dev/null || true)"
[[ "$(grep -rlD skip 'kc-secret' "$work/tmp" "$work/persist" 2>/dev/null | wc -l | tr -d ' ')" == 0 ]] \
    && t "keychain value uncached" "yes" "yes" || t "keychain value uncached" "yes" "no"
grep -q 'MIXOP' "$work/tmp/opgate-session/test-session.mixed.v4" 2>/dev/null \
    && t "op value still cached" "yes" "yes" || t "op value still cached" "yes" "no"

# 18. read serves keychain values live, still without invoking op
before="$(opcalls)"
t "read keychain var"  "kc-secret" "$(opgate read KCONLY)"
t "read stays op-free" "$before"   "$(opcalls)"

# 19. a missing item fails with a pointer to the fix, not a silent empty value
out="$(opgate kconly /usr/bin/true 2>&1)"   # warm first, then break it
rm -f "$KC_STORE/local-key%testuser"
opgate flush
out="$(zsh -c "source '$root/opgate.zsh'; opgate kconly /usr/bin/true" 2>&1)" \
    && t "missing item rc" "nonzero" "zero" || t "missing item rc" "nonzero" "nonzero"
[[ "$out" == *"keychain set"* ]] && t "missing item hint" "yes" "yes" || t "missing item hint" "yes" "no"

# 20. keychain set|ls|rm round-trip
print -rn -- "written-value" | opgate keychain set local-key >/dev/null
t "keychain set round-trip" "written-value" "$(opgate kconly /bin/sh -c 'echo $KCONLY')"
out="$(opgate keychain ls)"
[[ "$out" == *KCONLY*ok* ]] && t "keychain ls ok" "yes" "yes" || t "keychain ls ok" "yes" "no"
opgate keychain rm local-key >/dev/null
out="$(opgate keychain ls)"
[[ "$out" == *MISSING* ]] && t "keychain ls missing" "yes" "yes" || t "keychain ls missing" "yes" "no"

# 20b. the write path must not leak the secret through argv, where a same-user
#      `ps` can read it — security(1) says so itself ("Use of the -p or -w options
#      is insecure"), and prompting the user only to hand the value straight to
#      security on the command line would defeat the prompt. A single-line value
#      goes over stdin instead. Assert against the recorded argument vector.
: > "$SECURITY_ARGV_LOG"
print -rn -- "argv-must-not-see-me" | opgate keychain set argv-probe >/dev/null
grep -q -- "argv-must-not-see-me" "$SECURITY_ARGV_LOG" \
    && t "single-line secret stays out of argv" "absent" "PRESENT" \
    || t "single-line secret stays out of argv" "absent" "absent"
t "single-line write still round-trips" "argv-must-not-see-me" \
    "$(cat "$KC_STORE/argv-probe%testuser" 2>/dev/null)"
opgate keychain rm argv-probe >/dev/null 2>&1

# 20c. a multiline value cannot use that path: security(1)'s prompt is line-based
#      and fails its own retype check. It falls back to argv, deliberately, and the
#      value must still arrive byte-exact. Documented here so the tradeoff is a
#      decision on record rather than an oversight.
: > "$SECURITY_ARGV_LOG"
print -rn -- $'multi\nline-secret' | opgate keychain set argv-multi >/dev/null
grep -q -- "line-secret" "$SECURITY_ARGV_LOG" \
    && t "multiline falls back to argv" "PRESENT" "PRESENT" \
    || t "multiline falls back to argv" "PRESENT" "absent"
t "multiline write byte-exact" "$(print -rn -- $'multi\nline-secret')" \
    "$(cat "$KC_STORE/argv-multi%testuser" 2>/dev/null)"
opgate keychain rm argv-multi >/dev/null 2>&1

# 21. byte fidelity: security(1) hands back hex for anything that is not pure
#     printable ASCII, so a PEM key must survive the round trip intact — and a
#     value that merely looks like hex must not be decoded
printf 'line1\nline2\ttab\ncaf\xc3\xa9\n' > "$KC_STORE/pem%testuser"
printf 'deadbeef'                          > "$KC_STORE/hexish%testuser"
print -r -- "PEMKEY=keychain://pem"        > "$work/profiles/bytes.env"
print -r -- "HEXISH=keychain://hexish"    >> "$work/profiles/bytes.env"
t "multiline byte-exact" "$(printf 'line1\nline2\ttab\ncaf\xc3\xa9')" \
                         "$(opgate bytes /bin/sh -c 'printf %s "$PEMKEY"')"
t "hex-looking literal"  "deadbeef" "$(opgate bytes /bin/sh -c 'printf %s "$HEXISH"')"

# 22. env-file value rules match op's, so a reference is not silently altered.
#     The inline-comment case is the one that bites: an unstripped comment goes
#     into the keychain service name and the lookup misses.
printf 'commented' > "$KC_STORE/svc-commented%testuser"
cat > "$work/profiles/dotenv.env" <<'EOF'
KCCOMMENT=keychain://svc-commented   # trailing comment
BARE_HASH=abc#def
QUOTED_HASH="a#b"
SQ_DOLLAR='$HOME'
EOF
t "inline comment stripped" "commented" "$(opgate dotenv /bin/sh -c 'echo $KCCOMMENT')"
t "hash ends bare value"    "abc"       "$(opgate dotenv /bin/sh -c 'echo $BARE_HASH')"
t "quotes protect hash"     'a#b'       "$(opgate dotenv /bin/sh -c 'echo $QUOTED_HASH')"
t "single quotes literal"   '$HOME'     "$(opgate dotenv /bin/sh -c 'echo $SQ_DOLLAR')"

# none of those needed op — they are values op would hand back untouched
before="$(opcalls)"
opgate flush
zsh -c "source '$root/opgate.zsh'; opgate dotenv /usr/bin/true"
t "plain literals are op-free" "$before" "$(opcalls)"

# 23. a value op would expand is not guessed at locally — it goes through op
cat > "$work/profiles/expand.env" <<'EOF'
KCX=keychain://svc-commented
EXPANDED=$OP_TEST_HOME/x
EOF
export OP_TEST_HOME="/tmp/th"
before="$(opcalls)"
t "expandable literal value" "/tmp/th/x" "$(opgate expand /bin/sh -c 'echo $EXPANDED')"
t "expandable literal uses op" "$(( before + 1 ))" "$(opcalls)"

# 24. approve does not sign in for a profile whose values never reach op, even
#     when it carries an account directive and a literal
cat > "$work/profiles/noop.env" <<'EOF'
# opgate:account test.1password.com
KCN=keychain://svc-commented
BASE_URL=https://example.invalid
EOF
mkdir -p "$work/only-noop"
cp "$work/profiles/noop.env" "$work/only-noop/noop.env"
before="$(grep -c '^argv=' "$OP_FAKE_LOG")"
out="$(OPGATE_DIR="$work/only-noop" zsh -c "source '$root/opgate.zsh'; opgate approve")"
t "no-op profile skips op"   "$before" "$(grep -c '^argv=' "$OP_FAKE_LOG")"
[[ "$out" == *"no approval needed"* ]] \
    && t "no-op profile message" "yes" "yes" || t "no-op profile message" "yes" "no"

# 25. ls labels the source
print -rn -- "back" | opgate keychain set local-key >/dev/null
out="$(opgate ls)"
[[ "$out" == *"[keychain]"* ]]     && t "ls keychain label" "yes" "yes" || t "ls keychain label" "yes" "no"
[[ "$out" == *"+ keychain]"* ]]    && t "ls mixed label"    "yes" "yes" || t "ls mixed label"    "yes" "no"

# --- failure posture -------------------------------------------------------
# Measured against a real outage: a shared service-account bucket ran dry and
# a launchd job hung in `op run` for hours. When op fails, the persistent blob
# is served stale with a warning; when op hangs, it is killed after
# OPGATE_OP_TIMEOUT; OPGATE_STALE_FALLBACK=0 restores fail-hard.

# 26. warm the persistent tier, then break op with the env file changed so
#     every honest tier misses and only the stale path can answer
print -r -- "# opgate:account test.1password.com" > "$work/profiles/outage.env"
print -r -- "OUT1=op://vault/item/f1" >> "$work/profiles/outage.env"
out="$(OPGATE_CACHE_TTL_DAYS=30 zsh -c "source '$root/opgate.zsh'; opgate outage /bin/sh -c 'echo \$OUT1'")"
t "outage: warm" "resolved:OUT1" "$out"

sleep 1; print -r -- "OUT2=op://vault/item/f2" >> "$work/profiles/outage.env"
out="$(OPGATE_CACHE_TTL_DAYS=30 OP_FAKE_FAIL=1 zsh -c "source '$root/opgate.zsh'; opgate outage /bin/sh -c 'echo \$OUT1'" 2>"$work/stale.err")" \
    && t "outage: stale rc" "zero" "zero" || t "outage: stale rc" "zero" "nonzero"
t "outage: stale value served" "resolved:OUT1" "$out"
grep -q "serving stale" "$work/stale.err" \
    && t "outage: stale warns" "yes" "yes" || t "outage: stale warns" "yes" "no"
grep -q "missing: OUT2" "$work/stale.err" \
    && t "outage: missing vars named" "yes" "yes" || t "outage: missing vars named" "yes" "no"

# New shells must reuse the failure delay, including when op would now work.
local retry_calls; retry_calls=$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')
out="$(OPGATE_CACHE_TTL_DAYS=30 zsh -c "source '$root/opgate.zsh'; opgate outage /bin/sh -c 'echo \$OUT1'" 2>"$work/retry.err")"
t "retry: stale remains available" "resolved:OUT1" "$out"
t "retry: new process does not call op" "$retry_calls" "$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')"
grep -q "retry delayed" "$work/retry.err" \
    && t "retry: delay warns" "yes" "yes" || t "retry: delay warns" "yes" "no"

# 27. the knob: fail-hard is still available
OPGATE_CACHE_TTL_DAYS=30 OP_FAKE_FAIL=1 OPGATE_STALE_FALLBACK=0 \
    zsh -c "source '$root/opgate.zsh'; opgate outage /usr/bin/true" 2>/dev/null \
    && t "outage: fallback off fails" "nonzero" "zero" \
    || t "outage: fallback off fails" "nonzero" "nonzero"

# 28. a hung op is killed, and the stale path still answers afterwards
out="$(OPGATE_RETRY_SECONDS=0 OPGATE_CACHE_TTL_DAYS=30 OP_FAKE_HANG=60 OPGATE_OP_TIMEOUT=2 zsh -c "source '$root/opgate.zsh'; opgate outage /bin/sh -c 'echo \$OUT1'" 2>"$work/hang.err")"
t "outage: hung op killed, stale served" "resolved:OUT1" "$out"
grep -q "exceeded 2s" "$work/hang.err" \
    && t "outage: timeout warns" "yes" "yes" || t "outage: timeout warns" "yes" "no"

# A cold profile has no stale value. Repeated calls still stop at one failure.
print -r -- "COLD=op://vault/item/cold" > "$work/profiles/cold.env"
retry_calls=$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')
for attempt in 1 2 3; do
    OP_FAKE_FAIL=1 zsh -c "source '$root/opgate.zsh'; opgate cold /usr/bin/true" 2>/dev/null \
        && t "retry: cold failure $attempt" "nonzero" "zero" \
        || t "retry: cold failure $attempt" "nonzero" "nonzero"
done
t "retry: one cold request" "$(( retry_calls + 1 ))" "$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')"

# Editing the references permits a new resolve and clears the failure marker.
print -r -- "COLD=op://vault/item/repaired" > "$work/profiles/cold.env"
out="$(zsh -c "source '$root/opgate.zsh'; opgate cold /bin/sh -c 'echo \$COLD'")"
t "retry: profile edit permits recovery" "resolved:COLD" "$out"

# The explicit override permits recovery before the delay expires.
out="$(OPGATE_RETRY_SECONDS=0 OPGATE_CACHE_TTL_DAYS=30 zsh -c "source '$root/opgate.zsh'; opgate outage /bin/sh -c 'echo \$OUT2'")"
t "retry: explicit retry recovers" "resolved:OUT2" "$out"

# Expired markers permit recovery without requiring a profile edit.
print -r -- "EXPIRED=op://vault/item/expired" > "$work/profiles/expired.env"
zsh -c 'source "$1/opgate.zsh"; _opg_init; print -r -- "$(( EPOCHSECONDS - 7200 )) $(_opg_env_hash "$OPGATE_DIR/expired.env") ${_opg_revision:-}" > "$_opg_persist_dir/expired.v4.retry"' -- "$root"
out="$(zsh -c "source '$root/opgate.zsh'; opgate expired /bin/sh -c 'echo \$EXPIRED'")"
t "retry: elapsed delay recovers" "resolved:EXPIRED" "$out"

# Explicit account and service account interfaces do not load environment profiles.
local count_before
count_before="$(opcalls)"
t "native item read" "item-ok" "$(opgate op --profile agents -- item get example)"
t "native read avoids environment resolve" "$count_before" "$(opcalls)"
out="$(OP_SERVICE_ACCOUNT_TOKEN=wrong OP_ACCOUNT=wrong opgate op --profile personal -- item list)"
t "personal ignores inherited service token" "argv=item list acct=test.1password.com satok=" "$(tail -1 "$OP_FAKE_LOG")"
out="$(OP_ACCOUNT=wrong opgate op --profile agents -- item list)"
t "agent ignores inherited account" "argv=item list acct= satok=SET" "$(tail -1 "$OP_FAKE_LOG")"
opgate op --profile ../agents -- item list >/dev/null 2>&1 \
    && t "invalid profile rejected" "yes" "no" || t "invalid profile rejected" "yes" "yes"
opgate op --profile personal -- item list --account=other >/dev/null 2>&1 \
    && t "account override rejected" "yes" "no" || t "account override rejected" "yes" "yes"

# Sessions require native approval and preserve the child's exit code.
t "session account" "test.1password.com:" "$(OP_SERVICE_ACCOUNT_TOKEN=wrong opgate session --profile personal -- /bin/sh -c 'printf "%s:%s" "$OP_ACCOUNT" "${OP_SERVICE_ACCOUNT_TOKEN-}"')"
OP_FAKE_APPROVAL_FAIL=1 opgate session --profile personal -- touch "$work/should-not-run" >/dev/null 2>&1 || true
[[ ! -e "$work/should-not-run" ]] \
    && t "denied approval stops child" "yes" "yes" || t "denied approval stops child" "yes" "no"
local child_rc=0
opgate session --profile personal -- /bin/sh -c 'exit 7' || child_rc=$?
t "session preserves exit" "7" "$child_rc"
opgate session --profile agents -- /usr/bin/true >/dev/null 2>&1 \
    && t "service account rejects session mode" "yes" "no" || t "service account rejects session mode" "yes" "yes"

# Explicit human exec cannot reuse a warm legacy cache as authorization.
count_before="$(opcalls)"
opgate exec --profile personal -- /usr/bin/true
opgate exec --profile personal -- /usr/bin/true
t "explicit human exec consults op each time" "$(( count_before + 2 ))" "$(opcalls)"

# Account authorization also applies when profile values need no 1Password read.
print -r -- '# opgate:account test.1password.com' > "$work/profiles/personal-local.env"
print -r -- 'LOCAL=public-value' >> "$work/profiles/personal-local.env"
OP_FAKE_APPROVAL_FAIL=1 opgate exec --profile personal-local -- touch "$work/local-only-child" >/dev/null 2>&1 || true
[[ ! -e "$work/local-only-child" ]] && t 'local-only account denial stops child' yes yes || t 'local-only account denial stops child' yes no
t 'local-only account consults native approval' 'argv=vault list --format=json acct=test.1password.com satok=' "$(tail -1 "$OP_FAKE_LOG")"
t 'approved local-only account executes child' public-value "$(opgate exec --profile personal-local -- /bin/sh -c 'printf %s "$LOCAL"')"

# Another process invalidates a warm parent memory cache and a different session file.
opgate agents /usr/bin/true
OPGATE_SESSION_KEY=other-session zsh -c "source '$root/opgate.zsh'; opgate agents /usr/bin/true"
count_before="$(opcalls)"
zsh -c "source '$root/opgate.zsh'; opgate op --profile agents -- item edit example" >/dev/null
opgate agents /usr/bin/true
t "write invalidates parent memory" "$(( count_before + 1 ))" "$(opcalls)"
OPGATE_SESSION_KEY=other-session zsh -c "source '$root/opgate.zsh'; opgate agents /usr/bin/true"
t "write invalidates other session" "$(( count_before + 2 ))" "$(opcalls)"
count_before="$(opcalls)"
OP_FAKE_ITEM_FAIL=1 opgate op --profile agents -- item delete example >/dev/null 2>&1 || true
opgate agents /usr/bin/true
t "failed write also invalidates" "$(( count_before + 1 ))" "$(opcalls)"

# fnox must not convert human approval into a cross-session secret cache.
opgate exec --profile personal --backend fnox -- /usr/bin/true >/dev/null 2>&1 \
    && t "human fnox cache rejected" "yes" "no" || t "human fnox cache rejected" "yes" "yes"
t "explicit native exec" "resolved:BAR" "$(opgate exec --profile agents -- /bin/sh -c 'echo $BAR')"

# Both supported session credential forms stay out of explicit access modes.
export OP_FAKE_AUTH_LOG="$work/auth.log"
out="$(OP_SESSION=fixture OP_SESSION_test=fixture opgate op --profile personal -- item list)"
t "explicit native removes both session forms" ":" "$(tail -1 "$OP_FAKE_AUTH_LOG")"
out="$(OP_SESSION=fixture OP_SESSION_test=fixture opgate session --profile personal -- /bin/sh -c 'printf "%s:%s" "${OP_SESSION-unset}" "${OP_SESSION_test-unset}"')"
t "session child receives no manual tokens" "unset:unset" "$out"
out="$(OP_SESSION=fixture OP_SESSION_test=fixture opgate exec --profile agents -- /bin/sh -c 'printf "%s:%s" "${OP_SESSION-unset}" "${OP_SESSION_test-unset}"')"
t "explicit native exec removes manual tokens" "unset:unset" "$out"

# Existing manual sign-in remains usable in the legacy environment interface.
print -r -- '# opgate:account test.1password.com' > "$work/profiles/manual.env"
print -r -- 'MANUAL=op://vault/item/field' >> "$work/profiles/manual.env"
out="$(OP_SESSION=fixture OP_FAKE_REQUIRE_SESSION=1 opgate manual /bin/sh -c 'printf %s "$MANUAL"')"
t "legacy manual session retained" "resolved:MANUAL" "$out"
opgate flush
out="$(OP_SESSION_test=fixture OP_FAKE_REQUIRE_SESSION=1 opgate manual /bin/sh -c 'printf %s "$MANUAL"')"
t "legacy prefixed session retained" "resolved:MANUAL" "$out"
unset OP_FAKE_AUTH_LOG

# Existing persistent caches migrate without a provider request. Old and new
# writers use different filenames, so mixed shell versions cannot clobber them.
OPGATE_CACHE_DIR="$work/migrate" OPGATE_SESSION_KEY=migrate OPGATE_CACHE_TTL_DAYS=1 \
    zsh -c 'source "$1/opgate.zsh"; opgate agents /usr/bin/true' -- "$root"
sed '/^#revision /d' "$work/migrate/agents.v4.cache" > "$work/migrate/agents.cache"
rm "$work/migrate/agents.v4.cache" "$work/tmp/opgate-session/migrate.agents.v4"
count_before="$(opcalls)"
out="$(OPGATE_CACHE_DIR="$work/migrate" OPGATE_SESSION_KEY=migrate OPGATE_CACHE_TTL_DAYS=1 \
    zsh -c 'source "$1/opgate.zsh"; opgate agents /bin/sh -c '\''printf %s "$BAR"'\''' -- "$root")"
t "legacy cache migration value" "resolved:BAR" "$out"
t "legacy cache migration avoids provider" "$count_before" "$(opcalls)"
[[ -e "$work/tmp/opgate-session/migrate.agents.v4" && -e "$work/migrate/agents.cache" ]] \
    && t "cache versions use separate files" "yes" "yes" || t "cache versions use separate files" "yes" "no"

# Explicit exec rejects implicit credentials even when a legacy cache exists.
print -r -- 'IMPLICIT=plain' > "$work/profiles/implicit.env"
opgate implicit /usr/bin/true
opgate exec --profile implicit -- touch "$work/implicit-child" >/dev/null 2>&1 \
    && t "explicit exec requires authentication directive" "yes" "no" \
    || t "explicit exec requires authentication directive" "yes" "yes"
[[ ! -e "$work/implicit-child" ]] \
    && t "implicit exec cannot start child" "yes" "yes" || t "implicit exec cannot start child" "yes" "no"

# A resolve started before a write can fail later. Its retry marker is obsolete.
local old_revision="$_opg_revision"
opgate invalidate
( _opg_revision="$old_revision"; _opg_retry_record agents "$(_opg_env_hash "$work/profiles/agents.env")" )
count_before="$(opcalls)"
opgate agents /usr/bin/true
t "obsolete retry cannot block a new revision" "$(( count_before + 1 ))" "$(opcalls)"

# Rapid writes must not share a revision through zsh's subshell RANDOM state.
local -A revisions
for attempt in {1..10}; do
    opgate invalidate
    revisions[$_opg_revision]=1
done
t "rapid invalidation identifiers are distinct" 10 "${#revisions}"

# Successful recovery also removes the migrated legacy retry marker.
print -r -- "$EPOCHSECONDS $(_opg_env_hash "$work/profiles/agents.env")" > "$work/migrate/agents.retry"
OPGATE_CACHE_DIR="$work/migrate" OPGATE_SESSION_KEY=retry-recovery OPGATE_RETRY_SECONDS=0 \
    zsh -c 'source "$1/opgate.zsh"; opgate agents /usr/bin/true' -- "$root"
[[ ! -e "$work/migrate/agents.retry" ]] \
    && t "successful recovery clears legacy retry" "yes" "yes" || t "successful recovery clears legacy retry" "yes" "no"

# A newline-only token must not fall back to desktop account authorization.
printf '\n' > "$work/empty-token"
print -r -- "# opgate:token-file $work/empty-token" > "$work/profiles/empty-token.env"
count_before="$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')"
opgate op --profile empty-token -- item list >/dev/null 2>&1 \
    && t "empty token fails closed" "yes" "no" || t "empty token fails closed" "yes" "yes"
t "empty token never invokes op" "$count_before" "$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')"

# No resolved variables means there is nothing to export, not an env dump.
local empty_rc=0
out="$(opgate exec --profile empty-token -- /bin/sh -c 'printf child-only' 2>/dev/null)" || empty_rc=$?
t 'empty native profile is rejected' 1 "$empty_rc"
[[ -z "$out" ]] && t 'empty native profile keeps output clean' yes yes || t 'empty native profile keeps output clean' yes no
empty_rc=0
out="$(opgate empty-token /bin/sh -c 'printf child-only' 2>/dev/null)" || empty_rc=$?
t 'empty legacy profile is rejected' 1 "$empty_rc"
[[ -z "$out" ]] && t 'empty legacy profile keeps output clean' yes yes || t 'empty legacy profile keeps output clean' yes no

# --- approval holder -------------------------------------------------------
# Without a terminal on stdin, account-profile op calls run inside one holder
# process per session, so the desktop app sees one terminal session across
# tool calls. The fake logs its parent pid: same holder, same parent.
export OP_FAKE_STDIN_LOG="$work/stdin.log"
export OP_FAKE_ENV_LOG="$work/holder-env.log" OP_FAKE_RELAY=present OPGATE_TEST_SECRET=must-not-reach
export OPGATE_APPROVAL_KEEPALIVE=0
print -r -- '# opgate:account test.1password.com' > "$work/profiles/approval.env"
print -r -- 'APPROVAL=op://vault/item/field' >> "$work/profiles/approval.env"
# Two separate shells, as an agent harness would run them.
zsh -c "source '$root/opgate.zsh'; opgate op --profile approval -- item list" </dev/null >/dev/null
first="$(tail -1 "$OP_FAKE_STDIN_LOG")"
zsh -c "source '$root/opgate.zsh'; opgate op --profile approval -- vault list" </dev/null >/dev/null
second="$(tail -1 "$OP_FAKE_STDIN_LOG")"
holder_dir="$(zsh -c "source '$root/opgate.zsh'; _opg_init; _opg_holder_dir" </dev/null)"
holder_pid="$(<"$holder_dir/pid")"
t 'holder is running' yes "$(kill -0 "$holder_pid" 2>/dev/null && print yes || print no)"
t 'first no-tty call runs op in the holder' "item file: ppid=$holder_pid" "$first"
t 'second shell reuses the same holder' "vault file: ppid=$holder_pid" "$second"
t 'holder relays approved environment' 'relay=present secret=' "$(head -1 "$work/holder-env.log")"
if find "$holder_dir" "$work/tmp" -type f -exec grep -l -- 'must-not-reach' {} + 2>/dev/null | read -r _; then
    t 'holder does not write blocked environment' absent present
else
    t 'holder does not write blocked environment' absent absent
fi
local holder_rc=0
zsh -c "source '$root/opgate.zsh'; OP_FAKE_ITEM_FAIL=1 opgate op --profile approval -- item get x" </dev/null >/dev/null 2>&1 || holder_rc=$?
t 'holder relays exit status' 9 "$holder_rc"
t 'holder relays stdout' item-ok "$(zsh -c "source '$root/opgate.zsh'; opgate op --profile approval -- item get x" </dev/null 2>/dev/null)"
# op reads a template from stdin only when stdin is a pipe; from a regular file it
# ignores it ("provide the item category"). So the holder must hand it over as a pipe.
print template | zsh -c "source '$root/opgate.zsh'; opgate op --profile approval -- item create" >/dev/null
t 'piped template reaches op through the holder' "item pipe:template ppid=$holder_pid" "$(tail -1 "$OP_FAKE_STDIN_LOG")"
print template | zsh -c "source '$root/opgate.zsh'; opgate op --profile approval -- item create --vault v -" >/dev/null
t 'piped template with "-" reaches op as a pipe' "item pipe:template ppid=$holder_pid" "$(tail -1 "$OP_FAKE_STDIN_LOG")"
out="$(print childdata | zsh -c "source '$root/opgate.zsh'; opgate session --profile approval -- /bin/sh -c 'IFS= read -r x; printf %s \"\$x\"'")"
t 'session check runs in the holder' "vault file: ppid=$holder_pid" "$(tail -1 "$OP_FAKE_STDIN_LOG")"
t 'session child keeps its own stdin' childdata "$out"
zsh -c "source '$root/opgate.zsh'; opgate exec --profile approval -- /usr/bin/true" </dev/null
t 'explicit exec resolves in the holder' "run file: ppid=$holder_pid" "$(tail -1 "$OP_FAKE_STDIN_LOG")"
zsh -c "source '$root/opgate.zsh'; opgate op --profile agents -- item list" </dev/null >/dev/null
[[ "$(tail -1 "$OP_FAKE_STDIN_LOG")" == *"ppid=$holder_pid" ]] \
    && t 'service account never uses the holder' no yes || t 'service account never uses the holder' no no
OPGATE_APPROVAL=call zsh -c "source '$root/opgate.zsh'; opgate op --profile approval -- item list" </dev/null >/dev/null
[[ "$(tail -1 "$OP_FAKE_STDIN_LOG")" == *"ppid=$holder_pid" ]] \
    && t 'OPGATE_APPROVAL=call runs op directly' no yes || t 'OPGATE_APPROVAL=call runs op directly' no no
t 'ls reports the holder' "approval: holder pid $holder_pid for session ${${holder_dir:t}%.holder}" "${$(zsh -c "source '$root/opgate.zsh'; opgate ls" </dev/null | tail -1)%%, serving*}"
# An upgrade must also revoke a holder from the executable-request protocol.
local legacy_dir="${holder_dir:h:h}/${holder_dir:t}" legacy_pid
mkdir -m 700 "$legacy_dir"
sleep 600 &
legacy_pid=$!
print -r -- "$legacy_pid" > "$legacy_dir/pid"
zsh -c "source '$root/opgate.zsh'; opgate flush --session" </dev/null
sleep 2   # the keeper drains the holder's pty once a second; exit completes then
t 'flush --session stops the pre-upgrade holder' no "$(kill -0 "$legacy_pid" 2>/dev/null && print yes || print no)"
t 'flush removes the pre-upgrade holder directory' absent "$([[ -d "$legacy_dir" ]] && print present || print absent)"
wait "$legacy_pid" 2>/dev/null || true
t 'flush --session stops the holder' no "$(kill -0 "$holder_pid" 2>/dev/null && print yes || print no)"
[[ ! -e "$holder_dir" ]] && t 'flush --session removes the holder dir' yes yes || t 'flush --session removes the holder dir' yes no
zsh -c "source '$root/opgate.zsh'; opgate op --profile approval -- item list" </dev/null >/dev/null
new_pid="$(<"$holder_dir/pid")"
[[ "$new_pid" != "$holder_pid" ]] && t 'next call starts a fresh holder' yes yes || t 'next call starts a fresh holder' yes no
zsh -c "source '$root/opgate.zsh'; opgate op --profile approval -- item edit x" </dev/null >/dev/null
t 'a vault write keeps the holder' "$new_pid" "$(<"$holder_dir/pid")"
# A request that never answers is killed inside the holder after
# OPGATE_OP_TIMEOUT, so the next request is not stuck behind it.
local hang_rc=0 t0 t1
OP_FAKE_HANG=8 OPGATE_OP_TIMEOUT=1 zsh -c "source '$root/opgate.zsh'; opgate exec --profile approval -- /usr/bin/true" </dev/null >/dev/null 2>&1 || hang_rc=$?
[[ $hang_rc -ne 0 ]] && t 'hung request fails the caller' yes yes || t 'hung request fails the caller' yes no
t0=$EPOCHSECONDS
out="$(zsh -c "source '$root/opgate.zsh'; opgate op --profile approval -- item get x" </dev/null 2>/dev/null)"
t1=$EPOCHSECONDS
t 'holder answers the next request' item-ok "$out"
(( t1 - t0 < 5 )) && t 'next request is not stuck behind the hung one' yes yes || t 'next request is not stuck behind the hung one' yes "no (${$(( t1 - t0 ))}s)"
sleep 0.3
[[ -z "$(print -l "$holder_dir"/req-*(N))" ]] && t 'holder leaves no request behind' yes yes || t 'holder leaves no request behind' yes no
# Only the session's process tree may use the approval. The suite's callers
# descend from the same root as the spawner; a double-forked orphan does not.
holder_dir="$(zsh -c "source '$root/opgate.zsh'; _opg_init; _opg_holder_dir" </dev/null)"
t 'holder records a tree scope' tree "$(<"$holder_dir/scope")"
[[ "$(<"$holder_dir/root")" == <->-<-> ]] && t 'holder records its root pid and start' yes yes || t 'holder records its root pid and start' yes "no ($(<"$holder_dir/root"))"
root_identity="$(<"$holder_dir/root")"
t 'session root remains live' yes "$(_opg_root_alive "$root_identity" && print yes || print no)"
t 'dead session root fails check' no "$(_opg_root_alive '999999-0' && print yes || print no)"
orphan_out="$work/orphan.out"; rm -f "$orphan_out"
( zsh -c "source '$root/opgate.zsh'; opgate op --profile approval -- item list; print -r -- rc=\$?" </dev/null >"$orphan_out" 2>&1 & )
local i=0; while ! grep -q '^rc=' "$orphan_out" 2>/dev/null && (( i++ < 80 )); do sleep 0.25; done
t 'orphaned caller is refused' 'rc=126' "$(grep '^rc=' "$orphan_out")"
[[ "$(<"$orphan_out")" == *"does not come from the session"* ]] && t 'refusal names the cause' yes yes || t 'refusal names the cause' yes no
before_ops="$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')"
# A hand-made request that nobody holds open is refused without running op.
req="$holder_dir/req-forged1"; mkdir -m 700 "$req"; : > "$req/claim"; : > "$req/in"; /usr/bin/env -0 > "$req/env"
printf '%s\0' test.1password.com / 10 item list > "$req/cmd"
zsh -c 'zmodload zsh/system; sysopen -w -o nonblock -u fd "$1"; print -u $fd -r -- forged1' -- "$holder_dir/queue"
i=0; while [[ ! -e "$req/rc" ]] && (( i++ < 80 )); do sleep 0.25; done
t 'unheld forged request is refused' 126 "$(<"$req/rc" 2>/dev/null)"
t 'refused request never reaches op' "$before_ops" "$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')"
rm -rf "$req"
# A request from the approved tree still cannot widen the holder's operation set.
req="$holder_dir/req-forged2"; mkdir -m 700 "$req"; : > "$req/claim"; : > "$req/in"; /usr/bin/env -0 > "$req/env"
exec {claimfd}>>"$req/claim"
printf '%s\0' test.1password.com / 10 config get x > "$req/cmd"
zsh -c 'zmodload zsh/system; sysopen -w -o nonblock -u fd "$1"; print -u $fd -r -- forged2' -- "$holder_dir/queue"
i=0; while [[ ! -e "$req/rc" ]] && (( i++ < 80 )); do sleep 0.25; done
t 'holder allowlist rejects forged operation' 2 "$(<"$req/rc" 2>/dev/null)"
exec {claimfd}>&-
rm -rf "$req"
# Executable text must never run, even with a live claim from the approved tree.
req="$holder_dir/req-code"; mkdir -m 700 "$req"; : > "$req/in"; : > "$req/env"
exec {claimfd}>>"$req/claim"
print -r -- "touch ${(q)work}/request-code-ran; argv=( item list ); tmo=10" > "$req/cmd"
zsh -c 'zmodload zsh/system; sysopen -w -o nonblock -u fd "$1"; print -u $fd -r -- code' -- "$holder_dir/queue"
i=0; while [[ ! -e "$req/rc" ]] && (( i++ < 80 )); do sleep 0.25; done
t 'holder rejects executable request text' 2 "$(<"$req/rc" 2>/dev/null)"
t 'request text never executes' absent "$([[ -e "$work/request-code-ran" ]] && print present || print absent)"
exec {claimfd}>&-
rm -rf "$req"

# export must not evaluate an array subscript supplied as an environment name.
req="$holder_dir/req-envcode"; mkdir -m 700 "$req"; : > "$req/in"
exec {claimfd}>>"$req/claim"
printf '%s\0' test.1password.com / 10 item list > "$req/cmd"
printf '%s\0' "OP_TRAP[\$(touch ${(q)work}/request-env-ran)]=x" "OP_FAKE_LOG=$OP_FAKE_LOG" > "$req/env"
zsh -c 'zmodload zsh/system; sysopen -w -o nonblock -u fd "$1"; print -u $fd -r -- envcode' -- "$holder_dir/queue"
i=0; while [[ ! -e "$req/rc" ]] && (( i++ < 80 )); do sleep 0.25; done
t 'holder ignores invalid environment names' 0 "$(<"$req/rc" 2>/dev/null)"
t 'environment names never execute' absent "$([[ -e "$work/request-env-ran" ]] && print present || print absent)"
exec {claimfd}>&-
rm -rf "$req"

# Inert parsing preserves empty arguments, whitespace, newlines and shell text.
local acct cwd tmo
local -a request_argv
printf '%s\0' '' "$work" 10 item get '' $'space and\nnewline' '$(touch ignored)' > "$work/request-data"
_opg_holder_read_request "$work/request-data"
t 'request parser preserves empty account' '' "$acct"
t 'request parser preserves argument count' 5 "${#request_argv}"
t 'request parser preserves empty argument' '' "${request_argv[3]}"
t 'request parser preserves whitespace' $'space and\nnewline' "${request_argv[4]}"
t 'request parser preserves shell text' '$(touch ignored)' "${request_argv[5]}"
printf '%s\0' '' / '1+1' item list > "$work/request-data"
_opg_holder_read_request "$work/request-data" && t 'request rejects nonnumeric timeout' yes no || t 'request rejects nonnumeric timeout' yes yes
printf '%s\0' '' / 10 item > "$work/request-data"
printf '%s' list >> "$work/request-data"
_opg_holder_read_request "$work/request-data" && t 'request rejects unterminated field' yes no || t 'request rejects unterminated field' yes yes

holder_rc=0
opgate op --profile approval -- run --no-masking --env-file="$work/profiles/approval.env" -- /usr/bin/env -0 >/dev/null 2>&1 || holder_rc=$?
t 'native interface rejects internal resolver command' 2 "$holder_rc"

# The resolver accepts normal profiles, but refuses traversal and symlinks.
print -r -- 'OUTSIDE=op://vault/item/field' > "$work/outside.env"
ln -s "$work/outside.env" "$work/profiles/linked.env"
for envpath in "$work/profiles/../outside.env" "$work/profiles/linked.env"; do
    holder_rc=0
    _opg_holder_call "$holder_dir" run --no-masking --env-file="$envpath" -- /usr/bin/env -0 >/dev/null 2>&1 || holder_rc=$?
    t "holder rejects unsafe profile ${envpath:t}" 2 "$holder_rc"
done
holder_rc=0
_opg_holder_call "$holder_dir" run --no-masking --env-file="$work/profiles/approval.env" -- /usr/bin/env -0 >/dev/null 2>&1 || holder_rc=$?
t 'holder permits direct profile resolution' 0 "$holder_rc"

# A later caller cannot replace the executable by changing its PATH.
mkdir "$work/alternate-bin"
printf '#!/bin/zsh\ntouch %q\n' "$work/replaced-op-ran" > "$work/alternate-bin/op"
chmod +x "$work/alternate-bin/op"
PATH="$work/alternate-bin:$PATH" _opg_holder_call "$holder_dir" item list >/dev/null
t 'holder pins op at startup' absent "$([[ -e "$work/replaced-op-ran" ]] && print present || print absent)"
t 'ls names the tree root' yes "$([[ "$(zsh -c "source '$root/opgate.zsh'; opgate ls" </dev/null | tail -1)" == *"serving the process tree under pid"* ]] && print yes || print no)"
# Dotted explicit keys cannot alias another session across protocol versions.
local other_dir="$work/tmp/opgate-session/holders-v2/collision.holder" other_pid
local dotted_legacy="$work/tmp/opgate-session/collision.v2.holder" dotted_pid
mkdir -m 700 "$other_dir" "$dotted_legacy"
sleep 600 &
other_pid=$!
print -r -- "$other_pid" > "$other_dir/pid"
sleep 600 &
dotted_pid=$!
print -r -- "$dotted_pid" > "$dotted_legacy/pid"
OPGATE_SESSION_KEY=collision.v2 zsh -c "source '$root/opgate.zsh'; opgate flush --session" </dev/null
sleep 0.2
t 'dotted key flush preserves the other session' yes "$(kill -0 "$other_pid" 2>/dev/null && print yes || print no)"
t 'dotted key flush preserves the other directory' present "$([[ -d "$other_dir" ]] && print present || print absent)"
t 'dotted key flush stops its own legacy holder' no "$(kill -0 "$dotted_pid" 2>/dev/null && print yes || print no)"
kill -TERM "$other_pid" 2>/dev/null || true
wait "$other_pid" "$dotted_pid" 2>/dev/null || true
rm -rf "$other_dir"
# scope=key serves any caller that knows the key, orphans included.
zsh -c "source '$root/opgate.zsh'; opgate flush --session" </dev/null
rm -f "$orphan_out"
( OPGATE_APPROVAL_SCOPE=key zsh -c "source '$root/opgate.zsh'; opgate op --profile approval -- item list; print -r -- rc=\$?" </dev/null >"$orphan_out" 2>&1 & )
i=0; while ! grep -q '^rc=' "$orphan_out" 2>/dev/null && (( i++ < 80 )); do sleep 0.25; done
t 'OPGATE_APPROVAL_SCOPE=key serves an orphan' 'rc=0' "$(grep '^rc=' "$orphan_out")"
t 'key scope is recorded' key "$(<"$holder_dir/scope")"
zsh -c "source '$root/opgate.zsh'; opgate flush --session" </dev/null

# --- confirm dialog and audit log ------------------------------------------
# The holder asks before each write and before the first read of each item in
# a session, and records every request. Each call is a separate shell.
asks() { grep -c '^--ask--$' "$work/confirm.log" 2>/dev/null || print 0 }
og() { zsh -c "source '$root/opgate.zsh'; $1" </dev/null }
: >| "$work/confirm.log"; : >| "$work/audit.log"; rm -f "$work/confirm.answer"
t 'default confirm mode asks per item' item "$(unset OPGATE_CONFIRM; _opg_confirm_mode)"
t 'unknown confirm mode does not turn the dialog off' all "$(OPGATE_CONFIRM=wirte _opg_confirm_mode)"
t 'first read of an item asks' 'item-ok 1' "$(og 'opgate op --profile approval -- item get secret1 --vault V' 2>/dev/null) $(asks)"
[[ "$(<"$work/confirm.log")" == *"First read in this session of:"*"V/secret1"* ]] && t 'dialog names the item' yes yes || t 'dialog names the item' yes no
[[ "$(<"$work/confirm.log")" == *"Command: op item get secret1 --vault V"* ]] && t 'dialog shows the command' yes yes || t 'dialog shows the command' yes no
og 'opgate op --profile approval -- item get secret1 --vault V' >/dev/null
t 'second read of the item is silent' 1 "$(asks)"
og 'opgate op --profile approval -- read op://V/secret1/password' >/dev/null
t 'a reference to the same item is silent' 1 "$(asks)"
og 'opgate op --profile approval -- item get secret2 --vault V' >/dev/null
t 'another item asks' 2 "$(asks)"
og 'opgate op --profile approval -- item get secret1 --vault Other' >/dev/null
t 'same name in another vault asks' 3 "$(asks)"
og 'opgate op --profile approval -- item list' >/dev/null
t 'a listing is silent' 3 "$(asks)"
og 'opgate op --profile approval -- item edit secret1 password=hunter2' >/dev/null
og 'opgate op --profile approval -- item edit secret1 password=hunter2' >/dev/null
t 'every write asks' 5 "$(asks)"
[[ "$(<"$work/confirm.log")" == *"password=[hidden]"*"This command changes the vault."* ]] && t 'dialog marks a write' yes yes || t 'dialog marks a write' yes no
grep -q hunter2 "$work/confirm.log" "$work/audit.log" && t 'assignment values stay out of dialog and log' absent present || t 'assignment values stay out of dialog and log' absent absent
# A denial fails the call, never reaches op, and is not remembered.
print deny >| "$work/confirm.answer"
before_ops="$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')"
holder_rc=0; out="$(og 'opgate op --profile approval -- item get secret3' 2>&1)" || holder_rc=$?
t 'denied read returns 77' 77 "$holder_rc"
[[ "$out" == *"opgate: denied"* ]] && t 'denial names the cause' yes yes || t 'denial names the cause' yes "no ($out)"
t 'denied request never reaches op' "$before_ops" "$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')"
rm -f "$work/confirm.answer"
before_asks="$(asks)"
t 'a denied item asks again' 'item-ok' "$(og 'opgate op --profile approval -- item get secret3' 2>/dev/null)"
t 'a denied item is not remembered' "$(( before_asks + 1 ))" "$(asks)"
# A profile asks when it resolves, with every item it references. A denied
# resolve is an answer, not an outage: no retry delay follows it.
print -r -- '# opgate:account test.1password.com' > "$work/profiles/confirmp.env"
print -r -- 'ONE=op://vault-a/item-a/field' >> "$work/profiles/confirmp.env"
print -r -- 'TWO="op://vault-b/item b/field"' >> "$work/profiles/confirmp.env"
print deny >| "$work/confirm.answer"
holder_rc=0; og 'opgate exec --profile confirmp -- /usr/bin/true' >/dev/null 2>&1 || holder_rc=$?
[[ $holder_rc -ne 0 ]] && t 'denied profile resolve fails' yes yes || t 'denied profile resolve fails' yes no
rm -f "$work/confirm.answer"
before_asks="$(asks)"
t 'resolve right after a denial is not delayed' 'resolved:ONE' "$(og 'opgate exec --profile confirmp -- /bin/sh -c "printf %s \$ONE"' 2>/dev/null)"
t 'profile resolve asks once' "$(( before_asks + 1 ))" "$(asks)"
[[ "$(<"$work/confirm.log")" == *"Command: resolve profile confirmp"*"vault-a/item-a"*"vault-b/item b"* ]] && t 'dialog lists the profile items' yes yes || t 'dialog lists the profile items' yes no
og 'opgate op --profile approval -- item get item-a --vault vault-a' >/dev/null
t 'an item allowed through a profile is silent' "$(( before_asks + 1 ))" "$(asks)"
# The audit log: one tab-separated line per request, seven fields.
for decision in started allowed repeat silent denied; do
    t "audit log records $decision" yes "$(awk -F'\t' -v d="$decision" '$2 == d { f = 1 } END { print (f ? "yes" : "no") }' "$work/audit.log")"
done
t 'audit lines have seven fields' 7 "$(awk -F'\t' '$2 == "allowed" { print NF; exit }' "$work/audit.log")"
t 'audit log is private' 600 "$(zmodload -F zsh/stat b:zstat; zstat +mode -o "$work/audit.log" | tail -c 4)"
[[ "$(og 'opgate ls' | tail -1)" == *", confirm item" ]] && t 'ls reports the confirm mode' yes yes || t 'ls reports the confirm mode' yes no
og 'opgate flush --session'
# The other modes. The mode is fixed when the holder starts.
before_asks="$(asks)"
OPGATE_CONFIRM=write og 'opgate op --profile approval -- item get w1' >/dev/null
t 'write mode: reads are silent' "$before_asks" "$(asks)"
OPGATE_CONFIRM=item og 'opgate op --profile approval -- item edit w1 a=b' >/dev/null
t 'write mode: writes ask, and a request cannot change the mode' "$(( before_asks + 1 ))" "$(asks)"
OPGATE_CONFIRM=off og 'opgate op --profile approval -- item get w2' >/dev/null
t 'a request cannot turn the dialog off' write "$(<"$holder_dir/confirm")"
og 'opgate flush --session'
before_asks="$(asks)"
OPGATE_CONFIRM=off og 'opgate op --profile approval -- item edit w1 a=b' >/dev/null
t 'off mode: nothing asks' "$before_asks" "$(asks)"
og 'opgate flush --session'
OPGATE_CONFIRM=all og 'opgate op --profile approval -- item list' >/dev/null
OPGATE_CONFIRM=all og 'opgate op --profile approval -- item get w1' >/dev/null
OPGATE_CONFIRM=all og 'opgate op --profile approval -- item get w1' >/dev/null
t 'all mode: listings and repeat reads ask' "$(( before_asks + 3 ))" "$(asks)"
og 'opgate flush --session'
# An asker that never answers is a denial, and the holder moves on.
print hang >| "$work/confirm.answer"
holder_rc=0; OPGATE_CONFIRM_TIMEOUT=1 og 'opgate op --profile approval -- item get h1' >/dev/null 2>&1 || holder_rc=$?
t 'unanswered dialog is a denial' 77 "$holder_rc"
rm -f "$work/confirm.answer"
t 'holder answers after an unanswered dialog' item-ok "$(og 'opgate op --profile approval -- item get h1' 2>/dev/null)"
og 'opgate flush --session'
holder_rc=0; OPGATE_CONFIRM_CMD="$work/fakebin/missing" og 'opgate op --profile approval -- item get m1' >/dev/null 2>&1 || holder_rc=$?
t 'no way to ask is a denial' 77 "$holder_rc"
og 'opgate flush --session'
# A read whose arguments do not name one item beyond doubt is keyed by the
# whole command, so it cannot ride an earlier answer.
scope() { _opg_request_scope "$@"; print -r -- "$_opg_rq_kind:${(j:|:)_opg_rq_items}" }
t 'scope: item with vault' 'read:V/x' "$(scope item get x --vault V --fields password)"
t 'scope: item without vault' 'read:*/x' "$(scope item get x)"
t 'scope: unknown flag keys the whole command' 'read:op item get --newflag allowed secret' "$(scope item get --newflag allowed secret)"
t 'scope: two positionals key the whole command' 'read:op item get a b' "$(scope item get a b)"
t 'scope: reference' 'read:V/my item' "$(scope read 'op://V/my item/field?attribute=otp')"
t 'scope: reference without an item keys the whole command' 'read:op read op://V' "$(scope read op://V)"
t 'scope: write' 'write:' "$(scope item delete x)"
t 'scope: listing' 'list:' "$(scope vault list)"

# --- opgate guard ----------------------------------------------------------
# The same dialog and log for an op call that does not use the holder: an
# agent that runs op itself, through a shim. "zsh" stands in for the agent;
# the default list would match the agent that may be running this suite.
export OPGATE_AGENTS=zsh
gd() { local rc=0; zsh -c "source '$root/opgate.zsh'; opgate guard -- \"\$@\"" -- "$@" </dev/null 2>/dev/null || rc=$?; print -r -- "$rc" }
rm -f "$work/confirm.answer"; before_asks="$(asks)"
t 'guard: a direct read asks' "0 $(( before_asks + 1 ))" "$(gd item get g1 --vault V) $(asks)"
[[ "$(tail -12 "$work/confirm.log")" == *"zsh (pid "*"This call reads:"*"V/g1"* ]] && t 'guard: dialog names agent and item' yes yes || t 'guard: dialog names agent and item' yes no
t 'guard: nothing is remembered between calls' "0 $(( before_asks + 2 ))" "$(gd item get g1 --vault V) $(asks)"
[[ "$(tail -1 "$work/audit.log")" == *$'\t'"allowed"$'\t'"zsh (pid "*", direct op"$'\t'* ]] && t 'guard: audit line marks a direct call' yes yes || t 'guard: audit line marks a direct call' yes no
before_asks="$(asks)"
t 'guard: no agent above passes' 0 "$(OPGATE_AGENTS=no-such-agent gd item get g1)"
t 'guard: service-account call passes' 0 "$(OP_SERVICE_ACCOUNT_TOKEN=x gd item get g1)"
t "guard: the holder's own op passes" 0 "$(OPGATE_HOLDER=1 gd item edit g1 a=b)"
t 'guard: version passes' 0 "$(gd --version)"
t 'guard: whoami passes' 0 "$(gd whoami)"
t 'guard: a listing passes' 0 "$(gd item list)"
t 'guard: write mode lets a read pass' 0 "$(OPGATE_CONFIRM=write gd item get g1)"
t 'guard: off mode lets a write pass' 0 "$(OPGATE_CONFIRM=off gd item edit g1 a=b)"
t 'guard: none of these asked' "$before_asks" "$(asks)"
t 'guard: unknown command asks' "0 $(( before_asks + 1 ))" "$(gd vault create v2) $(asks)"
[[ "$(tail -8 "$work/confirm.log")" == *"opgate does not know this command."* ]] && t 'guard: dialog marks an unknown command' yes yes || t 'guard: dialog marks an unknown command' yes no
print -r -- 'X="op://vault-r/item r/field"' > "$work/guard.env"
t 'guard: run asks' "0 $(( before_asks + 2 ))" "$(gd run --env-file="$work/guard.env" -- /usr/bin/true) $(asks)"
[[ "$(tail -9 "$work/confirm.log")" == *"vault-r/item r"* ]] && t 'guard: run lists the file references' yes yes || t 'guard: run lists the file references' yes no
GUARD_REF=op://vault-e/item-e/field gd run -- /usr/bin/true >/dev/null
[[ "$(tail -9 "$work/confirm.log")" == *"vault-e/item-e"* ]] && t 'guard: run lists the environment references' yes yes || t 'guard: run lists the environment references' yes no
gd inject >/dev/null
[[ "$(tail -8 "$work/confirm.log")" == *"(Input on stdin is not shown.)"* ]] && t 'guard: inject from stdin says so' yes yes || t 'guard: inject from stdin says so' yes no
print deny >| "$work/confirm.answer"
t 'guard: denial returns 77' 77 "$(gd item get g2)"
# The shim from the README, end to end: op runs after Allow, not after Deny.
mkdir -p "$work/shimbin"
cat > "$work/shimbin/op" <<SHIM
#!/bin/sh
real="$work/fakebin/op"
if [ -z "\${OP_SERVICE_ACCOUNT_TOKEN:-}" ] && [ -z "\${OPGATE_HOLDER:-}" ]; then
    zsh "$root/bin/opgate" guard -- "\$@"
    [ \$? -eq 77 ] && exit 77
fi
exec "\$real" "\$@"
SHIM
chmod +x "$work/shimbin/op"
before_ops="$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')"
holder_rc=0; "$work/shimbin/op" item get s1 </dev/null >/dev/null 2>&1 || holder_rc=$?
t 'shim: denied call exits 77' 77 "$holder_rc"
t 'shim: denied call never reaches op' "$before_ops" "$(wc -l < "$OP_FAKE_LOG" | tr -d ' ')"
rm -f "$work/confirm.answer"
t 'shim: allowed call runs op' item-ok "$("$work/shimbin/op" item get s1 </dev/null 2>/dev/null)"
# Through the holder the shim must not ask a second time: the holder marks its op.
export OP_FAKE_HOLDER_LOG="$work/holder-mark.log"
before_asks="$(asks)"
PATH="$work/shimbin:$PATH" og 'opgate op --profile approval -- item get s9 --vault V' >/dev/null
t 'holder marks its own op call' 'holder=1' "$(tail -1 "$work/holder-mark.log")"
t 'holder call through the shim asks once' "$(( before_asks + 1 ))" "$(asks)"
og 'opgate flush --session'
unset OPGATE_AGENTS OP_FAKE_HOLDER_LOG
unset OP_FAKE_STDIN_LOG OP_FAKE_ENV_LOG OP_FAKE_RELAY OPGATE_TEST_SECRET OPGATE_APPROVAL_KEEPALIVE

print
print -r -- "passed $pass, failed $fail"
(( fail == 0 ))
