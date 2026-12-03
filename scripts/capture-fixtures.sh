#!/usr/bin/env bash
# Capture real pass-cli output into internal/proton/testdata/ for parser tests.
# Runs entirely inside a throwaway Docker container; pass-cli is never installed on the host.
set -euo pipefail

if [[ -z "${PROTON_PASS_PERSONAL_ACCESS_TOKEN:-}" ]]; then
  cat >&2 <<'USAGE'
Usage:
  PROTON_PASS_PERSONAL_ACCESS_TOKEN='pst_...::KEY' [PROTON_PASS_EXTRA_PASSWORD=...] \
    scripts/capture-fixtures.sh

The token must be a THROWAWAY personal access token with viewer access to the
single vault "pp2vw-fixtures" only. The token is read from the environment,
passed to the container with `-e` (never on a command line), and never written
to disk. Output goes to internal/proton/testdata/.
USAGE
  exit 2
fi

command -v docker >/dev/null 2>&1 || { echo "docker is required" >&2; exit 2; }

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out_dir="${repo_root}/internal/proton/testdata"
mkdir -p "${out_dir}"

extra_env=()
if [[ -n "${PROTON_PASS_EXTRA_PASSWORD:-}" ]]; then
  extra_env=(-e PROTON_PASS_EXTRA_PASSWORD)
fi

# The inner script is fed on stdin; the quoted heredoc keeps the host shell from expanding anything.
docker run --rm -i \
  -e PROTON_PASS_PERSONAL_ACCESS_TOKEN \
  "${extra_env[@]}" \
  -e PROTON_PASS_KEY_PROVIDER=fs \
  -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  -v "${out_dir}:/out" \
  debian:bookworm-slim bash -s <<'INNER'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export PROTON_PASS_SESSION_DIR=/tmp/pass-session
export PROTON_PASS_CLI_INSTALL_DIR=/usr/local/bin
FIXTURE_VAULT="pp2vw-fixtures"
W=/tmp/capture
mkdir -p "$W" "$PROTON_PASS_SESSION_DIR"

echo ">> installing curl, jq, ca-certificates" >&2
apt-get update -qq >/dev/null
apt-get install -y -qq curl jq ca-certificates >/dev/null

echo ">> installing pass-cli" >&2
curl -fsSL https://proton.me/download/pass-cli/install.sh | bash >&2
export PATH="/usr/local/bin:$HOME/.local/bin:$PATH"
pass-cli --version > "$W/pass-cli-version.txt" 2>&1
cat "$W/pass-cli-version.txt" >&2

echo ">> logging in" >&2
pass-cli login >&2

echo ">> listing vaults" >&2
pass-cli vault list --output json > "$W/vault-list.json"

# Probe likely shapes: top-level array, or {vaults:[...]}, or {items:[...]}.
mapfile -t vault_names < <(jq -r '
  (if type=="array" then . else (.vaults // .items // .shares // []) end)
  | .[] | (.name // .vault_name // .vaultName // empty)' "$W/vault-list.json")
if [[ ${#vault_names[@]} -ne 1 || "${vault_names[0]}" != "$FIXTURE_VAULT" ]]; then
  echo "REFUSING: expected exactly one visible vault named '$FIXTURE_VAULT'; found ${#vault_names[@]}:" >&2
  printf '  - %s\n' "${vault_names[@]}" >&2
  echo "(top-level keys of vault-list.json: $(jq -c 'if type=="object" then keys else "array" end' "$W/vault-list.json"))" >&2
  echo "Nothing was written to testdata." >&2
  pass-cli logout >/dev/null 2>&1 || true
  exit 3
fi

echo ">> listing items (active, trashed)" >&2
pass-cli item list --vault-name "$FIXTURE_VAULT" --filter-state active --output json > "$W/item-list.json"
pass-cli item list --vault-name "$FIXTURE_VAULT" --filter-state trashed --output json > "$W/item-list-trashed.json"

# Fall back to the vault's own share id for item view.
vault_share="$(jq -r '(if type=="array" then . else (.vaults // .items // .shares // []) end)
  | .[0] | (.share_id // .shareId // .id // empty)' "$W/vault-list.json")"

n=0
while IFS=$'\t' read -r share_id item_id; do
  share_id="${share_id:-$vault_share}"
  if [[ -z "$item_id" || -z "$share_id" ]]; then
    echo "!! could not find ids; item keys seen:" >&2
    jq -c '[.items[0] // empty | keys]' "$W/item-list.json" >&2
    break
  fi
  n=$((n + 1))
  echo ">> item view #$n" >&2
  pass-cli item view --share-id "$share_id" --item-id "$item_id" --output json > "$W/item-view-$n.json"
done < <(jq -r '(.items // (if type=="array" then . else [] end))[]
  | [(.share_id // .shareId // ""), (.id // .item_id // .itemId // "")] | @tsv' "$W/item-list.json")
echo ">> captured $n item views" >&2
if [[ $n -eq 0 ]]; then
  echo "!! no item views captured; check item-list.json shape manually" >&2
fi

echo ">> info" >&2
if pass-cli info --output json > "$W/info.json" 2>/dev/null && jq -e . "$W/info.json" >/dev/null 2>&1; then
  :
else
  rm -f "$W/info.json"
  pass-cli info > "$W/info.txt" 2>&1 || echo "!! pass-cli info failed" >&2
fi

echo ">> pat list (best effort)" >&2
if ! pass-cli pat list --output json > "$W/pat-list.json" 2>"$W/pat-list.err"; then
  echo "!! 'pat list' failed: $(head -c 300 "$W/pat-list.err")" >&2
  rm -f "$W/pat-list.json"
  pass-cli pat --help > "$W/pat-help.txt" 2>&1 || true
  echo "   saved pat-help.txt for manual follow-up" >&2
fi
rm -f "$W/pat-list.err"

# Redaction (best effort): token value everywhere, identity-like keys in info/pat outputs.
echo ">> redacting" >&2
tok="${PROTON_PASS_PERSONAL_ACCESS_TOKEN}"
tok_secret="${tok##*::}"
for f in "$W"/*; do
  python_free_replace() { # literal replace without regex/sed delimiter pitfalls
    local s="$1" file="$2"
    [[ -n "$s" ]] || return 0
    TMPS="$s" perl -0pi -e 's/\Q$ENV{TMPS}\E/REDACTED/g' "$file" 2>/dev/null || \
      TMPS="$s" awk 'BEGIN{s=ENVIRON["TMPS"]} {while((i=index($0,s))>0)$0=substr($0,1,i-1) "REDACTED" substr($0,i+length(s)); print}' "$file" > "$file.tmp" && mv "$file.tmp" "$file"
  }
  python_free_replace "$tok" "$f"
  python_free_replace "$tok_secret" "$f"
  case "$(basename "$f")" in
    info.json|pat-list.json)
      jq 'walk(if type=="object" then with_entries(
            if (.key | test("user|account|email|mail|address|^id$|_id$|Id$"; "i")) and (.value|type)!="object" and (.value|type)!="array"
            then .value = "REDACTED" else . end) else . end)' "$f" > "$f.tmp" && mv "$f.tmp" "$f"
      ;;
    info.txt|pat-help.txt)
      sed -E -i 's/([[:alnum:]._+-]+@[[:alnum:].-]+)/REDACTED/g' "$f"
      sed -E -i 's/^(.*([Uu]ser|[Aa]ccount|[Ee]mail)[^:]*:[[:space:]]*).+$/\1REDACTED/' "$f"
      ;;
  esac
done

echo ">> writing to /out" >&2
cp "$W"/* /out/
chown "${HOST_UID}:${HOST_GID}" /out/* 2>/dev/null || true
pass-cli logout >/dev/null 2>&1 || true
INNER

cat >&2 <<REMINDER

Capture done. Files in ${out_dir}:
$(ls -1 "${out_dir}")

IMPORTANT: redaction is best effort. Open EVERY file and check for real data
(ids, emails, names, tokens) before committing. Revoke the throwaway PAT afterwards.
REMINDER
