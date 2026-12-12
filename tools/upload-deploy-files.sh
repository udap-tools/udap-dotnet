#!/usr/bin/env bash
# Copies an example server's untracked files (certificates, private keys and the few other files its build
# needs that .gitignore keeps out of git) to the private bucket deploy-examples.yml builds from.
#
#   tools/upload-deploy-files.sh auth-server | idp | proxy-server [--yes]
#
# The files are the ones a deploy from this machine sends today: everything git ignores under the server's
# folder, except build output and IDE files. The bucket copy is made to match exactly (files gone here are
# removed there). Run it again whenever a certificate is renewed, before the next deploy tag.
#
# Set ACCOUNT=joeshook@gmail.com to run as that gcloud account without making it the active one.

set -euo pipefail

case "${1:-}" in
  auth-server)  directory=examples/Udap.Auth.Server ;;
  idp)          directory=examples/Udap.Identity.Provider ;;
  proxy-server) directory=examples/Udap.Proxy.Server ;;
  *) echo "usage: $0 auth-server|idp|proxy-server [--yes]" >&2; exit 2 ;;
esac
server="$1"
PROJECT="${PROJECT:-udap-idp}"
BUCKET="${BUCKET:-gs://udap-idp-deploy-files}"
ACCOUNT_FLAG=${ACCOUNT:+--account=$ACCOUNT}

cd "$(git rev-parse --show-toplevel)"

mapfile -t files < <(git ls-files --others --ignored --exclude-standard -- "$directory" \
  | grep -vE '/(bin|obj|publish|out|TestResults|node_modules|\.vs|\.idea)/|\.(user|suo|trx)$' \
  | sed "s#^$directory/##")

if [ "${#files[@]}" -eq 0 ]; then
  echo "No untracked files under $directory; nothing to upload." >&2
  exit 1
fi

echo "These ${#files[@]} files under $directory go to $BUCKET/$server/:"
printf '  %s\n' "${files[@]}"

if [ "${2:-}" != "--yes" ]; then
  read -r -p "Upload them, replacing what is there? [y/N] " answer
  [ "$answer" = "y" ] || [ "$answer" = "Y" ] || { echo "Nothing uploaded."; exit 1; }
fi

staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT
for f in "${files[@]}"; do
  mkdir -p "$staging/$(dirname "$f")"
  cp "$directory/$f" "$staging/$f"
done

# In Git Bash, gcloud is a Windows program: give it the folder's full Windows path. The /tmp path Git Bash
# converts on its own is a short (8.3) name gcloud does not find.
source_dir="$staging"
if command -v cygpath >/dev/null 2>&1; then
  source_dir=$(cygpath -w -l "$staging")
  # gcloud's parallel worker processes crash on Git Bash's terminal ("OSError(9, 'The handle is invalid')")
  # after copying and then hang. A few small files need no parallelism.
  export CLOUDSDK_STORAGE_PROCESS_COUNT=1
fi

gcloud $ACCOUNT_FLAG storage rsync --recursive --delete-unmatched-destination-objects \
  "$source_dir" "$BUCKET/$server" --project "$PROJECT" </dev/null
echo "Done: $BUCKET/$server matches the ${#files[@]} files above."
