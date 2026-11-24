#!/usr/bin/env bash
# Generates an SBOM with Trivy and uploads it to Patchline: of a local project
# (a folder, or a .zip / .tar.gz / .tgz / .tar archive of one), or of a
# container image.
#
#   scripts/upload-sbom.sh [-p project] [-v version] [-u url] <folder-or-archive>
#   scripts/upload-sbom.sh [-p project] [-v version] [-u url] -i <image>
#
#   -i  scan this image (nginx:1.31.9-alpine, ghcr.io/acme/api@sha256:...):
#       the local one if Docker has it, otherwise pulled from the registry
#   -p  project name in Patchline (default: the folder or archive name; for
#       an image, its name with "-image", e.g. nginx-image)
#   -v  version, which becomes the environment (default: main)
#   -u  Patchline URL (default: $PATCHLINE_URL or http://localhost:8080)
#   -o  also keep the SBOM at this path
#
# Environment:
#   PATCHLINE_TOKEN  the webhook token or an API token with sbom.upload
#   TRIVY_IMAGE      Trivy image to run when trivy is not installed
#                    (default: aquasec/trivy:0.76.1)
#   TRIVY_USERNAME, TRIVY_PASSWORD  registry login for a private image
#
# The project is mounted read-only: nothing is written into it. An archive is
# unpacked into a temporary folder after its entry names are checked, and the
# folder is removed afterwards. A .git folder in the project adds the commit
# and branch as evidence; for an image, the org.opencontainers.image.revision
# label adds the commit.
set -euo pipefail

usage() { sed -n '2,/^set -euo/p' "$0" | sed -n 's/^# \{0,1\}//p'; exit "${1:-0}"; }
die() { echo "upload-sbom: $*" >&2; exit 1; }

project="" version="main" url="${PATCHLINE_URL:-http://localhost:8080}" keep="" image=""
while getopts "p:v:u:o:i:h" opt; do
  case "$opt" in
    i) image="$OPTARG" ;;
    p) project="$OPTARG" ;;
    v) version="$OPTARG" ;;
    u) url="$OPTARG" ;;
    o) keep="$OPTARG" ;;
    h) usage 0 ;;
    *) usage 1 >&2 ;;
  esac
done
shift $((OPTIND - 1))
if [ -n "$image" ]; then
  [ $# -eq 0 ] || usage 1 >&2
  input=""
else
  [ $# -eq 1 ] || usage 1 >&2
  input="$1"
  [ -e "$input" ] || die "$input does not exist"
fi

for tool in curl jq; do
  command -v "$tool" >/dev/null || die "$tool is required"
done
if command -v trivy >/dev/null; then
  use_docker=""
else
  command -v docker >/dev/null || die "install trivy, or docker to run it"
  use_docker=1
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/upload-sbom.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir "$work/out"

# Refuse archive entries that would land outside the folder.
check_names() {
  local bad
  bad="$(grep -E '(^/|(^|/)\.\.(/|$))' || true)"
  [ -z "$bad" ] || die "archive has unsafe paths, not unpacking:
$bad"
}

name="$(basename "${input:-.}")"
case "$input" in
  "") ;; # an image
  *.zip)
    command -v unzip >/dev/null || die "unzip is required for .zip files"
    unzip -Z1 "$input" | check_names
    mkdir "$work/src"
    unzip -q "$input" -d "$work/src"
    name="${name%.zip}"
    ;;
  *.tar.gz | *.tgz | *.tar)
    tar -tf "$input" | check_names
    mkdir "$work/src"
    tar -xf "$input" -C "$work/src"
    name="${name%.tar.gz}"; name="${name%.tgz}"; name="${name%.tar}"
    ;;
  *)
    [ -d "$input" ] || die "$input is neither a folder nor a .zip / .tar.gz / .tgz / .tar archive"
    ;;
esac

if [ -n "$image" ]; then
  # ghcr.io/acme/api:1.4@sha256:... -> api-image
  name="${image%%@*}"; name="${name##*/}"; name="${name%%:*}-image"
elif [ -d "$work/src" ]; then
  src="$work/src"
  # An archive of one folder: scan that folder.
  entries="$(ls -A "$src")"
  if [ "$(printf '%s\n' "$entries" | wc -l | tr -d ' ')" = 1 ] && [ -d "$src/$entries" ]; then
    src="$src/$entries"
  fi
else
  src="$(cd "$input" && pwd)"
  name="$(basename "$src")"
fi
[ -n "$project" ] || project="$name"

trivy_image="${TRIVY_IMAGE:-aquasec/trivy:0.76.1}"
commit="" ref=""
if [ -n "$image" ]; then
  echo "upload-sbom: scanning image $image"
  if [ -n "$use_docker" ]; then
    # The Docker socket lets Trivy read local images; the login is passed
    # only when set.
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$work/out:/out" \
      -e TRIVY_USERNAME -e TRIVY_PASSWORD "$trivy_image" \
      image --quiet --format cyclonedx --output /out/bom.json "$image"
  else
    trivy image --quiet --format cyclonedx --output "$work/out/bom.json" "$image"
  fi
  commit="$(jq -r '[.metadata.component.properties // [] | .[]
    | select(.name == "aquasecurity:trivy:Labels:org.opencontainers.image.revision") | .value][0] // ""' \
    "$work/out/bom.json")"
else
  echo "upload-sbom: scanning $src"
  if [ -n "$use_docker" ]; then
    docker run --rm -v "$src:/src:ro" -v "$work/out:/out" "$trivy_image" \
      fs --quiet --format cyclonedx --output /out/bom.json /src
  else
    trivy fs --quiet --format cyclonedx --output "$work/out/bom.json" "$src"
  fi
  if git -C "$src" rev-parse --git-dir >/dev/null 2>&1; then
    commit="$(git -C "$src" rev-parse HEAD 2>/dev/null || true)"
    ref="$(git -C "$src" symbolic-ref -q HEAD 2>/dev/null || true)"
  fi
fi
jq --arg c "$commit" --arg r "$ref" '
  .metadata.properties = ((.metadata.properties // [])
    + (if $c != "" then [{"name": "patchline:git:commit", "value": $c}] else [] end)
    + (if $r != "" then [{"name": "patchline:git:ref", "value": $r}] else [] end))' \
  "$work/out/bom.json" > "$work/out/bom.patchline.json"
components="$(jq '[.components // [] | .[]] | length' "$work/out/bom.patchline.json")"
digest="$(jq -r '[.metadata.component.properties // [] | .[]
  | select(.name == "aquasecurity:trivy:RepoDigest") | .value][0] // ""' "$work/out/bom.patchline.json")"
[ -z "$digest" ] || echo "upload-sbom: image digest ${digest#*@}"
[ -z "$keep" ] || cp "$work/out/bom.patchline.json" "$keep"

echo "upload-sbom: uploading $project@$version ($components components${commit:+, commit ${commit:0:12}}) to $url"
auth=()
[ -z "${PATCHLINE_TOKEN:-}" ] || auth=(-H "Authorization: Bearer $PATCHLINE_TOKEN")
response="$(curl -sS -w '\n%{http_code}' -X POST \
  "$url/ingest/sbom?project=$(jq -rn --arg v "$project" '$v|@uri')&version=$(jq -rn --arg v "$version" '$v|@uri')" \
  ${auth[@]+"${auth[@]}"} -H "Content-Type: application/json" \
  --data-binary @"$work/out/bom.patchline.json")" || die "could not reach $url"
status="$(printf '%s\n' "$response" | tail -n 1)"
body="$(printf '%s\n' "$response" | sed '$d')"
case "$status" in
  2??) echo "upload-sbom: accepted: $body"
       echo "upload-sbom: matched in a few seconds; see $url/integrations and $url/findings" ;;
  401) die "401: set PATCHLINE_TOKEN to the webhook token or an API token with sbom.upload" ;;
  *)   die "$status: $body" ;;
esac
