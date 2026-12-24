#!/usr/bin/env bash
set -euo pipefail

# Extract release notes for a given git tag from CHANGELOG.md.
# Falls back to commit summaries since the previous v* tag if the section is
# missing, and appends a GitHub Full Changelog comparison link.

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <tag> [--changelog CHANGELOG.md] [--repo owner/repo]" >&2
  exit 1
fi

TAG="$1"
shift

CHANGELOG="CHANGELOG.md"
REPO="${GITHUB_REPOSITORY:-yaheeai/wirefin}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --changelog)
      CHANGELOG="$2"
      shift 2
      ;;
    --repo)
      REPO="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

VER="${TAG#v}"

# Find the previous v* tag sorted by version order.
PREV_TAG=""
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null 2>&1; then
    PREV_TAG="$(git tag --list 'v*' --sort=-version:refname | awk -v cur="$TAG" 'found { print; exit } $0 == cur { found = 1 }')"
  else
    PREV_TAG="$(git tag --list 'v*' --sort=-version:refname | head -n 1 || true)"
  fi
fi

# Extract exact section "## [vX.Y.Z]" or "## [X.Y.Z]" from CHANGELOG.md,
# trimming leading/trailing blank lines and horizontal rule separators.
BODY=""
if [[ -f "$CHANGELOG" ]]; then
  BODY="$(awk -v h1="## [${TAG}]" -v h2="## [${VER}]" '
    BEGIN { in_sec = 0; n = 0 }
    /^## \[/ {
      if (in_sec) { exit }
      if (index($0, h1) == 1 || index($0, h2) == 1) {
        in_sec = 1
        next
      }
    }
    in_sec {
      lines[++n] = $0
    }
    END {
      start = 1
      while (start <= n && (lines[start] ~ /^[[:space:]]*$/ || lines[start] == "---")) {
        start++
      }
      finish = n
      while (finish >= start && (lines[finish] ~ /^[[:space:]]*$/ || lines[finish] == "---")) {
        finish--
      }
      for (i = start; i <= finish; i++) {
        print lines[i]
      }
    }
  ' "$CHANGELOG")"
fi

if [[ -n "${BODY// /}" ]]; then
  printf '%s\n' "$BODY"
else
  # Fallback: generate notes directly from git commits since the previous tag.
  if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null 2>&1; then
    END_REF="$TAG"
  else
    END_REF="HEAD"
  fi
  if [[ -n "$PREV_TAG" ]]; then
    RANGE="${PREV_TAG}..${END_REF}"
  else
    RANGE="${END_REF}"
  fi

  COMMITS="$(git log --no-merges --pretty=format:'- %s (%h)' "$RANGE" | grep -Ev '^- chore\(release\): bump workspace version' || true)"
  printf "### What's Changed / 更新内容\n\n"
  if [[ -n "$COMMITS" ]]; then
    printf '%s\n' "$COMMITS"
  else
    printf -- '- Maintenance release %s\n' "$TAG"
  fi
fi

if [[ -n "$PREV_TAG" && -n "$REPO" ]]; then
  printf '\n---\n\n**Full Changelog**: https://github.com/%s/compare/%s...%s\n' "$REPO" "$PREV_TAG" "$TAG"
fi
