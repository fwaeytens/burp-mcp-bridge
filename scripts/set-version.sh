#!/usr/bin/env bash
# Set the project version in both places that hold it, and add the release's
# CHANGELOG.md entry:
#   extension/pom.xml     the extension (Version.java reads it at build time)
#   bridge/package.json   the Node bridge (+ bridge/package-lock.json, via npm)
#   CHANGELOG.md          a new "## Version <version> - <name> (<date>)" entry,
#                         drafted from the commits since the last release tag
#                         and opened in your editor to approve or rewrite
#
# Usage: scripts/set-version.sh [--since <rev>] [--no-changelog] <version>
#          e.g. scripts/set-version.sh 2.11.0
#
#   --since <rev>    draft from the commits after <rev> instead of after the
#                    newest v* release tag reachable from HEAD
#   --no-changelog   only set the versions (e.g. a throwaway dev version)
#
# The editor is git's (GIT_EDITOR, core.editor, VISUAL, EDITOR, then vi).
# Delete everything in it to abort; nothing is written until the entry is
# accepted. If CHANGELOG.md already has an entry for <version>, it is kept.
#
# A release is then: commit "Release <version>", tag v<version>, push the tag.
# .github/workflows/release.yml refuses a tag that does not match the version
# files or has no CHANGELOG.md entry, and uses that entry as the release notes.
set -euo pipefail

usage() {
  echo "usage: $0 [--since <rev>] [--no-changelog] <version>   (e.g. 2.11.0, no leading v)" >&2
  exit 2
}

since=
changelog=yes
version=
while [ $# -gt 0 ]; do
  case $1 in
    --since) [ $# -ge 2 ] || usage; since=$2; shift 2 ;;
    --no-changelog) changelog=no; shift ;;
    -h|--help) usage ;;
    -*) echo "error: unknown option $1" >&2; usage ;;
    *) [ -z "$version" ] || usage; version=$1; shift ;;
  esac
done
[ -n "$version" ] || usage
case $version in
  v*) echo "error: give the version without the leading v ($version)" >&2; exit 2 ;;
esac
# Strict semver, checked BEFORE anything is written: Maven takes any string,
# while npm refuses some (1.2.3-a..b) and silently rewrites others (1.2.3-01
# becomes 1.2.3-1), either of which would leave the two halves disagreeing.
# Numbers have no leading zeros; pre-release identifiers are non-empty.
num='(0|[1-9][0-9]*)'
ident="($num|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
if ! [[ $version =~ ^$num\.$num\.$num(-$ident(\.$ident)*)?$ ]]; then
  echo "error: not a strict semver version: $version" >&2
  exit 2
fi

root=$(cd "$(dirname "$0")/.." && pwd)
changelog_file=$root/CHANGELOG.md
# The entry heading; Version.java and release.yml parse the same format.
heading_re='^## Version ([^ ]+) - (.+) \(([0-9]{4}-[0-9]{2}-[0-9]{2})\)$'

# --- Changelog entry: drafted and approved before anything is written. ------

entry=
if [ "$changelog" = yes ]; then
  [ -f "$changelog_file" ] || { echo "error: $changelog_file not found" >&2; exit 1; }
  if grep -qF "## Version $version - " "$changelog_file"; then
    echo "CHANGELOG.md already has an entry for $version; keeping it."
    changelog=no
  fi
fi

if [ "$changelog" = yes ]; then
  if [ -z "$since" ]; then
    # Newest release tag, not a CI dev pre-release (v*-dev.*).
    since=$(git -C "$root" describe --tags --abbrev=0 --match 'v*' --exclude 'v*-dev.*' HEAD 2>/dev/null) || {
      echo "error: no v* release tag reachable from HEAD; say where to start with --since <rev>" >&2
      exit 1
    }
  fi
  git -C "$root" rev-parse -q --verify "$since^{commit}" >/dev/null || {
    echo "error: --since $since is not a commit" >&2; exit 1; }
  editor=$(git -C "$root" var GIT_EDITOR)

  # A temp directory, so the draft can end in .md (BSD mktemp only replaces
  # trailing X's) and editors highlight it as Markdown.
  draft_dir=$(mktemp -d "${TMPDIR:-/tmp}/set-version.XXXXXX")
  trap 'rm -rf "$draft_dir"' EXIT
  draft=$draft_dir/CHANGELOG-$version.md
  today=$(date -u +%F)
  commits=$(git -C "$root" log --no-merges --reverse --format='- %s' "$since..HEAD")
  ncommits=$(git -C "$root" rev-list --no-merges --count "$since..HEAD")
  {
    echo "## Version $version - <release name> ($today)"
    echo
    echo "### Changes"
    if [ -n "$commits" ]; then echo "$commits"; else echo "- "; fi
    echo
    echo "# Write the CHANGELOG.md entry for $version. Lines starting with '# ' are"
    echo "# removed; '## Version' and '###' headings are kept. Replace <release name>"
    echo "# with a short phrase (the extension reports it as its release name), and"
    echo "# turn the commit subjects above ($ncommits since $since, oldest first)"
    echo "# into notes for users. Delete everything to abort; nothing has been written."
    echo "#"
    echo "# Commits since $since, with their bodies for reference:"
    git -C "$root" log --no-merges --reverse --format='%h %s%n%w(0,2,2)%b' "$since..HEAD" \
      | sed -e '/^[[:space:]]*$/d' -e 's/^/#   /'
  } > "$draft"

  # The editor gets the terminal even when stdin/stdout are redirected; with
  # no terminal at all (a script setting GIT_EDITOR) it runs as is.
  tty=no
  if { : </dev/tty; } 2>/dev/null; then tty=yes; fi
  while :; do
    # Through sh, so an editor setting with arguments ("code --wait") works.
    if [ "$tty" = yes ]; then
      sh -c "$editor \"\$1\"" editor "$draft" </dev/tty >/dev/tty
    else
      sh -c "$editor \"\$1\"" editor "$draft"
    fi
    # Drop comment lines and leading blank lines; $(...) drops trailing ones.
    entry=$(sed -E -e '/^#( |$)/d' "$draft" | sed -e '/./,$!d')
    if [ -z "$(printf '%s' "$entry" | tr -d '[:space:]')" ]; then
      echo "Empty changelog entry; aborting. Nothing was written." >&2
      exit 1
    fi
    first=$(printf '%s\n' "$entry" | head -n 1)
    problem=
    if ! [[ $first =~ $heading_re ]]; then
      problem="the first line must be '## Version $version - <release name> (YYYY-MM-DD)'"
    elif [ "${BASH_REMATCH[1]}" != "$version" ]; then
      problem="the heading is for version ${BASH_REMATCH[1]}, not $version"
    elif [ "${BASH_REMATCH[2]}" = "<release name>" ]; then
      problem="replace <release name> with the release's name"
    elif [ "$(printf '%s\n' "$entry" | grep -c '^## ')" -ne 1 ]; then
      problem="an entry has exactly one '## ' heading; use '###' for sections"
    fi
    [ -z "$problem" ] && break
    echo "error: $problem" >&2
    [ "$tty" = yes ] || { echo "Aborting. Nothing was written." >&2; exit 1; }
    read -r -p "Edit again? [Y/n] " answer </dev/tty
    case $answer in
      [nN]*) echo "Aborting. Nothing was written." >&2; exit 1 ;;
    esac
  done
fi

# --- Versions. -------------------------------------------------------------

# npm first, and Maven only once npm has written exactly this version.
(cd "$root/bridge" && npm version "$version" --no-git-tag-version --allow-same-version >/dev/null)
written=$(node -p "require('$root/bridge/package.json').version")
if [ "$written" != "$version" ]; then
  echo "error: npm wrote $written, not $version; extension/pom.xml left unchanged" >&2
  exit 1
fi
mvn -B -q -f "$root/extension/pom.xml" versions:set \
  -DnewVersion="$version" -DgenerateBackupPoms=false

pom_version=$(mvn -B -q -f "$root/extension/pom.xml" help:evaluate \
  -Dexpression=project.version -DforceStdout)
pkg_version=$(node -p "require('$root/bridge/package.json').version")
lock_version=$(node -p "require('$root/bridge/package-lock.json').version")
echo "extension/pom.xml:        $pom_version"
echo "bridge/package.json:      $pkg_version"
echo "bridge/package-lock.json: $lock_version"
for v in "$pom_version" "$pkg_version" "$lock_version"; do
  [ "$v" = "$version" ] || { echo "error: version not applied everywhere" >&2; exit 1; }
done

# --- Changelog: insert the entry above the newest one. ---------------------

if [ -n "$entry" ]; then
  out=$(mktemp "$changelog_file.XXXXXX")
  ENTRY=$entry awk '
    !done && /^## Version / { print ENVIRON["ENTRY"]; print ""; done = 1 }
    { print }
    END { if (!done) { print ""; print ENVIRON["ENTRY"] } }
  ' "$changelog_file" > "$out"
  cat "$out" > "$changelog_file"   # keeps the file's mode, unlike mv of a mktemp file
  rm -f "$out"
  echo "CHANGELOG.md:             added $(printf '%s\n' "$entry" | head -n 1)"
fi
