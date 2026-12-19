#!/usr/bin/env sh
# Shared FirebaseAuth.NET commit-subject rules. Sourced by commit-msg and pre-push, and used by
# the PR title check (.github/workflows/pr-check.yml) via: sh .githooks/commit-rules.sh "<title>"
#
# Format (Conventional Commits):  <type>(<optional scope>): <what changed, imperative>
#   types: feat fix perf refactor docs test build ci chore security revert
#   e.g.   fix(refresh): keep the email when the token is refreshed
#          chore(release): 1.10.0
# Rules: 15-72 chars, description has at least 2 words, no trailing period, no junk
# descriptions (".", "fix", "wip", "update", "changes", "version", ...).
# Always allowed: git-generated "Merge ...", "Revert \"...\"", "fixup!/squash!/amend! ...".

fa_check_subject() {
  subject=$1

  case "$subject" in
    "Merge "*|"Revert \""*|"fixup! "*|"squash! "*|"amend! "*) return 0 ;;
  esac

  len=${#subject}
  if [ "$len" -lt 15 ] || [ "$len" -gt 72 ]; then
    echo "subject must be 15-72 characters (is $len): \"$subject\""
    return 1
  fi

  if ! printf '%s' "$subject" | grep -Eq '^(feat|fix|perf|refactor|docs|test|build|ci|chore|security|revert)(\([a-z0-9._/-]+\))?!?: [^ ]'; then
    echo "subject must start with a type, e.g. \"fix(refresh): ...\" or \"feat: ...\" (types: feat fix perf refactor docs test build ci chore security revert): \"$subject\""
    return 1
  fi

  desc=${subject#*: }
  case "$desc" in
    *.) echo "subject must not end with a period: \"$subject\""; return 1 ;;
  esac

  lower=$(printf '%s' "$desc" | tr '[:upper:]' '[:lower:]')
  if printf '%s' "$lower" | grep -Eq '^(\.+|-+|wip|fix|fixes|fixed|update|updates|updated|change|changes|stuff|misc|test|tmp|temp|asd+|commit|version|step version|step versions|code)$'; then
    echo "subject description is too vague, say what changed: \"$subject\""
    return 1
  fi

  # chore(release): 1.10.0 is a single token but meaningful
  case "$subject" in
    "chore(release): "[0-9]*) return 0 ;;
  esac

  words=$(printf '%s' "$desc" | wc -w | tr -d ' ')
  if [ "$words" -lt 2 ]; then
    echo "subject description needs at least 2 words: \"$subject\""
    return 1
  fi
  return 0
}

# Direct use: sh .githooks/commit-rules.sh "subject"
if [ "${0##*/}" = "commit-rules.sh" ] && [ $# -gt 0 ]; then
  fa_check_subject "$1"
fi
