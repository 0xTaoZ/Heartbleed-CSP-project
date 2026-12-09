#!/bin/sh
# ctf.sh — game controller for the Heartbleed CTF.
# Reads the self-contained level folders under levels/ and grades flags against
# the real secrets in shared/secrets.env (gitignored). POSIX sh, no deps.
#
# Your solves are remembered in .ctf_progress (gitignored) so `levels` and
# `progress` can show your score.
set -eu

ROOT=$(cd "$(dirname "$0")" && pwd)
LEVELS_DIR="$ROOT/levels"
SECRETS="$ROOT/shared/secrets.env"
PROGRESS="$ROOT/.ctf_progress"

c_reset=''; c_bold=''; c_green=''; c_red=''; c_dim=''
if [ -t 1 ]; then
  c_reset=$(printf '\033[0m'); c_bold=$(printf '\033[1m')
  c_green=$(printf '\033[32m'); c_red=$(printf '\033[31m'); c_dim=$(printf '\033[2m')
fi

die() { printf '%s\n' "$*" >&2; exit 1; }

# Load one level's manifest into LEVEL_* vars. Arg: level id.
load_level() {
  _dir=$(find "$LEVELS_DIR" -mindepth 1 -maxdepth 1 -type d -name "*$1*" 2>/dev/null | head -n1)
  [ -n "${_dir:-}" ] && [ -f "$_dir/level.env" ] || die "Unknown level: $1 (try './ctf.sh levels')"
  LEVEL_DIR=$_dir
  # defaults so a sparse manifest still works
  LEVEL_ID=''; LEVEL_TITLE=''; LEVEL_CATEGORY=''; LEVEL_NUMBER=''
  LEVEL_POINTS=''; LEVEL_TARGET=''; LEVEL_FLAG_VAR=''; LEVEL_STATUS='planned'
  LEVEL_BONUS=0   # bonus/extra-credit levels score separately and don't gate "complete"
  # shellcheck disable=SC1090
  . "$_dir/level.env"
}

# Echo the real flag for the loaded level, or empty if unavailable.
real_flag() {
  [ -n "$LEVEL_FLAG_VAR" ] && [ -f "$SECRETS" ] || return 0
  # pull `VAR=value` from secrets.env without sourcing the whole file
  val=$(grep -E "^[[:space:]]*$LEVEL_FLAG_VAR=" "$SECRETS" 2>/dev/null | tail -n1 | cut -d= -f2-)
  # strip surrounding quotes and trailing whitespace
  val=${val%\"}; val=${val#\"}; val=${val%\'}; val=${val#\'}
  printf '%s' "$val" | sed 's/[[:space:]]*$//'
}

# --- progress tracking (per-player, gitignored) ---------------------------
is_solved()   { [ -f "$PROGRESS" ] && grep -qxF "$1" "$PROGRESS"; }
mark_solved() { is_solved "$1" || printf '%s\n' "$1" >> "$PROGRESS"; }

level_ids() {
  for d in "$LEVELS_DIR"/*/; do
    [ -f "$d/level.env" ] || continue
    case "$d" in */_template/) continue ;; esac
    basename "$d"
  done | tr '\n' ' '
}

# Echo the first playable, unsolved *core* level id (in order), or nothing.
# Bonus levels are skipped so the guided path ends at the last required level.
next_unsolved() {
  for _id in $(level_ids); do
    load_level "$_id" || continue
    [ "$LEVEL_STATUS" = ready ] || continue
    [ "${LEVEL_BONUS:-0}" = 1 ] && continue
    if ! is_solved "$LEVEL_ID"; then printf '%s' "$LEVEL_ID"; return 0; fi
  done
  return 0
}

# Echo the first playable, unsolved *bonus* level id (in order), or nothing.
next_bonus() {
  for _id in $(level_ids); do
    load_level "$_id" || continue
    [ "$LEVEL_STATUS" = ready ] || continue
    [ "${LEVEL_BONUS:-0}" = 1 ] || continue
    if ! is_solved "$LEVEL_ID"; then printf '%s' "$LEVEL_ID"; return 0; fi
  done
  return 0
}

# "Solved X/Y levels · P/T points", a separate bonus line, and a banner once the
# core (non-bonus) levels are all done. Bonus levels are extra credit: they score
# on their own line (+P) and do not gate the core-complete banner.
scoreboard() {
  _sc=0; _tc=0; _sp=0; _tp=0      # core: solved/total count, solved/total points
  _bsc=0; _btc=0; _bsp=0; _btp=0  # bonus: same, tallied separately
  for _id in $(level_ids); do
    load_level "$_id"
    [ "$LEVEL_STATUS" = ready ] || continue
    if [ "${LEVEL_BONUS:-0}" = 1 ]; then
      _btc=$((_btc + 1)); _btp=$((_btp + ${LEVEL_POINTS:-0}))
      if is_solved "$LEVEL_ID"; then _bsc=$((_bsc + 1)); _bsp=$((_bsp + ${LEVEL_POINTS:-0})); fi
    else
      _tc=$((_tc + 1)); _tp=$((_tp + ${LEVEL_POINTS:-0}))
      if is_solved "$LEVEL_ID"; then _sc=$((_sc + 1)); _sp=$((_sp + ${LEVEL_POINTS:-0})); fi
    fi
  done
  printf '%sSolved %d/%d levels · %d/%d points%s\n' "$c_bold" "$_sc" "$_tc" "$_sp" "$_tp" "$c_reset"
  if [ "$_btc" -gt 0 ]; then
    printf '%sBonus  %d/%d levels · +%d/%d points (extra credit)%s\n' \
      "$c_dim" "$_bsc" "$_btc" "$_bsp" "$_btp" "$c_reset"
  fi
  if [ "$_tc" -gt 0 ] && [ "$_sc" -eq "$_tc" ]; then
    printf '%s*** All core levels solved — nice work! ***%s\n' "$c_green" "$c_reset"
    if [ "$_btc" -gt 0 ] && [ "$_bsc" -eq "$_btc" ]; then
      printf '%s*** ...and the bonus too — flawless run. ***%s\n' "$c_green" "$c_reset"
    fi
  fi
  return 0
}

cmd_levels() {
  printf '%s%-11s %-3s %-9s %-8s %s%s\n' "$c_bold" "ID" "#" "CATEGORY" "STATUS" "TITLE" "$c_reset"
  for d in "$LEVELS_DIR"/*/; do
    [ -f "$d/level.env" ] || continue
    case "$d" in */_template/) continue ;; esac
    ( load_level "$(basename "$d")"
      if is_solved "$LEVEL_ID"; then col=$c_green; st="solved"
      elif [ "$LEVEL_STATUS" = ready ] && [ "${LEVEL_BONUS:-0}" = 1 ]; then col=$c_bold; st="bonus"
      elif [ "$LEVEL_STATUS" = ready ]; then col=$c_bold; st="open"
      else col=$c_dim; st="planned"; fi
      printf '%-11s %-3s %-9s %s%-8s%s %s\n' \
        "$LEVEL_ID" "${LEVEL_NUMBER:-?}" "$LEVEL_CATEGORY" "$col" "$st" "$c_reset" "$LEVEL_TITLE"
    )
  done
  echo
  scoreboard
}

cmd_progress() {
  scoreboard
  _next=$(next_unsolved)
  if [ -n "$_next" ]; then
    printf 'Next up: %s./ctf.sh brief %s%s\n' "$c_bold" "$_next" "$c_reset"
  else
    _bnext=$(next_bonus)
    if [ -n "$_bnext" ]; then
      printf 'Bonus available: %s./ctf.sh brief %s%s\n' "$c_bold" "$_bnext" "$c_reset"
    fi
  fi
  return 0
}

cmd_brief()    { load_level "${1:?usage: ctf.sh brief <level-id>}";    cat "$LEVEL_DIR/challenge.md"; }
cmd_solution() { load_level "${1:?usage: ctf.sh solution <level-id>}"; cat "$LEVEL_DIR/solution.md"; }

cmd_submit() {
  load_level "${1:?usage: ctf.sh submit <level-id> <flag>}"
  guess=${2:?usage: ctf.sh submit <level-id> <flag>}
  [ "$LEVEL_STATUS" = ready ] || die "Level $LEVEL_ID is not playable yet (status: $LEVEL_STATUS)."
  want=$(real_flag)
  [ -n "$want" ] || die "No flag configured. Create $SECRETS with $LEVEL_FLAG_VAR set (see shared/secrets.env.example)."
  if [ "$guess" = "$want" ]; then
    mark_solved "$LEVEL_ID"
    if [ "${LEVEL_BONUS:-0}" = 1 ]; then
      printf '%s[+] Correct — %s (bonus) solved! +%s bonus points%s\n' "$c_green" "$LEVEL_ID" "${LEVEL_POINTS:-0}" "$c_reset"
    else
      printf '%s[+] Correct — %s solved! +%s points%s\n' "$c_green" "$LEVEL_ID" "${LEVEL_POINTS:-0}" "$c_reset"
    fi
    _next=$(next_unsolved)
    if [ -n "$_next" ]; then
      printf 'Next up: %s./ctf.sh brief %s%s\n' "$c_bold" "$_next" "$c_reset"
    else
      _bnext=$(next_bonus)
      if [ -n "$_bnext" ]; then
        printf '%s*** All core levels solved! ***%s Bonus available: %s./ctf.sh brief %s%s\n' \
          "$c_green" "$c_reset" "$c_bold" "$_bnext" "$c_reset"
      else
        printf '%s*** That was the last one — every level solved! ***%s\n' "$c_green" "$c_reset"
      fi
    fi
    echo; scoreboard
  else
    printf '%s[-] Wrong flag for %s. Keep leaking.%s\n' "$c_red" "$LEVEL_ID" "$c_reset"; exit 1
  fi
}

usage() {
  ids=$(level_ids)
  cat <<EOF
${c_bold}Heartbleed CTF${c_reset} — capture the flags by exploiting a vulnerable TLS server.

${c_bold}First time? Two commands to get playing:${c_reset}
  1. docker compose up --build -d      start the lab (first build takes a few minutes;
                                       your unique flags are generated automatically)
  2. ./ctf.sh brief attack-01          read level 1 and start hacking
                                       (portal: http://localhost:8090)

${c_bold}Commands:${c_reset}
  ./ctf.sh levels                  list levels, status, and your score
  ./ctf.sh brief    <level-id>     show a level's challenge brief (with hints)
  ./ctf.sh submit   <level-id> <flag>    grade a flag
  ./ctf.sh progress                show your score so far
  ./ctf.sh solution <level-id>     instructor: show the reference solution

Level ids: $ids
Stuck on a level? Each brief ends with progressive hints — reveal them as needed.
EOF
}

case "${1:-}" in
  levels|list)           cmd_levels ;;
  brief|show)            shift; cmd_brief "$@" ;;
  submit)                shift; cmd_submit "$@" ;;
  solution)              shift; cmd_solution "$@" ;;
  progress|score|status) cmd_progress ;;
  ''|-h|--help|help|start) usage ;;
  *) usage; exit 1 ;;
esac
