#!/usr/bin/env bash
# Host-side updater for the standalone VM: lets the web interface (Settings → Updates) deploy new commits.
#
# Runs as root, started by systemd (installed once with: sudo ./scripts/install-updater.sh). The portal
# container never gets Docker or git access: it only drops a request file into .updater/requests/, and
# this script reads nothing but the file's *name*.
#
#   self-update.sh --check      fetch origin/main; record the deployed commit and the commits not deployed yet
#   self-update.sh --update     deploy origin/main (git fast-forward + scripts/update-standalone.sh --no-pull)
#   self-update.sh --requests   handle what the web interface asked for (used by the systemd path unit)
#
# Results go to .updater/status/ (state, info, current, pending, update.log), which the portal reads.
set -euo pipefail

# Everything runs inside main(): bash has then read the whole script before an update replaces this file.
main() {
	REPO="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
	BASE="$REPO/.updater"
	REQ="$BASE/requests"
	ST="$BASE/status"
	BRANCH="main"
	OWNER="$(stat -c %U "$REPO")"
	OWNER_HOME="$(getent passwd "$OWNER" | cut -d: -f6)"

	[ -d "$ST" ] && [ -d "$REQ" ] || { echo "self-update: $BASE is missing — run scripts/install-updater.sh" >&2; exit 1; }
	exec 9>"$ST/lock"
	flock 9 # one at a time: the timer's check waits for a running update and vice versa
	declare -gA INFO=()
	load_info

	case "${1:-}" in
	--check) check ;;
	--update) update ;;
	--requests) handle_requests ;;
	*)
		echo "usage: $0 --check | --update | --requests" >&2
		exit 2
		;;
	esac
}

# git as the owner of the repository (its credentials, no "dubious ownership" refusal)
g() {
	if [ "$(id -un)" = "$OWNER" ]; then
		git -C "$REPO" "$@"
	else
		runuser -u "$OWNER" -- env HOME="$OWNER_HOME" git -C "$REPO" "$@"
	fi
}

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
oneline() { tr -s '\r\n\t' '   ' | cut -c1-300; }

# Replace a status file atomically, readable by the portal.
put() {
	local tmp
	tmp="$(mktemp "$ST/.tmp.XXXXXX")"
	cat >"$tmp"
	chmod 0644 "$tmp"
	mv -f "$tmp" "$ST/$1"
}

set_state() { printf '%s\n' "$1" | put state; }

load_info() {
	local key value
	[ -f "$ST/info" ] || return 0
	while IFS='=' read -r key value; do
		[[ "$key" =~ ^[a-z_]+$ ]] && INFO[$key]="$value"
	done <"$ST/info"
}

save_info() {
	local key
	for key in "${!INFO[@]}"; do printf '%s=%s\n' "$key" "${INFO[$key]}"; done | sort | put info
}

FORMAT='%H%x1f%s%x1f%cI'

# The commit that is running. After a failed update git is already at the new commit, but the previous
# version keeps running (the build failed before anything was replaced).
deployed_commit() {
	local head
	head="$(g rev-parse HEAD)"
	if [ "${INFO[result]:-}" = "failed" ] && [ "${INFO[to]:-}" = "$head" ] && [ -n "${INFO[from]:-}" ]; then
		printf '%s\n' "${INFO[from]}"
	else
		printf '%s\n' "$head"
	fi
}

check() {
	local out
	set_state checking
	if out="$(g fetch --quiet origin "$BRANCH" 2>&1)"; then
		INFO[check_error]=""
	else
		INFO[check_error]="$(printf '%s' "$out" | oneline)"
	fi
	local deployed
	deployed="$(deployed_commit)"
	g log -1 --format="$FORMAT" "$deployed" | put current
	g log --max-count=200 --format="$FORMAT" "$deployed..origin/$BRANCH" 2>/dev/null | put pending || true
	INFO[checked_at]="$(now)"
	INFO[branch]="$BRANCH"
	save_info
	set_state idle
}

update() {
	local log="$ST/update.log" from to rc=0
	set_state updating
	from="$(deployed_commit)"
	INFO[started_at]="$(now)"
	INFO[finished_at]=""
	INFO[result]="running"
	INFO[from]="$from"
	INFO[to]=""
	INFO[message]=""
	save_info
	: >"$log"
	chmod 0644 "$log"
	{
		echo "== $(now) update of $REPO requested from the web interface"
		echo "== deployed commit: $from"
		g fetch origin "$BRANCH" &&
			g merge --ff-only "origin/$BRANCH" &&
			echo "== now at: $(g log -1 --format='%h %s' HEAD)" &&
			"$REPO/scripts/update-standalone.sh" --no-pull
	} >>"$log" 2>&1 || rc=$?
	to="$(g rev-parse HEAD)"
	INFO[to]="$to"
	INFO[finished_at]="$(now)"
	if [ "$rc" -eq 0 ]; then
		INFO[result]="succeeded"
		if [ "$from" = "$to" ]; then INFO[message]="Already up to date"; else INFO[message]="Deployed ${to:0:7}"; fi
		echo "== $(now) done" >>"$log"
	else
		INFO[result]="failed"
		INFO[message]="Update failed (exit code $rc) — the previous version keeps running; see the log"
		echo "== $(now) FAILED with exit code $rc" >>"$log"
	fi
	save_info
	check
}

# The request file's name is the whole message. Remove it first, so a request made during the run starts
# another run afterwards. -L: a symlink planted in the request folder is only ever removed, never followed.
handle_requests() {
	while :; do
		if [ -e "$REQ/update.request" ] || [ -L "$REQ/update.request" ]; then
			rm -f "$REQ/update.request" "$REQ/check.request"
			update
		elif [ -e "$REQ/check.request" ] || [ -L "$REQ/check.request" ]; then
			rm -f "$REQ/check.request"
			check
		else
			break
		fi
	done
}

main "$@"
exit $?
