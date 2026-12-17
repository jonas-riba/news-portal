#!/usr/bin/env bash
# Install the host-side updater on the standalone VM, so updates can be applied from the web interface
# (Settings → Updates). Run once, from the repository directory:
#
#   sudo ./scripts/install-updater.sh              install (again) / repair
#   sudo ./scripts/install-updater.sh --uninstall  remove it (the portal keeps running)
#
# What it sets up:
#   .updater/requests/  writable by the portal container (uid 10001) — it drops update.request / check.request
#   .updater/status/    root-owned, mounted read-only into the portal — results written by self-update.sh
#   systemd: <name>-updater.path    starts the update/check as soon as a request file appears
#            <name>-updater.service runs scripts/self-update.sh --requests (as root)
#            <name>-updater-check.timer  looks for new commits every 30 minutes
#   .env:    COMPOSE_FILE gets docker-compose.updater.yml (mounts the folders, sets UPDATER_DIR)
#
# Not for Coolify: Coolify deploys new commits by itself.
set -euo pipefail

main() {
	[ "$(id -u)" -eq 0 ] || { echo "Run with sudo: sudo $0 $*" >&2; exit 1; }
	REPO="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
	case "$REPO" in *[[:space:]]*)
		echo "The repository path must not contain spaces: $REPO" >&2
		exit 1
		;;
	esac
	NAME="$(basename "$REPO" | sed 's/[^A-Za-z0-9-]/-/g')"
	UNIT="$NAME-updater"
	OVERLAY="docker-compose.updater.yml"
	APP_UID=10001 # the "app" user inside the portal image (Dockerfile)

	if [ "${1:-}" = "--uninstall" ]; then
		uninstall
		return
	fi
	for cmd in git docker flock runuser systemctl; do
		command -v "$cmd" >/dev/null || { echo "Missing command: $cmd" >&2; exit 1; }
	done

	install -d -m 0755 -o root -g root "$REPO/.updater" "$REPO/.updater/status"
	install -d -m 0770 -o "$APP_UID" -g "$APP_UID" "$REPO/.updater/requests"
	chmod 0755 "$REPO/scripts/self-update.sh"

	cat >"/etc/systemd/system/$UNIT.service" <<EOF
[Unit]
Description=Microsoft Intelligence Portal: apply updates requested in the web interface ($REPO)
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash $REPO/scripts/self-update.sh --requests
TimeoutStartSec=3600
EOF
	cat >"/etc/systemd/system/$UNIT.path" <<EOF
[Unit]
Description=Microsoft Intelligence Portal: watch for update requests ($REPO)

[Path]
PathExists=$REPO/.updater/requests/update.request
PathExists=$REPO/.updater/requests/check.request
Unit=$UNIT.service

[Install]
WantedBy=paths.target
EOF
	cat >"/etc/systemd/system/$UNIT-check.service" <<EOF
[Unit]
Description=Microsoft Intelligence Portal: look for new commits ($REPO)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash $REPO/scripts/self-update.sh --check
TimeoutStartSec=600
EOF
	cat >"/etc/systemd/system/$UNIT-check.timer" <<EOF
[Unit]
Description=Microsoft Intelligence Portal: look for new commits every 30 minutes ($REPO)

[Timer]
OnBootSec=3min
OnUnitActiveSec=30min
RandomizedDelaySec=60

[Install]
WantedBy=timers.target
EOF
	systemctl daemon-reload
	systemctl enable --now "$UNIT.path" "$UNIT-check.timer"

	add_overlay
	echo "Looking for new commits …"
	/bin/bash "$REPO/scripts/self-update.sh" --check || echo "(the check failed — see Settings → Updates)"
	echo "Applying the folder mount to the portal (docker compose up -d) …"
	(cd "$REPO" && docker compose up -d --remove-orphans)
	echo
	echo "Done. Settings → Updates in the portal now shows new commits and an \"Update now\" button."
	echo "Units: $UNIT.path, $UNIT.service, $UNIT-check.timer   (journalctl -u $UNIT.service)"
}

# COMPOSE_FILE in .env (docker compose reads it, so manual "docker compose …" commands keep working too).
compose_files() {
	local current
	current="$(sed -n 's/^COMPOSE_FILE=//p' "$REPO/.env" 2>/dev/null | tail -n 1 | tr -d "\"'\r")"
	printf '%s' "${current:-docker-compose.yml:docker-compose.standalone.yml}"
}

# Rewrite .env in place (keeps its owner and permissions).
set_compose_files() {
	local value="$1" tmp
	tmp="$(mktemp)"
	if [ -f "$REPO/.env" ]; then grep -v '^COMPOSE_FILE=' "$REPO/.env" >"$tmp" || true; fi
	[ -n "$value" ] && printf 'COMPOSE_FILE=%s\n' "$value" >>"$tmp"
	if [ -f "$REPO/.env" ]; then cat "$tmp" >"$REPO/.env"; else install -m 0600 "$tmp" "$REPO/.env"; fi
	rm -f "$tmp"
}

add_overlay() {
	local files
	files="$(compose_files)"
	case ":$files:" in
	*":$OVERLAY:"*) echo ".env: COMPOSE_FILE already includes $OVERLAY" ;;
	*)
		set_compose_files "$files:$OVERLAY"
		echo ".env: COMPOSE_FILE=$files:$OVERLAY"
		;;
	esac
}

uninstall() {
	local files
	systemctl disable --now "$UNIT.path" "$UNIT-check.timer" 2>/dev/null || true
	rm -f "/etc/systemd/system/$UNIT.service" "/etc/systemd/system/$UNIT.path" \
		"/etc/systemd/system/$UNIT-check.service" "/etc/systemd/system/$UNIT-check.timer"
	systemctl daemon-reload
	files="$(compose_files | tr ':' '\n' | grep -vx "$OVERLAY" | paste -sd: -)"
	set_compose_files "$files"
	(cd "$REPO" && docker compose up -d --remove-orphans)
	rm -rf "$REPO/.updater"
	echo "Updater removed. Update by hand again with ./scripts/update-standalone.sh"
}

main "$@"
exit $?
