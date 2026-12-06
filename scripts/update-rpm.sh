#!/usr/bin/env bash
# Update Nginx-Lua-Anti-DDoS on RPM-based systems (Rocky, RHEL, AlmaLinux), whose ndk/lua dynamic modules are built from source.
# Requires an existing nginx and a prior run of install-rpm.sh.
# When nginx has no Lua module, or an nginx upgrade left it on the old version, lib/common.sh builds it first, then syncs the WAF files.
# It also installs a dnf hook that reruns it after every nginx package upgrade.
set -euo pipefail

# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

install_build_deps() {
	local dep missing=()
	for dep in gcc make git wget tar pcre2-devel zlib-devel openssl-devel; do
		rpm -q "$dep" >/dev/null 2>&1 || missing+=("$dep")
	done
	if [ "${#missing[@]}" -eq 0 ]; then
		info "All build dependencies are installed"
		return 0
	fi
	info "Installing build dependencies with dnf: ${missing[*]}"
	dnf install -y -q "${missing[@]}"
}

is_dnf5() {
	local ver
	if [ -n "$ROOT" ]; then
		[ -d "$ROOT/etc/dnf/libdnf5-plugins" ]
		return
	fi
	ver="$(dnf --version 2>/dev/null || true)"
	grep -qi 'dnf5' <<<"$ver"
}

# The systemd pre-start hook rebuilds incompatible modules before nginx.service starts, even without a dnf plugin.
# A dnf4 or dnf5 post-transaction hook also runs a lightweight module check for packages that only reload or send USR2.
# Both hooks run as root without SUDO_USER, so they receive the resolved BUILD_DIR explicitly.
install_update_hook() {
	local action4="$ROOT/etc/dnf/plugins/post-transaction-actions.d/nginx-waf.action"
	local action5="$ROOT/etc/dnf/libdnf5-plugins/actions.d/nginx-waf.actions"
	local scripts plugin
	scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	if ! hook_is_safe "$(dirname "$scripts")"; then
		rm -f -- "$action4" "$action5"
		remove_systemd_hook
		return 0
	fi
	install_systemd_hook "$scripts/update-rpm.sh"
	if is_dnf5; then
		plugin=libdnf5-plugin-actions
		if ! rpm -q "$plugin" >/dev/null 2>&1; then
			info "Installing $plugin for the dnf5 update hook"
			if ! dnf install -y -q "$plugin"; then
				warn "cannot install $plugin; the systemd pre-start hook will still rebuild modules before nginx restarts"
				return 0
			fi
		fi
		mkdir -p "$(dirname "$action5")"
		printf 'post_transaction:nginx*:in::/usr/bin/env BUILD_DIR=%s %s/update-rpm.sh --on-upgrade\n' "$BUILD_DIR" "$scripts" >"$action5"
		rm -f -- "$action4"
		info "Installed the dnf5 update hook at $action5"
	else
		plugin=python3-dnf-plugin-post-transaction-actions
		if ! rpm -q "$plugin" >/dev/null 2>&1; then
			info "Installing $plugin for the update hook"
			if ! dnf install -y -q "$plugin"; then
				warn "cannot install $plugin; the systemd pre-start hook will still rebuild modules before nginx restarts"
				return 0
			fi
		fi
		mkdir -p "$(dirname "$action4")"
		printf 'nginx*:in:/usr/bin/env BUILD_DIR=%s %s/update-rpm.sh --on-upgrade\n' "$BUILD_DIR" "$scripts" >"$action4"
		rm -f -- "$action5"
		info "Installed the update hook at $action4"
	fi
}

grep -qE '^ID(_LIKE)?=.*(rhel|fedora)' "$ROOT/etc/os-release" || die "this script supports RPM-based systems (RHEL family) only"
[ "$#" -le 1 ] || die "unexpected argument: $2"
case "${1:-}" in
	"")
		info "Starting WAF update on an RPM-based system"
		ensure_modules
		sync_waf
		install_update_hook
		info "WAF update finished"
		;;
	--modules-only)
		ensure_modules --no-restart
		;;
	--on-upgrade)
		ensure_modules
		;;
	*)
		die "unknown option: $1"
		;;
esac
