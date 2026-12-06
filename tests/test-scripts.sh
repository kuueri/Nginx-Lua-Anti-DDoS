#!/usr/bin/env bash
# Run the Ubuntu and RPM install/update scripts against scratch roots with stubbed system commands.
set -euo pipefail

SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/scripts"
T="$(mktemp -d)"
trap 'rm -rf -- "$T"' EXIT
platform=""
R=""

fail() {
	echo "FAIL [$platform]: $*" >&2
	exit 1
}

mkdir -p "$T/bin"
tee "$T/bin/id" >/dev/null <<'EOF'
#!/bin/sh
echo 0
EOF
# Like real nginx, -t and -T leave an empty pid file behind when nginx is stopped, and -T prints the loaded config.
# NGINX_NO_CONFD stands for an nginx.conf without the conf.d include, so only an explicit waf.conf include loads it.
# $ROOT/mismatch stands for modules built for an older nginx, until the make stub "rebuilds" them.
# Without a load_module line for the Lua module in nginx.conf, a loaded waf.conf fails like real nginx does.
tee "$T/bin/nginx" >/dev/null <<'EOF'
#!/bin/sh
c="$ROOT/etc/nginx/nginx.conf"
case "$1" in
-v) echo "nginx version: nginx/1.2.3${NGINX_VER_SUFFIX:-}" >&2; exit 0 ;;
-V) echo "configure arguments: --prefix=/etc/nginx --conf-path=$c --modules-path=$ROOT/modules" >&2; exit 0 ;;
esac
mkdir -p "$ROOT/run"; : >>"$ROOT/run/nginx.pid"
if [ -e "$ROOT/mismatch" ]; then echo 'nginx: [emerg] module "ngx_http_lua_module.so" version 1002002 instead of 1002003' >&2; exit 1; fi
if [ -e "$ROOT/compat" ]; then echo 'nginx: [emerg] module "ngx_http_lua_module.so" is not binary compatible' >&2; exit 1; fi
if [ -e "$ROOT/dlopen" ]; then echo 'nginx: [emerg] dlopen() "/etc/nginx/modules/ngx_http_lua_module.so" failed (cannot open shared object file)' >&2; exit 1; fi
[ -z "$NGINX_FAIL" ] || exit 1
waf=
if [ -e "$ROOT/etc/nginx/conf.d/waf.conf" ] && { [ -z "$NGINX_NO_CONFD" ] || grep -qF 'include /etc/nginx/conf.d/waf.conf;' "$c" 2>/dev/null; }; then waf=1; fi
if [ -n "$waf" ] && ! grep -q 'ngx_http_lua_module.so;' "$c" 2>/dev/null; then
	echo 'nginx: [emerg] unknown directive "lua_shared_dict" in /etc/nginx/conf.d/waf.conf:1' >&2; exit 1
fi
if [ -n "$waf" ] && grep -qE '^[[:space:]]*lua_shared_dict antiddos ' "$c" 2>/dev/null; then
	echo "nginx: [emerg] lua_shared_dict \"antiddos\" is already defined as \"antiddos\" in $c" >&2; exit 1
fi
[ "$1" = -T ] || exit 0
echo "# configuration file $c:"; cat "$c" 2>/dev/null
if [ -n "$waf" ]; then
	for f in "$ROOT"/etc/nginx/conf.d/*.conf; do echo "# configuration file $f:"; cat "$f"; done
fi
EOF
tee "$T/bin/systemctl" >/dev/null <<'EOF'
#!/bin/sh
echo "$*" >>"$ROOT/systemctl.log"
EOF
tee "$T/bin/make" >/dev/null <<'EOF'
#!/bin/sh
if [ -e /proc/self/fd/9 ]; then
	echo "fd 9 leaked into make" >&2
	exit 1
fi
echo "$*" >>"$ROOT/make.log"
case " $* " in
*" modules "*)
	echo modules >>"$ROOT/make-modules.log"
	if [ -e "$ROOT/make-sleep" ]; then
		sleep 0.3
	fi
	if [ -e "$ROOT/make-fail-always" ]; then
		exit 1
	fi
	if [ -e "$ROOT/make-fail-once" ]; then
		rm -f "$ROOT/make-fail-once"
		exit 1
	fi
	rm -f "$ROOT/mismatch" "$ROOT/compat" "$ROOT/dlopen"
	;;
esac
EOF
tee "$T/bin/dpkg-query" >/dev/null <<'EOF'
#!/bin/sh
echo 'install ok installed'
EOF
tee "$T/bin/git" >/dev/null <<'EOF'
#!/bin/sh
if [ "$1" = -C ]; then
	echo "$*" >>"$ROOT/git.log"
	exit 0
fi
for dir; do :; done
mkdir -p "$dir/.git"
EOF
# rpm and dpkg-query report every package as installed, so the test never reaches the real dnf or apt; restorecon must not relabel scratch files.
printf '#!/bin/sh\n' | tee "$T/bin/rpm" "$T/bin/restorecon" >/dev/null
# SE_MODE and SE_EXECMEM stand for the host's SELinux mode and httpd_execmem boolean, so the host running the tests does not leak in.
tee "$T/bin/getenforce" >/dev/null <<'EOF'
#!/bin/sh
echo "${SE_MODE:-Disabled}"
EOF
tee "$T/bin/getsebool" >/dev/null <<'EOF'
#!/bin/sh
echo "httpd_execmem --> ${SE_EXECMEM:-on}"
EOF
chmod +x "$T/bin/getenforce" "$T/bin/getsebool"
chmod +x "$T"/bin/*

# A first build finds the nginx source already unpacked, so it never downloads it.
# The configure stub writes the modules itself, and only a build with OpenSSL gets the hmac_sha1 name, as in the real lua module.
tee "$T/configure" >/dev/null <<'EOF'
#!/bin/sh
if [ -e "$ROOT/configure-fail-once" ]; then
	rm -f "$ROOT/configure-fail-once"
	exit 1
fi
mkdir -p objs
: >objs/ndk_http_module.so
case " $* " in *" --with-http_ssl_module "*) echo hmac_sha1 ;; esac >objs/ngx_http_lua_module.so
EOF
chmod +x "$T/configure"
mkdir -p "$T/build/nginx-1.2.3"
cp "$T/configure" "$T/build/nginx-1.2.3/configure"

run() {
	local script="$1"
	shift
	PATH="$T/bin:$PATH" ROOT="$R" URL="file://$T/upstream.lua" BUILD_DIR="${BUILD_DIR:-$T/build}" bash "$SCRIPTS/$script" "$@" >"$T/out.log" 2>&1
}

secret() {
	sed -n 's/^localized_global\.secret = "\(.*\)"$/\1/p' "$R/etc/nginx/lua/waf-local-overrides.lua"
}

reloads() {
	wc -l <"$R/systemctl.log"
}

for platform in deb rpm; do
	R="$T/root-$platform"
	mkdir -p "$R/etc/nginx"
	printf 'events {}\nhttp {\n}\n' >"$R/etc/nginx/nginx.conf"
	touch "$R/systemctl.log"
	if [ "$platform" = deb ]; then
		echo 'ID=ubuntu' >"$R/etc/os-release"
	else
		printf 'ID="rocky"\nID_LIKE="rhel centos fedora"\n' >"$R/etc/os-release"
	fi
	printf -- '-- upstream v1\n' >"$T/upstream.lua"

	lm="load_module $R/modules/ndk_http_module.so;
load_module $R/modules/ngx_http_lua_module.so;"

	# Update before install refuses instead of installing without a secret.
	# It first gives the stock nginx a Lua module built from source, with load_module lines and lua_package_path in nginx.conf.
	if run "update-$platform.sh"; then fail "update ran before install"; fi
	grep -q 'run install-deb.sh or install-rpm.sh first' "$T/out.log" || fail "update did not point to the installer: $(cat "$T/out.log")"
	[ ! -e "$R/etc/nginx/lua/waf.lua" ] || fail "update installed files before install"
	[ -f "$R/modules/ngx_http_lua_module.so" ] || fail "Lua module was not built: $(cat "$T/out.log")"
	[ "$(head -n 2 "$R/etc/nginx/nginx.conf")" = "$lm" ] || fail "Lua module not loaded in nginx.conf: $(cat "$T/out.log" "$R/etc/nginx/nginx.conf")"
	grep -qF 'lua_package_path "/usr/local/lib/lua/?.lua;;";' "$R/etc/nginx/nginx.conf" || fail "lua_package_path not set"

	# Install generates a secret, installs upstream verbatim, reloads nginx, and leaves no empty pid file.
	run "install-$platform.sh" || fail "install exited non-zero: $(cat "$T/out.log")"
	s1="$(secret)"
	[[ "$s1" =~ ^[0-9a-f]{64}$ ]] || fail "secret not generated: '$s1'"
	cmp -s "$T/upstream.lua" "$R/etc/nginx/lua/waf.lua" || fail "waf.lua differs from upstream"
	[ "$(stat -c %a "$R/etc/nginx/lua/waf-local-overrides.lua")" = 600 ] || fail "overrides file is not 0600"
	[ ! -e "$R/run/nginx.pid" ] || fail "nginx -t left an empty pid file behind"
	[ "$(reloads)" -eq 1 ] || fail "install did not reload nginx once"
	cmp -s "${SCRIPTS%/scripts}/config/waf-stats.lua" "$R/etc/nginx/lua/waf-stats.lua" || fail "install did not install waf-stats.lua"
	[ -d "$R/var/lib/nginx/waf" ] || fail "install did not create the stats directory"
	grep -qx 'access_by_lua_file /etc/nginx/lua/waf-ban.lua;' "$R/etc/nginx/conf.d/waf.conf" || fail "install did not turn the WAF on for every site"

	# Re-running install with no upstream change is a no-op and keeps the secret.
	run "install-$platform.sh" || fail "install rerun exited non-zero: $(cat "$T/out.log")"
	grep -q 'already up to date' "$T/out.log" || fail "install rerun did not report up to date"
	[ "$(secret)" = "$s1" ] || fail "install rerun rotated the secret"
	[ "$(reloads)" -eq 1 ] || fail "install rerun reloaded nginx"
	[ "$(grep -c 'ngx_http_lua_module.so;' "$R/etc/nginx/nginx.conf")" -eq 1 ] || fail "Lua module loaded twice"
	grep -q 'Lua module present' "$T/out.log" || fail "install rerun did not find the loaded Lua module"

	# An upstream change that fails nginx -t is rolled back.
	cp "$T/upstream.lua" "$T/upstream.v1.lua"
	echo '-- upstream v2' >>"$T/upstream.lua"
	if NGINX_FAIL=1 run "update-$platform.sh"; then fail "failed nginx -t did not abort the update"; fi
	cmp -s "$T/upstream.v1.lua" "$R/etc/nginx/lua/waf.lua" || fail "waf.lua was not rolled back"
	[ "$(reloads)" -eq 1 ] || fail "failed update reloaded nginx"

	# The same upstream change with a valid config is applied and keeps the secret.
	run "update-$platform.sh" || fail "update exited non-zero: $(cat "$T/out.log")"
	cmp -s "$T/upstream.lua" "$R/etc/nginx/lua/waf.lua" || fail "update did not install the new waf.lua"
	[ "$(secret)" = "$s1" ] || fail "update rotated the secret"
	[ "$(reloads)" -eq 2 ] || fail "update did not reload nginx"

	# An nginx.conf without the conf.d include gets one explicit waf.conf include in its http block, and a rerun adds no second one.
	echo '-- upstream v3' >>"$T/upstream.lua"
	NGINX_NO_CONFD=1 run "update-$platform.sh" || fail "update without the conf.d include exited non-zero: $(cat "$T/out.log")"
	cmp -s "$T/upstream.lua" "$R/etc/nginx/lua/waf.lua" || fail "update without the conf.d include did not install waf.lua"
	[ "$(grep -c 'include /etc/nginx/conf.d/waf.conf;' "$R/etc/nginx/nginx.conf")" -eq 1 ] || fail "waf.conf include not added to nginx.conf: $(cat "$R/etc/nginx/nginx.conf")"
	[ "$(grep -A1 'lua_package_path' "$R/etc/nginx/nginx.conf" | tail -n 1)" = '    include /etc/nginx/conf.d/waf.conf;' ] || fail "waf.conf include does not follow lua_package_path: $(cat "$R/etc/nginx/nginx.conf")"
	[ "$(reloads)" -eq 3 ] || fail "update with the added include did not reload nginx"
	echo '-- upstream v4' >>"$T/upstream.lua"
	NGINX_NO_CONFD=1 run "update-$platform.sh" || fail "rerun with the waf.conf include exited non-zero: $(cat "$T/out.log")"
	[ "$(grep -c 'include /etc/nginx/conf.d/waf.conf;' "$R/etc/nginx/nginx.conf")" -eq 1 ] || fail "waf.conf include added twice"

	# A manual setup with waf.conf's directives indented inline in nginx.conf, and waf.conf itself unloaded, gets them swapped for the include.
	printf '%s\nevents {}\nhttp {\n    lua_package_path "/usr/local/lib/lua/?.lua;;";\n    lua_shared_dict antiddos 70m;\n    lua_shared_dict jspuzzle_tracker 70m;\n    init_by_lua_file /etc/nginx/lua/waf-local-overrides.lua;\n    server {\n        access_by_lua_file /etc/nginx/lua/waf.lua;\n        listen 80;\n    }\n}\n' "$lm" >"$R/etc/nginx/nginx.conf"
	echo '-- upstream v4b' >>"$T/upstream.lua"
	NGINX_NO_CONFD=1 run "update-$platform.sh" || fail "update over inline WAF directives exited non-zero: $(cat "$T/out.log")"
	[ "$(grep -c 'include /etc/nginx/conf.d/waf.conf;' "$R/etc/nginx/nginx.conf")" -eq 1 ] || fail "waf.conf include not added over inline WAF directives: $(cat "$R/etc/nginx/nginx.conf")"
	! grep -qE 'lua_shared_dict|init_by_lua_file|access_by_lua_file' "$R/etc/nginx/nginx.conf" || fail "inline WAF directives left in nginx.conf: $(cat "$R/etc/nginx/nginx.conf")"
	grep -qF 'listen 80;' "$R/etc/nginx/nginx.conf" || fail "server block lost with the inline WAF directives"
	[ "$(reloads)" -eq 5 ] || fail "update over inline WAF directives did not reload nginx"

	# Without an http block the include has nowhere to go, so the update is rolled back and nginx.conf stays as it was.
	cp "$T/upstream.lua" "$T/upstream.v4.lua"
	echo '-- upstream v5' >>"$T/upstream.lua"
	printf '%s\nevents {}\n' "$lm" >"$R/etc/nginx/nginx.conf"
	if NGINX_NO_CONFD=1 run "update-$platform.sh"; then fail "update succeeded although nginx.conf has no http block"; fi
	grep -qF 'cannot make nginx load' "$T/out.log" || fail "update did not explain the failed include: $(cat "$T/out.log")"
	cmp -s "$T/upstream.v4.lua" "$R/etc/nginx/lua/waf.lua" || fail "waf.lua was not rolled back after the failed include"
	[ "$(cat "$R/etc/nginx/nginx.conf")" = "$lm"$'\nevents {}' ] || fail "nginx.conf changed although the include failed"
	[ "$(reloads)" -eq 5 ] || fail "update reloaded nginx without waf.conf loaded"
	printf '%s\nevents {}\nhttp {\n}\n' "$lm" >"$R/etc/nginx/nginx.conf"

	# Modules left behind by an nginx upgrade are rebuilt and picked up by a restart, and both systemd and the package manager hooks are installed.
	# The hooks are only installed while the tree they run as root is writable by its owner alone, so this runs a private copy owned by the test user.
	h="$T/hook-$platform"
	b="$h/build"
	mkdir -p "$b/nginx-1.2.3" "$R/run/systemd/system"
	cp -r "$SCRIPTS" "$SCRIPTS/../config" "$h/"
	cp "$T/configure" "$b/nginx-1.2.3/configure"
	touch "$R/mismatch"
	chmod -R go-w "$h"
	SCRIPTS="$h/scripts" HOOK_UID="$(id -u)" BUILD_DIR="$b" run "update-$platform.sh" || fail "update with stale modules exited non-zero: $(cat "$T/out.log")"
	[ ! -e "$R/mismatch" ] || fail "stale modules were not rebuilt"
	grep -qx 'restart nginx' "$R/systemctl.log" || fail "nginx was not restarted on the rebuilt modules"
	[ "$(grep -cx 'daemon-reload' "$R/systemctl.log")" -eq 1 ] || fail "systemd daemon-reload did not run once after installing units: $(cat "$R/systemctl.log")"
	unit="$R/etc/systemd/system/nginx-waf-modules.service"
	dropin="$R/etc/systemd/system/nginx.service.d/waf-modules.conf"
	grep -qxF "ExecStart=$h/scripts/update-$platform.sh --modules-only" "$unit" || fail "systemd unit missing ExecStart: $(cat "$unit" 2>&1)"
	grep -qxF "Environment=\"BUILD_DIR=$b\"" "$unit" || fail "systemd unit missing BUILD_DIR: $(cat "$unit" 2>&1)"
	grep -qxF 'After=network-online.target' "$unit" || fail "systemd unit missing After=network-online.target"
	grep -qxF 'Before=nginx.service' "$unit" || fail "systemd unit missing Before=nginx.service"
	grep -qxF 'Wants=nginx-waf-modules.service' "$dropin" || fail "systemd drop-in missing Wants: $(cat "$dropin" 2>&1)"
	grep -qxF 'After=nginx-waf-modules.service' "$dropin" || fail "systemd drop-in missing After: $(cat "$dropin" 2>&1)"
	if [ "$platform" = rpm ]; then
		hook="$R/etc/dnf/plugins/post-transaction-actions.d/nginx-waf.action"
		want="nginx*:in:/usr/bin/env BUILD_DIR=$b $h/scripts/update-rpm.sh --on-upgrade"
	else
		hook="$R/etc/apt/apt.conf.d/99nginx-waf"
		want="DPkg::Post-Invoke { \"/usr/bin/env BUILD_DIR=$b $h/scripts/update-deb.sh --on-upgrade || true\"; };"
	fi
	grep -qxF "$want" "$hook" || fail "update hook missing or wrong: $(cat "$T/out.log" "$hook" 2>&1)"

	# Re-running with identical systemd units does not trigger another daemon-reload.
	SCRIPTS="$h/scripts" HOOK_UID="$(id -u)" BUILD_DIR="$b" run "update-$platform.sh" || fail "rerun with installed hooks exited non-zero: $(cat "$T/out.log")"
	[ "$(grep -cx 'daemon-reload' "$R/systemctl.log")" -eq 1 ] || fail "idempotent rerun called daemon-reload again"

	# On dnf5 hosts, install the libdnf5-plugin-actions hook and remove the dnf4 hook.
	if [ "$platform" = rpm ]; then
		mkdir -p "$R/etc/dnf/libdnf5-plugins"
		SCRIPTS="$h/scripts" HOOK_UID="$(id -u)" BUILD_DIR="$b" run "update-rpm.sh" || fail "dnf5 hook install exited non-zero: $(cat "$T/out.log")"
		hook5="$R/etc/dnf/libdnf5-plugins/actions.d/nginx-waf.actions"
		want5="post_transaction:nginx*:in::/usr/bin/env BUILD_DIR=$b $h/scripts/update-rpm.sh --on-upgrade"
		grep -qxF "$want5" "$hook5" || fail "dnf5 hook missing or wrong: $(cat "$T/out.log" "$hook5" 2>&1)"
		[ ! -e "$hook" ] || fail "dnf4 hook left behind on dnf5 host"
		hook="$hook5"
	fi

	# --modules-only rebuilds binary-incompatible and dlopen-failed modules without restarting nginx or syncing WAF files.
	restarts="$(grep -cx 'restart nginx' "$R/systemctl.log")"
	touch "$R/compat"
	NGINX_VER_SUFFIX=' (Ubuntu)' SCRIPTS="$h/scripts" BUILD_DIR="$b" run "update-$platform.sh" --modules-only || fail "--modules-only failed on binary incompatibility: $(cat "$T/out.log")"
	[ ! -e "$R/compat" ] || fail "binary-incompatible module was not rebuilt"
	[ "$(grep -cx 'restart nginx' "$R/systemctl.log")" -eq "$restarts" ] || fail "--modules-only restarted nginx"
	! grep -q 'Downloading upstream WAF' "$T/out.log" || fail "--modules-only ran sync_waf"

	touch "$R/dlopen"
	SCRIPTS="$h/scripts" BUILD_DIR="$b" run "update-$platform.sh" --modules-only || fail "--modules-only failed on dlopen error: $(cat "$T/out.log")"
	[ ! -e "$R/dlopen" ] || fail "dlopen-failed module was not rebuilt"

	# --on-upgrade rebuilds mismatched modules and restarts nginx, without syncing WAF files.
	touch "$R/mismatch"
	SCRIPTS="$h/scripts" BUILD_DIR="$b" run "update-$platform.sh" --on-upgrade || fail "--on-upgrade failed on mismatch: $(cat "$T/out.log")"
	[ ! -e "$R/mismatch" ] || fail "--on-upgrade did not rebuild mismatched module"
	[ "$(grep -cx 'restart nginx' "$R/systemctl.log")" -eq $((restarts + 1)) ] || fail "--on-upgrade did not restart nginx"
	! grep -q 'Downloading upstream WAF' "$T/out.log" || fail "--on-upgrade ran sync_waf"

	# A failed compile (either ./configure or make modules) with cached Lua module sources refreshes them once and retries.
	rm -f "$R/git.log" "$R/make.log" "$R/make-modules.log"
	touch "$R/mismatch" "$R/configure-fail-once"
	SCRIPTS="$h/scripts" BUILD_DIR="$b" run "update-$platform.sh" --modules-only || fail "module retry after configure failure exited non-zero: $(cat "$T/out.log")"
	[ ! -e "$R/mismatch" ] || fail "retry after configure failure did not rebuild mismatched module"
	grep -q 'WARN: Module build failed with cached sources' "$T/out.log" || fail "configure failure did not trigger source refresh retry: $(cat "$T/out.log")"
	[ "$(wc -l <"$R/make-modules.log")" -eq 1 ] || fail "make modules ran despite failed configure: $(cat "$R/make-modules.log")"
	grep -q 'lua-nginx-module fetch' "$R/git.log" || fail "retry did not refresh lua-nginx-module: $(cat "$R/git.log" 2>&1)"
	grep -q 'lua-resty-core install' "$R/make.log" || fail "successful retry did not reinstall refreshed lua-resty-core"

	rm -f "$R/git.log" "$R/make.log"
	touch "$R/mismatch" "$R/make-fail-once"
	SCRIPTS="$h/scripts" BUILD_DIR="$b" run "update-$platform.sh" --modules-only || fail "module retry after make failure exited non-zero: $(cat "$T/out.log")"
	[ ! -e "$R/mismatch" ] || fail "retry did not rebuild mismatched module"
	grep -q 'WARN: Module build failed with cached sources' "$T/out.log" || fail "retry did not warn about refreshing sources: $(cat "$T/out.log")"
	grep -q 'lua-nginx-module fetch' "$R/git.log" || fail "retry did not refresh lua-nginx-module: $(cat "$R/git.log" 2>&1)"

	# When the retry build also fails, lua-resty-core is not prematurely overwritten.
	rm -f "$R/make.log"
	mkdir -p "$R/usr/local/lib/lua/resty"
	: >"$R/usr/local/lib/lua/resty/core.lua"
	touch "$R/mismatch" "$R/make-fail-always"
	if SCRIPTS="$h/scripts" BUILD_DIR="$b" run "update-$platform.sh" --modules-only; then fail "always-failing make succeeded"; fi
	rm -f "$R/make-fail-always" "$R/mismatch"
	! grep -q 'lua-resty-core install' "$R/make.log" || fail "failed retry prematurely installed lua-resty-core: $(cat "$R/make.log")"

	# Concurrent --modules-only invocations serialize on the build lock and rebuild only once.
	rm -f "$R/make-modules.log"
	touch "$R/mismatch" "$R/make-sleep"
	PATH="$T/bin:$PATH" ROOT="$R" URL="file://$T/upstream.lua" BUILD_DIR="$b" bash "$h/scripts/update-$platform.sh" --modules-only >"$T/p1.log" 2>&1 &
	p1=$!
	PATH="$T/bin:$PATH" ROOT="$R" URL="file://$T/upstream.lua" BUILD_DIR="$b" bash "$h/scripts/update-$platform.sh" --modules-only >"$T/p2.log" 2>&1 &
	p2=$!
	wait "$p1" || fail "concurrent --modules-only #1 failed: $(cat "$T/p1.log")"
	wait "$p2" || fail "concurrent --modules-only #2 failed: $(cat "$T/p2.log")"
	rm -f "$R/make-sleep"
	[ ! -e "$R/mismatch" ] || fail "concurrent --modules-only did not rebuild mismatched module"
	[ "$(wc -l <"$R/make-modules.log")" -eq 1 ] || fail "concurrent --modules-only rebuilt more than once: $(wc -l <"$R/make-modules.log")"

	# Unknown or extra options fail closed.
	if SCRIPTS="$h/scripts" BUILD_DIR="$b" run "update-$platform.sh" --bogus; then fail "unknown option succeeded"; fi
	grep -q 'ERROR: unknown option: --bogus' "$T/out.log" || fail "unknown option error missing: $(cat "$T/out.log")"
	if SCRIPTS="$h/scripts" BUILD_DIR="$b" run "update-$platform.sh" --modules-only --extra; then fail "extra argument succeeded"; fi
	grep -q 'ERROR: unexpected argument: --extra' "$T/out.log" || fail "extra argument error missing: $(cat "$T/out.log")"

	# A build tree that others can write to would hand them root, so both package and systemd hooks are removed instead.
	chmod g+w "$b/nginx-1.2.3/configure"
	SCRIPTS="$h/scripts" HOOK_UID="$(id -u)" BUILD_DIR="$b" run "update-$platform.sh" || fail "update with a writable build tree exited non-zero: $(cat "$T/out.log")"
	grep -q 'WARN: not installing the update hook' "$T/out.log" || fail "writable build tree did not block the update hook"
	[ ! -e "$hook" ] || fail "update hook kept although the build tree is group-writable"
	[ ! -e "$unit" ] || fail "systemd unit kept although the build tree is group-writable"
	[ ! -e "$dropin" ] || fail "systemd drop-in kept although the build tree is group-writable"
	[ ! -d "$(dirname "$dropin")" ] || fail "empty systemd drop-in dir kept after removal"
	[ "$(grep -cx 'daemon-reload' "$R/systemctl.log")" -eq 2 ] || fail "removing systemd units did not trigger daemon-reload"

	# A missing BUILD_DIR under a safe parent is created (0755) and hooks are installed; unsafe parents or broken symlinks are refused.
	chmod g-w "$b/nginx-1.2.3/configure"
	SCRIPTS="$h/scripts" HOOK_UID="$(id -u)" BUILD_DIR="$h/fresh-build" run "update-$platform.sh" || fail "update with missing BUILD_DIR under safe parent exited non-zero: $(cat "$T/out.log")"
	[ -d "$h/fresh-build" ] || fail "missing BUILD_DIR was not created under safe parent"
	[ "$(stat -c %a "$h/fresh-build")" = 755 ] || fail "created BUILD_DIR mode is not 755"
	grep -qxF "Environment=\"BUILD_DIR=$h/fresh-build\"" "$unit" || fail "systemd unit missing fresh-build BUILD_DIR"
	grep -qF "BUILD_DIR=$h/fresh-build " "$hook" || fail "package hook missing fresh-build BUILD_DIR"

	mkdir -p "$h/bad-parent"
	chmod 0775 "$h/bad-parent"
	SCRIPTS="$h/scripts" HOOK_UID="$(id -u)" BUILD_DIR="$h/bad-parent/build" run "update-$platform.sh" || fail "update with missing BUILD_DIR under group-writable parent exited non-zero: $(cat "$T/out.log")"
	[ ! -e "$h/bad-parent/build" ] || fail "BUILD_DIR was created under group-writable parent"
	grep -q 'WARN: not installing the update hook' "$T/out.log" || fail "group-writable parent did not block hook install"
	[ ! -e "$hook" ] && [ ! -e "$unit" ] && [ ! -e "$dropin" ] || fail "hooks kept despite group-writable parent"
	rmdir "$h/bad-parent"

	ln -s "$h/nonexistent-target" "$h/dangling-build"
	SCRIPTS="$h/scripts" HOOK_UID="$(id -u)" BUILD_DIR="$h/dangling-build" run "update-$platform.sh" || fail "update with dangling BUILD_DIR symlink exited non-zero: $(cat "$T/out.log")"
	[ -L "$h/dangling-build" ] && [ ! -e "$h/dangling-build" ] || fail "dangling BUILD_DIR symlink was replaced"
	grep -q 'WARN: not installing the update hook' "$T/out.log" || fail "dangling BUILD_DIR symlink did not block hook install"
	[ ! -e "$hook" ] && [ ! -e "$unit" ] && [ ! -e "$dropin" ] || fail "hooks installed for dangling BUILD_DIR symlink"

	# A Lua module built without OpenSSL lacks ngx.hmac_sha1, which upstream calls on every request, so it is rebuilt with OpenSSL and nginx restarts.
	restarts="$(grep -cx 'restart nginx' "$R/systemctl.log")"
	: >"$R/modules/ngx_http_lua_module.so"
	run "update-$platform.sh" || fail "update with a Lua module without OpenSSL exited non-zero: $(cat "$T/out.log")"
	grep -q 'hmac_sha1' "$R/modules/ngx_http_lua_module.so" || fail "Lua module was not rebuilt with OpenSSL: $(cat "$T/out.log")"
	[ "$(grep -cx 'restart nginx' "$R/systemctl.log")" -eq $((restarts + 1)) ] || fail "nginx was not restarted on the module rebuilt with OpenSSL"
	run "update-$platform.sh" || fail "rerun after the OpenSSL rebuild exited non-zero: $(cat "$T/out.log")"
	grep -q 'Lua module present' "$T/out.log" || fail "a module with OpenSSL was rebuilt again"

	# SELinux with httpd_execmem off makes every LuaJIT trace crash the worker, so only such a host gets jit.off(), once, with its secret kept.
	s1="$(secret)"
	! grep -qx 'jit.off()' "$R/etc/nginx/lua/waf-local-overrides.lua" || fail "jit.off() installed without SELinux denying executable memory"
	SE_MODE=Enforcing SE_EXECMEM=off run "update-$platform.sh" || fail "update with httpd_execmem off exited non-zero: $(cat "$T/out.log")"
	[ "$(grep -cx 'jit.off()' "$R/etc/nginx/lua/waf-local-overrides.lua")" -eq 1 ] || fail "jit.off() not installed once while httpd_execmem is off"
	[ "$(secret)" = "$s1" ] || fail "turning the JIT off rotated the secret"
	SE_MODE=Enforcing SE_EXECMEM=off run "update-$platform.sh" || fail "rerun with httpd_execmem off exited non-zero: $(cat "$T/out.log")"
	[ "$(grep -cx 'jit.off()' "$R/etc/nginx/lua/waf-local-overrides.lua")" -eq 1 ] || fail "jit.off() added twice"
	SE_MODE=Enforcing SE_EXECMEM=on run "update-$platform.sh" || fail "update with httpd_execmem on exited non-zero: $(cat "$T/out.log")"
	! grep -qx 'jit.off()' "$R/etc/nginx/lua/waf-local-overrides.lua" || fail "jit.off() kept after httpd_execmem was turned on"

	# A command that fails without a die, here curl on a missing upstream file, still ends in an ERROR after the INFO line of its step.
	mv "$T/upstream.lua" "$T/upstream.lua.away"
	if run "update-$platform.sh"; then fail "update succeeded without the upstream file"; fi
	mv "$T/upstream.lua.away" "$T/upstream.lua"
	grep -A3 'INFO: Downloading upstream WAF' "$T/out.log" | grep -q 'ERROR: the step above failed with exit code' || fail "a failed curl did not end in an ERROR line: $(cat "$T/out.log")"
	[ "$(grep -c 'ERROR:' "$T/out.log")" -eq 1 ] || fail "one failure printed more than one ERROR line: $(cat "$T/out.log")"
	grep -q 'INFO: Starting WAF update' "$T/out.log" || fail "update did not report its start at INFO level"
done

# A hand-set secret from a manual setup carries over verbatim, sed metacharacters included.
manual='a/b&c\\d'
printf 'localized_global.secret = "%s"\n' "$manual" >"$R/etc/nginx/lua/waf-local-overrides.lua"
run "update-$platform.sh" || fail "update with a hand-set secret exited non-zero: $(cat "$T/out.log")"
[ "$(secret)" = "$manual" ] || fail "hand-set secret not kept: '$(secret)'"

# INFO and WARN go to stdout, and only ERROR goes to stderr.
streams="$(bash -c 'source "$1/lib/log.sh"; info i; warn w; error e' _ "$SCRIPTS" 2>/dev/null)"
if ! grep -q 'INFO: i' <<<"$streams" || ! grep -q 'WARN: w' <<<"$streams" || grep -q 'ERROR' <<<"$streams"; then
	fail "INFO and WARN must go to stdout and ERROR must not: $streams"
fi
streams="$(bash -c 'source "$1/lib/log.sh"; info i; warn w; error e' _ "$SCRIPTS" 2>&1 >/dev/null)"
[ "$streams" = "$(grep 'ERROR: e' <<<"$streams")" ] && [ -n "$streams" ] || fail "only ERROR may go to stderr: $streams"
# WARN is yellow on a terminal, here a pseudo-terminal from Python's pty, and plain in a pipe or with NO_COLOR.
yellow=$'\033[33m'
warn_on_tty() {
	# shellcheck disable=SC2016 # $1 expands in the inner bash, not here
	python3 -I -c 'import pty, sys; pty.spawn(sys.argv[1:])' bash -c 'source "$1/lib/log.sh"; warn w' _ "$SCRIPTS"
}
[[ "$(bash -c 'source "$1/lib/log.sh"; warn w' _ "$SCRIPTS")" != *"$yellow"* ]] || fail "WARN is colored outside a terminal"
[[ "$(warn_on_tty)" == *"$yellow"*"WARN: w"* ]] || fail "WARN is not yellow on a terminal: $(warn_on_tty | od -c | head -3)"
[[ "$(NO_COLOR=1 warn_on_tty)" != *"$yellow"* ]] || fail "WARN is colored despite NO_COLOR"

# deploy.sh ships the workspace scripts/, config/, and lua/ through a local ssh stub, replaces stale files, and installs.
platform=deploy
R="$T/root-deploy"
mkdir -p "$R/etc/nginx" "$R/opt/nginx-waf/config" "$T/repo"
echo 'ID=ubuntu' >"$R/etc/os-release"
printf 'events {}\nhttp {\n}\n' >"$R/etc/nginx/nginx.conf"
touch "$R/systemctl.log" "$R/opt/nginx-waf/config/stale"
tee "$T/bin/ssh" >/dev/null <<'EOF'
#!/bin/sh
for cmd; do :; done
exec sh -c "$cmd"
EOF
tee "$T/bin/sudo" >/dev/null <<'EOF'
#!/bin/sh
[ "$1" != -p ] || shift 2
exec "$@"
EOF
printf '#!/bin/sh\n' >"$T/bin/chown"
chmod +x "$T/bin/ssh" "$T/bin/sudo" "$T/bin/chown"
cp -r "$SCRIPTS" "$SCRIPTS/../config" "$SCRIPTS/../lua" "$T/repo/"
chmod g+w "$T/repo/scripts/update-deb.sh"
deploy() {
	PATH="$T/bin:$PATH" ROOT="$R" URL="file://$T/upstream.lua" BUILD_DIR="$T/build" bash "$T/repo/scripts/deploy.sh" host >"$T/out.log" 2>&1
}
deploy || fail "deploy exited non-zero: $(cat "$T/out.log")"
[ -z "$(find "$R/opt/nginx-waf" ! -type l -perm /022 -print -quit)" ] || fail "deploy left group- or world-writable files in /opt/nginx-waf"
# Each password prompt is announced, and every step reports at a level.
grep -q 'INFO: Connecting to host over ssh; type the ssh password' "$T/out.log" || fail "deploy did not announce the ssh password prompt: $(cat "$T/out.log")"
grep -q 'INFO: Running the installer as root on host; type the sudo password' "$T/out.log" || fail "deploy did not announce the sudo password prompt"
grep -q 'INFO: Running install-deb.sh' "$T/out.log" || fail "deploy did not name the script it runs on the server: $(cat "$T/out.log")"
grep -q 'INFO: Generating a per-server secret' "$T/out.log" || fail "install did not report the secret step"
grep -q 'INFO: Deploy to host finished' "$T/out.log" || fail "deploy did not report success"
! grep -vE '^\[[0-9]{2}:[0-9]{2}:[0-9]{2}\] (INFO|WARN|ERROR): ' "$T/out.log" | grep -q . || fail "deploy printed a line without a level: $(grep -vE '^\[[0-9:]{8}\] (INFO|WARN|ERROR): ' "$T/out.log")"
[ ! -e "$R/opt/nginx-waf/config/stale" ] || fail "deploy kept a file deleted from the repo"
cmp -s "$T/repo/config/nginx-waf.conf" "$R/opt/nginx-waf/config/nginx-waf.conf" || fail "deploy did not ship config/"
[[ "$(secret)" =~ ^[0-9a-f]{64}$ ]] || fail "deploy did not run the installer"
echo "localized_global.secret = 'unreadable'" >"$R/etc/nginx/lua/waf-local-overrides.lua"
if deploy; then fail "deploy rotated a secret it could not read"; fi
grep -q 'ERROR: WAF is not installed yet' "$T/out.log" || fail "deploy did not report the refused update as ERROR: $(cat "$T/out.log")"
grep -q 'ERROR: the step above failed' "$T/out.log" || fail "deploy did not report its failed step: $(cat "$T/out.log")"
! grep -q 'Deploy to host finished' "$T/out.log" || fail "deploy reported success after a failure"
grep -q "'unreadable'" "$R/etc/nginx/lua/waf-local-overrides.lua" || fail "deploy overwrote an unreadable secret"

echo "PASS"
