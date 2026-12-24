#!/usr/bin/env bash
# Before/after of the shipped code: real pnpm 10.33.0 on Node 22.24.0 through
# this checkout's iron-proxy (head) and the same source with the hold unwired
# (base). One fresh proxy and store per run; the idle and the CPU-starved
# series run side by side on separate cores.
set -u
export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
W=$(mktemp -d)
PIDS="$W/pids"; : > "$PIDS"
cleanup() { while read -r p; do kill "$p" 2>/dev/null; done < "$PIDS"; rm -rf "$W"; }
trap cleanup EXIT
echo "cores $(nproc)"; uptime; go version || exit 1

NODE_VER=22.24.0
cp -r . "$W/base-src"
sed -i 's/p\.holdNodeHello(target, hello)/_ = hello/' "$W/base-src/internal/proxy/tunnel.go"
grep -q 'p\.holdNodeHello(' "$W/base-src/internal/proxy/tunnel.go" && { echo "base still holds"; exit 1; }
(go build -o "$W/proxy-head" ./cmd/iron-proxy && cd "$W/base-src" && go build -o "$W/proxy-base" ./cmd/iron-proxy || touch "$W/failed") &
(curl -fsSL "https://nodejs.org/dist/v$NODE_VER/node-v$NODE_VER-linux-x64.tar.xz" | tar -C "$W" -xJ || touch "$W/failed") &
(mkdir -p "$W/pnpm" && curl -fsSL https://registry.npmjs.org/pnpm/-/pnpm-10.33.0.tgz | tar -C "$W/pnpm" -xz || touch "$W/failed") &
(git clone -q https://github.com/computesdk/benchmarks "$W/b" && git -C "$W/b" checkout -q 10d8f60f19ef29c70de9374860d10e9e4ad9824f || touch "$W/failed") &
wait
[ -e "$W/failed" ] && { echo "setup failed"; exit 1; }
export PATH="$W/node-v$NODE_VER-linux-x64/bin:$PATH"
node --version
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=ab-ca \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "$W/ca.key" -out "$W/ca.crt" 2>/dev/null || exit 1
: > "$W/user.npmrc"; : > "$W/global.npmrc"

one() { # one <condition> <round> <base|head> <port base> <cpus>
  local id="$1-$2-$3" b=$4 log dir rc t0 t1 pid p
  log="$W/$id.proxy"; dir="$W/src-$id"; p="http://127.0.0.1:$((b + 2))"
  printf '%s\n' 'dns:' '  enabled: false' 'proxy:' \
    "  http_listen: \"127.0.0.1:$b\"" "  https_listen: \"127.0.0.1:$((b + 1))\"" "  tunnel_listen: \"127.0.0.1:$((b + 2))\"" \
    '  upstream_deny_cidrs: []' 'tls:' '  mode: "mitm"' "  ca_cert: \"$W/ca.crt\"" "  ca_key: \"$W/ca.key\"" \
    'metrics:' "  listen: \"127.0.0.1:$((b + 3))\"" 'log:' '  level: "info"' 'transforms:' '  - name: allowlist' \
    '    config:' '      domains:' '        - "registry.npmjs.org"' > "$W/$id.yaml"
  "$W/proxy-$3" -config "$W/$id.yaml" > "$log" 2>&1 &
  pid=$!; echo "$pid" >> "$PIDS"
  for _ in $(seq 50); do curl -s --noproxy '*' -o /dev/null "http://127.0.0.1:$((b + 3))/" && break; sleep 0.1; done
  cp -r "$W/b" "$dir"
  t0=$(date +%s%N)
  (cd "$dir" && env HTTPS_PROXY="$p" HTTP_PROXY="$p" https_proxy="$p" http_proxy="$p" NO_PROXY= no_proxy= \
    NODE_EXTRA_CA_CERTS="$W/ca.crt" npm_config_cafile="$W/ca.crt" npm_config_registry=https://registry.npmjs.org/ \
    npm_config_userconfig="$W/user.npmrc" npm_config_globalconfig="$W/global.npmrc" \
    npm_config_fetch_retry_mintimeout=1000 npm_config_fetch_retry_maxtimeout=10000 npm_config_fetch_retries=3 \
    timeout 150 taskset -c "$5" node "$W/pnpm/package/bin/pnpm.cjs" install --frozen-lockfile \
    --ignore-scripts --store-dir "$W/store-$id" --reporter=append-only > "$W/$id.out" 2>&1)
  rc=$?; t1=$(date +%s%N)
  kill "$pid" 2>/dev/null
  printf 'ROW\t%s\t%s\t%s\texit=%s\twall_ms=%s\tconnects=%s\tresets=%s\tother_ends=%s\n' "$1" "$2" "$3" "$rc" \
    "$(((t1 - t0) / 1000000))" "$(grep -c '"method":"CONNECT"' "$log")" \
    "$(grep 'tunnel ended before a request' "$log" | grep -c 'connection reset by peer')" \
    "$(grep 'tunnel ended before a request' "$log" | grep -vc 'connection reset by peer')"
  [ "$rc" = 0 ] || grep -m2 -E 'reason:|ERR_|ERROR' "$W/$id.out" | cut -c1-300
  rm -rf "$dir" "$W/store-$id"
  return "$rc"
}

series() { # series <condition> <port base> <cpus> <arm order...>
  local c=$1 n=$2 cpus=$3 i=0 arm; shift 3
  for arm in "$@"; do one "$c" "$((i / 2 + 1))" "$arm" "$n" "$cpus"; i=$((i + 1)); n=$((n + 10)); done
}

last=$(($(nproc) - 1))
[ "$last" -ge 3 ] || { echo "needs 4 cores"; exit 1; }
one pilot 0 head 20000 "0-$last" || { echo "pilot install failed"; head -20 "$W/pilot-0-head.out" | cut -c1-300; exit 1; }
for _ in 1 2 3; do taskset -c 0 sh -c 'while :; do :; done' & echo $! >> "$PIDS"; done
series starved 21000 0 base head head base > "$W/starved.txt" 2>&1 & s=$!
series idle 24000 "2-$last" base head head base base head head base
wait "$s"; cat "$W/starved.txt"
uptime
exit 0
