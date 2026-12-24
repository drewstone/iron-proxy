#!/usr/bin/env bash
# One-minute check of the sweep's harness: prints the client error in full,
# the proxy's record of the same tunnels, and the names (never the values) of
# the npm, Node and TLS variables the environment carries.
set -u
export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
W=$(mktemp -d)
PROXY_PID=
cleanup() { [ -n "$PROXY_PID" ] && kill "$PROXY_PID" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT
echo "ENV NAMES $(env | grep -iE '^[^=]*(npm|node|ssl|cert|proxy|ca_)[^=]*=' | cut -d= -f1 | sort | tr '\n' ' ')"
ls -la /etc/npmrc /usr/etc/npmrc "$HOME/.npmrc" /run/tangle-npmrc 2>/dev/null
V=22.24.0
(go build -o "$W/iron-proxy" ./cmd/iron-proxy || touch "$W/failed") &
(curl -fsSL "https://nodejs.org/dist/v$V/node-v$V-linux-x64.tar.xz" | tar -C "$W" -xJ || touch "$W/failed") &
(mkdir -p "$W/pnpm" && curl -fsSL https://registry.npmjs.org/pnpm/-/pnpm-10.33.0.tgz | tar -C "$W/pnpm" -xz || touch "$W/failed") &
(git clone -q https://github.com/computesdk/benchmarks "$W/b" && git -C "$W/b" checkout -q 10d8f60f19ef29c70de9374860d10e9e4ad9824f || touch "$W/failed") &
wait
[ -e "$W/failed" ] && { echo "setup failed"; exit 1; }
export PATH="$W/node-v$V-linux-x64/bin:$PATH"
openssl version
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=sweep-ca \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "$W/ca.key" -out "$W/ca.crt" 2>/dev/null || exit 1
openssl x509 -in "$W/ca.crt" -noout -ext basicConstraints,keyUsage,subjectKeyIdentifier 2>&1
echo "project npmrc:"; grep -vi token "$W/b/.npmrc" 2>/dev/null
printf '%s\n' 'dns:' '  enabled: false' 'proxy:' \
  '  http_listen: "127.0.0.1:27000"' '  https_listen: "127.0.0.1:27001"' '  tunnel_listen: "127.0.0.1:27002"' \
  '  upstream_deny_cidrs: []' 'tls:' '  mode: "mitm"' "  ca_cert: \"$W/ca.crt\"" "  ca_key: \"$W/ca.key\"" \
  'metrics:' '  listen: "127.0.0.1:27003"' 'log:' '  level: "info"' 'transforms:' '  - name: allowlist' '    config:' \
  '      domains:' '        - "registry.npmjs.org"' '        - "github.com"' > "$W/cfg.yaml"
HELLO_HOLD_MS=${HOLD:-80} "$W/iron-proxy" -config "$W/cfg.yaml" > "$W/proxy.log" 2>&1 &
PROXY_PID=$!
sleep 1.5
P=http://127.0.0.1:27002
: > "$W/user.npmrc"; : > "$W/global.npmrc"
base=(env HTTPS_PROXY=$P HTTP_PROXY=$P https_proxy=$P http_proxy=$P NO_PROXY= no_proxy= NODE_EXTRA_CA_CERTS="$W/ca.crt")
show() { echo "--- proxy since $1"; tail -n +"$(($1 + 1))" "$W/proxy.log" | grep -v '"client hello"' | cut -c1-520 | head -4; }

n=$(wc -l < "$W/proxy.log")
mkdir -p "$W/h" && (cd "$W/h" && npm init -y > /dev/null && npm install --silent https-proxy-agent@7 2>&1 | tail -3)
echo "=== https-proxy-agent"
(cd "$W/h" && "${base[@]}" timeout 20 node -e "
const{HttpsProxyAgent}=require('https-proxy-agent');
require('https').get('https://registry.npmjs.org/is-odd',{agent:new HttpsProxyAgent(process.env.HTTPS_PROXY)},r=>{console.log('status',r.statusCode);r.resume()})
.on('error',e=>{console.log('error',e.code,e.message);process.exitCode=1})" 2>&1 | head -12)
show "$n"

try() { # try <name> <extra env...>: a 25 s pnpm install, first errors in full
  local name=$1; shift
  local n; n=$(wc -l < "$W/proxy.log")
  rm -rf "$W/src"; cp -r "$W/b" "$W/src"
  (cd "$W/src" && "${base[@]}" "$@" timeout 25 node "$W/pnpm/package/bin/pnpm.cjs" install --frozen-lockfile --ignore-scripts \
    --store-dir "$W/store-$name" --reporter=append-only > "$W/$name.out" 2>&1)
  echo "=== pnpm $name rc=$? lines=$(wc -l < "$W/$name.out")"
  head -14 "$W/$name.out" | cut -c1-260; echo "..."; tail -3 "$W/$name.out" | cut -c1-260
  show "$n"
}
try sweep-env SSL_CERT_FILE="$W/ca.crt" npm_config_registry=https://registry.npmjs.org/ npm_config_userconfig=/dev/null npm_config_globalconfig=/dev/null
try own-npmrc SSL_CERT_FILE="$W/ca.crt" npm_config_registry=https://registry.npmjs.org/ npm_config_userconfig="$W/user.npmrc" npm_config_globalconfig="$W/global.npmrc"
printf 'cafile=%s\n' "$W/ca.crt" > "$W/user.npmrc"
try cafile npm_config_registry=https://registry.npmjs.org/ npm_config_userconfig="$W/user.npmrc" npm_config_globalconfig="$W/global.npmrc"
exit 0
