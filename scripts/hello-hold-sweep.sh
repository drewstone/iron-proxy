#!/usr/bin/env bash
# Experiment: how many CONNECT tunnels Node 22.24.0 resets (nodejs/node#68144)
# when the proxy waits HELLO_HOLD_MS before it answers a ClientHello.
# Real pnpm, real iron-proxy, one fresh proxy and store per run. The idle and
# the CPU-starved series run side by side on separate cores.
set -u
export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
W=$(mktemp -d)
PIDS="$W/pids"; : > "$PIDS"
cleanup() { while read -r p; do kill "$p" 2>/dev/null; done < "$PIDS"; rm -rf "$W"; }
trap cleanup EXIT
echo "cores $(nproc)"; uptime
go version || exit 1

NODE_VER=22.24.0
(go build -o "$W/iron-proxy" ./cmd/iron-proxy || touch "$W/failed") &
(curl -fsSL "https://nodejs.org/dist/v$NODE_VER/node-v$NODE_VER-linux-x64.tar.xz" | tar -C "$W" -xJ || touch "$W/failed") &
(mkdir -p "$W/pnpm" && curl -fsSL https://registry.npmjs.org/pnpm/-/pnpm-10.33.0.tgz | tar -C "$W/pnpm" -xz || touch "$W/failed") &
(git clone -q https://github.com/computesdk/benchmarks "$W/b" && git -C "$W/b" checkout -q 10d8f60f19ef29c70de9374860d10e9e4ad9824f || touch "$W/failed") &
wait
[ -e "$W/failed" ] && { echo "setup failed"; ls "$W"; exit 1; }
export PATH="$W/node-v$NODE_VER-linux-x64/bin:$PATH"
node --version

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=sweep-ca \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "$W/ca.key" -out "$W/ca.crt" 2>/dev/null || exit 1

: > "$W/user.npmrc"; : > "$W/global.npmrc"

# start_proxy <port base> <hold ms> <log>: the proxy keeps this shell's own
# HTTPS_PROXY, so inside a box its upstream reads go through the box's proxy.
start_proxy() {
  local b=$1 cfg="$W/cfg-$1.yaml"
  printf '%s\n' 'dns:' '  enabled: false' 'proxy:' \
    "  http_listen: \"127.0.0.1:$b\"" "  https_listen: \"127.0.0.1:$((b + 1))\"" "  tunnel_listen: \"127.0.0.1:$((b + 2))\"" \
    '  upstream_deny_cidrs: []' \
    'tls:' '  mode: "mitm"' "  ca_cert: \"$W/ca.crt\"" "  ca_key: \"$W/ca.key\"" \
    'metrics:' "  listen: \"127.0.0.1:$((b + 3))\"" 'log:' '  level: "info"' \
    'transforms:' '  - name: allowlist' '    config:' '      domains:' '        - "registry.npmjs.org"' \
    '        - "github.com"' '        - "codeload.github.com"' '        - "objects.githubusercontent.com"' > "$cfg"
  HELLO_HOLD_MS=$2 "$W/iron-proxy" -config "$cfg" > "$3" 2>&1 &
  LAST=$!; echo "$LAST" >> "$PIDS"
  for _ in $(seq 50); do curl -s --noproxy '*' -o /dev/null "http://127.0.0.1:$((b + 3))/" && return 0; sleep 0.1; done
  echo "proxy did not start"; tail -5 "$3"; return 1
}

via() { # via <port base> <command...>: a client that knows only this proxy
  local p="http://127.0.0.1:$(($1 + 2))"; shift
  env HTTPS_PROXY="$p" HTTP_PROXY="$p" https_proxy="$p" http_proxy="$p" NO_PROXY= no_proxy= \
    NODE_EXTRA_CA_CERTS="$W/ca.crt" SSL_CERT_FILE="$W/ca.crt" CURL_CA_BUNDLE="$W/ca.crt" GIT_SSL_CAINFO="$W/ca.crt" \
    npm_config_registry=https://registry.npmjs.org/ npm_config_userconfig="$W/user.npmrc" npm_config_globalconfig="$W/global.npmrc" \
    npm_config_cafile="$W/ca.crt" \
    npm_config_fetch_retry_mintimeout=1000 npm_config_fetch_retry_maxtimeout=10000 npm_config_fetch_retries=3 "$@"
}

one() { # one <condition> <round> <hold> <port base> <cpus>
  local id="$1-$2-$3" log dir rc t0 t1
  log="$W/$id.proxy"; dir="$W/src-$id"
  start_proxy "$4" "$3" "$log" || return 1
  local pid=$LAST
  cp -r "$W/b" "$dir"
  t0=$(date +%s%N)
  (cd "$dir" && via "$4" timeout 120 taskset -c "$5" node "$W/pnpm/package/bin/pnpm.cjs" install --frozen-lockfile \
    --ignore-scripts --store-dir "$W/store-$id" --reporter=append-only > "$W/$id.out" 2>&1)
  rc=$?; t1=$(date +%s%N)
  kill "$pid" 2>/dev/null
  printf 'ROW\t%s\t%s\t%s\texit=%s\twall_ms=%s\tconnects=%s\tresets=%s\tother_ends=%s\tretries=%s\n' "$1" "$2" "$3" "$rc" \
    "$(((t1 - t0) / 1000000))" "$(grep -c '"client hello"' "$log")" \
    "$(grep 'tunnel ended before a request' "$log" | grep -c 'connection reset by peer')" \
    "$(grep 'tunnel ended before a request' "$log" | grep -vc 'connection reset by peer')" \
    "$(grep -cE 'Will retry|ECONNRESET|socket hang up' "$W/$id.out")"
  grep 'tunnel ended before a request' "$log" | grep -o '"duration_ms":[0-9]*' | cut -d: -f2 | sort -n | uniq -c |
    awk -v id="$id" 'BEGIN{printf "AGES %s", id} {printf " %sms:%s", $2, $1} END{print ""}'
  [ "$rc" = 0 ] || grep -m2 -E 'reason:|ERR_|ERROR' "$W/$id.out" | cut -c1-300
  rm -rf "$dir" "$W/store-$id"
  return "$rc"
}

# lone <hold> <port base> <cpus>: 60 requests one after another, each on its
# own tunnel, through https-proxy-agent; counts the failures by message.
lone() {
  start_proxy "$2" "$1" "$W/lone-$1-$2.proxy" || return 1
  local pid=$LAST
  (cd "$W/h" && via "$2" timeout 60 taskset -c "$3" node -e "
const { HttpsProxyAgent } = require('https-proxy-agent');
const https = require('https');
const seen = {}; let ms = 0, ok = 0;
const one = () => new Promise((done) => {
  const t = performance.now();
  const end = (k) => { seen[k] = (seen[k] || 0) + 1; if (k === 'ok') { ms += performance.now() - t; ok++; } done(); };
  https.get('https://registry.npmjs.org/is-odd', { agent: new HttpsProxyAgent(process.env.HTTPS_PROXY) },
    (r) => { r.resume(); r.on('end', () => end('ok')); }).on('error', (e) => end(e.code + ' ' + e.message));
});
(async () => { for (let i = 0; i < 60; i++) await one();
  console.log('LONE hold=$1 cpus=$3', JSON.stringify(seen), 'mean_ok_ms', (ms / ok).toFixed(1)); })();" 2>&1 | tail -3)
  kill "$pid" 2>/dev/null
}

series() { # series <condition> <port base> <cpus>
  local h n=$2
  for h in 0 20 40 80; do one "$1" 1 "$h" "$n" "$3"; n=$((n + 10)); done
  for h in 80 40 20 0; do one "$1" 2 "$h" "$n" "$3"; n=$((n + 10)); done
}

hellos() { # what each client's ClientHello looks like at the proxy
  start_proxy 27000 0 "$W/hello.proxy" || return 1
  mkdir -p "$W/h" && (cd "$W/h" && npm init -y > /dev/null && npm install --silent undici@7 https-proxy-agent@7 > /dev/null 2>&1)
  local u=https://registry.npmjs.org/-/ping
  hello() { # hello <name> <command...>
    local n=$1 before; shift
    before=$(wc -l < "$W/hello.proxy")
    (cd "$W/h" && via 27000 timeout 30 "$@") > "$W/h/out" 2>&1; local rc=$?
    echo "HELLO $n rc=$rc $(tail -n +$((before + 1)) "$W/hello.proxy" | grep -m1 '"client hello"' | sed -E 's/"time":"[^"]*",//')"
  }
  hello pnpm node "$W/pnpm/package/bin/pnpm.cjs" view is-odd version
  hello npm npm view is-odd version
  hello https-proxy-agent node -e "const{HttpsProxyAgent}=require('https-proxy-agent');require('https').get('$u',{agent:new HttpsProxyAgent(process.env.HTTPS_PROXY)},r=>r.resume())"
  hello undici-ProxyAgent node -e "const{request,ProxyAgent}=require('undici');request('$u',{dispatcher:new ProxyAgent(process.env.HTTPS_PROXY)}).then(r=>r.body.dump())"
  hello env-proxy-fetch env NODE_USE_ENV_PROXY=1 node -e "fetch('$u').then(r=>r.text())"
  hello env-proxy-https env NODE_USE_ENV_PROXY=1 node -e "require('https').get('$u',r=>r.resume())"
  hello curl curl -sS "$u"
  hello git git ls-remote https://github.com/computesdk/benchmarks HEAD
  command -v python3 > /dev/null && hello python python3 -c "import urllib.request as r;r.urlopen('$u').read()"
  command -v bun > /dev/null && hello bun bun -e "await fetch('$u')"
}

hellos | cut -c1-200
last=$(($(nproc) - 1))
n=28000
for h in 0 5 10 20 40 80; do lone "$h" "$n" "0-$last"; n=$((n + 10)); done
# The harness must be able to install at all before its counts mean anything.
one pilot 0 80 20000 "0-$last" || { echo "pilot install failed"; head -20 "$W/pilot-0-80.out" | cut -c1-300; exit 1; }
if [ "$last" -ge 3 ]; then
  for _ in 1 2 3; do taskset -c 0 sh -c 'while :; do :; done' & echo $! >> "$PIDS"; done
  series starved 21000 0 > "$W/starved.txt" 2>&1 & s=$!
  series idle 24000 "2-$last"
  wait "$s"; cat "$W/starved.txt"
else
  series idle 24000 "0-$last"
fi
uptime
exit 0
