package proxy

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The image build's `go test` has none of these clients, so this runs only
// with -clients; there a missing client fails the test, never skips it.
var refusalClients = flag.Bool("clients", false, "read a refused https request through real curl, git, pip and npm")

// runClient runs one client through the proxy with a clean home and returns
// everything it printed.
func runClient(t *testing.T, name string, args ...string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	require.NoError(t, err, "%s is needed with -clients", name)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	home := t.TempDir()
	cmd.Env = append(os.Environ(),
		"HOME="+home,
		"NO_PROXY=", "no_proxy=",
		"GIT_TERMINAL_PROMPT=0",
		"PIP_NO_INPUT=1", "PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_CONFIG_FILE=/dev/null",
		"npm_config_cache="+home+"/npm-cache", "npm_config_userconfig="+home+"/npmrc",
		"npm_config_update_notifier=false", "npm_config_fetch_retries=0",
	)
	out, _ := cmd.CombinedOutput()
	require.NoError(t, ctx.Err(), "%s did not finish: %s", name, out)
	t.Logf("%s %s:\n%s", name, strings.Join(args, " "), out)
	return string(out)
}

// What each client shows of an https request the allowlist refuses at CONNECT.
func TestRefusalThroughClients(t *testing.T) {
	if !*refusalClients {
		t.Skip("needs -clients")
	}
	proxy := "http://" + startAllowlistProxy(t)

	t.Run("curl", func(t *testing.T) {
		out := runClient(t, "curl", "-sS", "-x", proxy, "https://denied-curl.test/")
		require.Contains(t, out, "CONNECT tunnel failed, response 403")
		out = runClient(t, "curl", "-sSv", "-x", proxy, "https://denied-curl-v.test/")
		require.Contains(t, out, "< HTTP/1.1 403 "+refusalSentence("denied-curl-v.test"))
		require.Contains(t, out, "< X-Egress-Reject-Reason: EGRESS_DOMAIN_NOT_ALLOWED")
	})

	t.Run("git", func(t *testing.T) {
		out := runClient(t, "git", "-c", "http.proxy="+proxy, "ls-remote", "https://denied-git.test/repo.git")
		require.Contains(t, out, "CONNECT tunnel failed, response 403")
	})

	// pip names a failed fetch only in its retry warning, which it prints by
	// default (five retries); with no retry it says only that nothing matched.
	t.Run("pip", func(t *testing.T) {
		out := runClient(t, "python3", "-m", "pip", "download", "--no-deps", "--retries", "1", "--timeout", "10",
			"--proxy", proxy, "--index-url", "https://denied-pip.test/simple/", "--dest", t.TempDir(), "example-package")
		require.Contains(t, out, "Tunnel connection failed: 403 "+refusalSentence("denied-pip.test"))
	})

	t.Run("npm", func(t *testing.T) {
		out := runClient(t, "npm", "view", "example-package", "--registry=https://denied-npm.test/",
			"--proxy="+proxy, "--https-proxy="+proxy)
		require.Contains(t, out, "403")
		require.Contains(t, out, refusalSentence("denied-npm.test"))
	})
}
