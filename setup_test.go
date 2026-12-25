package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/internal/fixtures"
	"github.com/ToS0/cpa-plugin-pseudonymizer/pseudo"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

// buildInstalled builds the plugin as the host does after an installation from
// the store: no configuration beyond raw, dir as the plugin directory.
func buildInstalled(t *testing.T, raw, dir string) *pseudonymizerPlugin {
	t.Helper()
	plugin, err := buildPlugin([]byte(raw), dir, nil)
	if err != nil {
		t.Fatalf("buildPlugin: %v", err)
	}
	return plugin.Capabilities.RequestInterceptor.(*pseudonymizerPlugin)
}

// An installation from the store brings the library and nothing else. The
// plugin creates its secret, works, and finds the same secret at the next
// start, so the pseudonyms stay.
func TestInstall_CreatesTheSecretOnceAndWorks(t *testing.T) {
	dir := t.TempDir()
	body, _ := fixtureBody(t, fixtures.SessionA)

	first := buildInstalled(t, "", dir)
	if first.blocked != nil {
		t.Fatalf("blocked after a plain installation: %v", first.blocked)
	}
	path := filepath.Join(dir, pseudo.DefaultSecretFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no secret was created: %v", err)
	}
	one := beforeAuth(t, first, "req-1", body)
	if one.Terminate || len(one.Body) == 0 {
		t.Fatalf("terminate=%v, %d bytes, want a rewritten body", one.Terminate, len(one.Body))
	}

	second := buildInstalled(t, "", dir)
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(before) {
		t.Fatalf("the second start changed the secret (err=%v)", err)
	}
	if two := beforeAuth(t, second, "req-1", body); string(two.Body) != string(one.Body) {
		t.Fatal("the pseudonyms changed with the restart")
	}
}

// Under a configured path a missing file is an error, not an installation.
func TestInstall_ConfiguredSecretIsNotCreated(t *testing.T) {
	dir := t.TempDir()
	plugin, err := buildPlugin([]byte("salt_secret_path: other.secret\n"), dir, nil)
	assertBlocked(t, plugin, err, "other.secret")
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files were created: %v", entries)
	}
}

func TestInstall_UnwritableDirectoryBlocks(t *testing.T) {
	plugin, err := buildPlugin(nil, filepath.Join(t.TempDir(), "gone"), nil)
	assertBlocked(t, plugin, err, "salt_secret_path")
}

// The host loads a copy of the library; the files belong next to the original.
func TestInstalledDir(t *testing.T) {
	plugins := filepath.Join(t.TempDir(), "plugins", "linux", "amd64")
	for library, want := range map[string]string{
		filepath.Join(plugins, "pseudonymizer.so"):                               plugins,
		filepath.Join(plugins, ".shadow", "cliproxy-plugin-pseudonymizer-ab.so"): plugins,
	} {
		if got := installedDir(library); got != want {
			t.Errorf("installedDir(%s) = %s, want %s", library, got, want)
		}
	}
	if temporaryPluginDir(plugins) {
		t.Error("the plugin directory counts as temporary")
	}
	if !temporaryPluginDir(filepath.Join(os.TempDir(), hostTempCacheDir, "cache", "0123")) {
		t.Error("the host's cache does not count as temporary")
	}
}

// From the temporary cache nothing is created and nothing is guessed.
func TestInstall_TemporaryCacheBlocks(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir := filepath.Join(os.TempDir(), hostTempCacheDir, "cache", "0123")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	plugin, err := buildPlugin(nil, dir, nil)
	assertBlocked(t, plugin, err, "temporary cache")
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files were created: %v", entries)
	}
}

// Only Anthropic Messages is restored on the way back, so a request in any
// other format is refused in both hooks, unless the user lets it through.
func TestUnsupportedFormat(t *testing.T) {
	body := []byte(`{"model":"gpt-6","input":"mail to sophie@example.org"}`)
	hooks := func(p *pseudonymizerPlugin) map[string]func(context.Context, pluginapi.RequestInterceptRequest) (pluginapi.RequestInterceptResponse, error) {
		return map[string]func(context.Context, pluginapi.RequestInterceptRequest) (pluginapi.RequestInterceptResponse, error){
			"before": p.InterceptRequestBeforeAuth, "after": p.InterceptRequestAfterAuth,
		}
	}
	for _, tc := range []struct {
		name     string
		override map[string]any
		format   string
		refused  bool
	}{
		{"openai-response", nil, "openai-response", true},
		{"gemini", nil, "gemini", true},
		{"no format", nil, "", true},
		{"skipped", map[string]any{"skip_formats": []any{"openai-response"}}, "openai-response", false},
		{"passthrough", map[string]any{"on_error": string(OnErrorPassthrough)}, "openai-response", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, hook := range hooks(newPseudoPlugin(t, tc.override)) {
				resp, err := hook(context.Background(), pluginapi.RequestInterceptRequest{RequestID: "req-1", SourceFormat: tc.format, Model: "gpt-6", Body: body})
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if resp.Body != nil {
					t.Fatalf("%s: the body was rewritten", name)
				}
				if resp.Terminate != tc.refused {
					t.Fatalf("%s: terminate = %v, want %v", name, resp.Terminate, tc.refused)
				}
				if tc.refused && (resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(resp.ResponseBody), "skip_formats")) {
					t.Fatalf("%s: status %d, body %s", name, resp.StatusCode, resp.ResponseBody)
				}
			}
		})
	}
}

// The gitleaks rules of the library once panicked on a keyword that overlaps
// its candidate; the request goes through unchanged.
func TestKeywordOverlappingCandidateDoesNotPanic(t *testing.T) {
	text := strings.Repeat(".", 26) + "api key" + strings.Repeat("A", 20)
	body, err := json.Marshal(map[string]any{
		"model":    "claude-fable-5-1",
		"messages": []any{map[string]any{"role": "user", "content": text}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp := beforeAuth(t, newPseudoPlugin(t, nil), "req-1", body); resp.Terminate || resp.Body != nil {
		t.Fatalf("terminate=%v body=%s, want the request unchanged", resp.Terminate, resp.Body)
	}
}

// A registration never fails: without a working instance an invalid
// configuration blocks, with one the instance stays. The client is not told
// the value the YAML decoder quotes.
func TestRegister_InvalidConfiguration(t *testing.T) {
	saveABIState(t)
	pseudonymizerABIState.Lock()
	pseudonymizerABIState.plugin = nil
	pseudonymizerABIState.Unlock()
	current := func() *pseudonymizerPlugin {
		pseudonymizerABIState.RLock()
		defer pseudonymizerABIState.RUnlock()
		return pseudonymizerABIState.plugin
	}
	dir := t.TempDir()
	ctx := context.Background()
	register := func(config string) abiRegistration {
		t.Helper()
		raw, err := handlePseudonymizerRegister(ctx, registerRequest(t, dir, config))
		if err != nil {
			t.Fatalf("the registration failed, the host would run without the filter: %v", err)
		}
		return decodeRegistration(t, raw)
	}

	if reg := register("address_tags: Ingrid"); !reg.Capabilities.RequestInterceptor || reg.Capabilities.ResponseInterceptor {
		t.Fatalf("capabilities %+v, want the request interceptor alone", reg.Capabilities)
	}
	resp, err := current().InterceptRequestBeforeAuth(ctx, pluginapi.RequestInterceptRequest{SourceFormat: "claude", Body: []byte(`{}`)})
	if err != nil || !resp.Terminate {
		t.Fatalf("err=%v terminate=%v, want a blocked request", err, resp.Terminate)
	}
	if strings.Contains(string(resp.ResponseBody), "Ingrid") {
		t.Fatalf("the client message quotes the configuration: %s", resp.ResponseBody)
	}

	if reg := register(""); !reg.Capabilities.ResponseInterceptor {
		t.Fatalf("capabilities %+v after the fix, want the return path", reg.Capabilities)
	}
	valid := current()
	if reg := register("on_error: ignore"); !reg.Capabilities.ResponseInterceptor || current() != valid {
		t.Fatal("an invalid configuration replaced the working instance")
	}
	register("on_error: passthrough")
	if current() == valid {
		t.Fatal("a valid configuration did not replace the instance")
	}
}
