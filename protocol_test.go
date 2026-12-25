package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostCallbackIDContext(t *testing.T) {
	if got := hostCallbackIDFromContext(nil); got != "" {
		t.Fatalf("nil context id = %q", got)
	}
	if got := hostCallbackIDFromContext(withHostCallbackID(nil, " ")); got != "" {
		t.Fatalf("blank id should be ignored, got %q", got)
	}
	if got := hostCallbackIDFromContext(withHostCallbackID(context.Background(), "cb-1")); got != "cb-1" {
		t.Fatalf("id = %q, want cb-1", got)
	}
}

func TestPluginLogFallsBackWithoutHost(t *testing.T) {
	pseudonymizerABIState.Lock()
	previous := pseudonymizerABIState.host
	pseudonymizerABIState.host = nil
	pseudonymizerABIState.Unlock()
	t.Cleanup(func() {
		pseudonymizerABIState.Lock()
		pseudonymizerABIState.host = previous
		pseudonymizerABIState.Unlock()
	})
	if hostLog("", logLevelInfo, "message", nil) {
		t.Fatal("hostLog must report failure without an attached host")
	}
	pluginLog(nil, logLevelInfo, "fallback", map[string]any{"k": "v"})
}

func TestNewFilterErrorNamesRulesSource(t *testing.T) {
	invalid := []byte("[[rules]\n")
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules", "gitleaks.toml"), invalid, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "custom.toml"), invalid, 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		cfg  pseudonymizerConfig
		want string
	}{
		{"sidecar", pseudonymizerConfig{}, "sidecar rules file"},
		{"configured", pseudonymizerConfig{GitleaksTOML: "custom.toml"}, "gitleaks_toml"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newFilter(dir, tc.cfg)
			if err == nil {
				t.Fatal("expected invalid rules to fail")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q should mention %q", err, tc.want)
			}
			if tc.name == "sidecar" && strings.Contains(err.Error(), "gitleaks_toml") {
				t.Fatalf("sidecar error must not blame gitleaks_toml: %q", err)
			}
		})
	}
}

func registerRequest(t *testing.T, dir, configYAML string) []byte {
	t.Helper()
	raw, err := json.Marshal(abiLifecycleRequest{ConfigYAML: []byte(configYAML), PluginDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func decodeRegistration(t *testing.T, raw []byte) abiRegistration {
	t.Helper()
	var envelope abiEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK {
		t.Fatalf("expected ok envelope, got %s", raw)
	}
	var registration abiRegistration
	if err := json.Unmarshal(envelope.Result, &registration); err != nil {
		t.Fatal(err)
	}
	return registration
}
