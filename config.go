package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"privacyfilter/filter"

	"gopkg.in/yaml.v3"
)

const pseudonymizerProvider = "pseudonymizer"
const pluginName = "pseudonymizer"

// OnError selects the forward-path behaviour when the plugin cannot filter a
// request: detection or JSON parsing fails, the host hands over a request hook
// payload the plugin cannot decode, or the plugin is shutting down.
// OnErrorBlock, the default, terminates the request via Terminate;
// OnErrorPassthrough forwards the body unfiltered. The return path always
// passes through on error, regardless of this setting.
type OnError string

const (
	OnErrorBlock       OnError = "block"
	OnErrorPassthrough OnError = "passthrough"
)

// TermEntry is one entry of the terms[] configuration list: a literal or a
// regular expression, together with the kind its hits are rendered as.
//
// TermEntry mirrors detect.Term field for field, but config.go must not
// import package detect, so Kind stays a plain string here instead of
// detect.Kind. The integrator that wires this plugin to the detect package
// converts each TermEntry into a detect.Term when building the detector
// (Kind string into detect.Kind); detect.NewTerms itself rejects an unknown
// kind, an empty term, or a term with both Value and Regex set, so this
// package only rejects a term with neither or both, see validate.
type TermEntry struct {
	// Value is a literal to look for. Exactly one of Value and Regex is set.
	Value string `yaml:"value"`
	// Regex is a Go regular expression (RE2 syntax). Exactly one of Value and
	// Regex is set.
	Regex string `yaml:"regex"`
	// Kind names the kind assigned to every hit of this term, for example
	// "host", "domain", "cidr" or "person". It maps to detect.Kind.
	Kind string `yaml:"kind"`
	// IgnoreCase makes a literal match regardless of letter case. It has no
	// effect on Regex; write (?i) there instead.
	IgnoreCase bool `yaml:"ignore_case"`
}

// validate checks the one rule config.go can check without package detect:
// exactly one of Value and Regex is set. The kind is checked at registration.
func (t TermEntry) validate() error {
	hasValue := t.Value != ""
	hasRegex := t.Regex != ""
	switch {
	case hasValue && hasRegex:
		return fmt.Errorf("exactly one of value or regex must be set, got both")
	case !hasValue && !hasRegex:
		return fmt.Errorf("exactly one of value or regex must be set, got neither")
	}
	return nil
}

// PatternFlags switches the structural detectors on and off, one category at
// a time. It mirrors detect.PatternsConfig field for field; the integrator
// maps it into that struct because config.go must not import package detect.
type PatternFlags struct {
	IPv4  bool `yaml:"ipv4"`
	IPv6  bool `yaml:"ipv6"`
	CIDR  bool `yaml:"cidr"`
	MAC   bool `yaml:"mac"`
	Email bool `yaml:"email"`
	IBAN  bool `yaml:"iban"`
	// URL is off by default until path pseudonyms exist; see the plan,
	// milestone 3.
	URL bool `yaml:"url"`
	// The machine identifiers, all on by default: UUIDs, bare hex ids
	// (machine-id, WWN), SSH key fingerprints and labelled serial numbers.
	UUID        bool `yaml:"uuid"`
	HexID       bool `yaml:"hexid"`
	Fingerprint bool `yaml:"fingerprint"`
	Serial      bool `yaml:"serial"`
}

// AuditConfig switches the local audit log, see
// audit.go. Path empty means off. The file receives every mapping table in
// clear text, so it is a diagnostic to switch on for a check and off again.
type AuditConfig struct {
	// Path of the audit file. A relative path resolves next to the plugin's
	// shared object, like terms_file.
	Path string `yaml:"path"`
	// MaxBytes rotates the file to ".1" once it is larger than this. Zero
	// means the default of 10 MiB.
	MaxBytes int64 `yaml:"max_bytes"`
}

// PathConfig configures segment-wise path pseudonymization. It is on by default: a
// directory named after a customer is what a term list forgets.
type PathConfig struct {
	Enabled bool `yaml:"enabled"`
	// ReplaceUnknown, when true, replaces every path segment outside the
	// built-in preserve list. When false, only segments that also appear in
	// the term list are replaced.
	ReplaceUnknown bool `yaml:"replace_unknown"`
	// Preserve adds to the built-in list of ordinary path segments that are
	// never replaced (home, usr, etc, var, ...). The built-in list itself is
	// maintained by the integrator, not here.
	Preserve []string `yaml:"preserve"`
	// Filenames decides what happens to the last segment of a path when it
	// has a file extension. PathFilenamesTerms, the default, leaves it to
	// the term layer: a file name is replaced only where a term matches
	// inside it. PathFilenamesAll replaces every file name outside the
	// preserve list, like a directory.
	Filenames string `yaml:"filenames"`
}

// PackymeConfig switches the packyme/privacy-filter detection layer and,
// within it, the library's three digit rules, named after the type ids it
// reports: phone (mainland Chinese mobile numbers), id (18-digit identity
// numbers) and bank_card (Luhn-valid runs of 13 to 19 digits, which takes
// one in ten timestamps and dates of that length as well). The three
// default to false: outside China they find next to nothing but numbers the
// model has to calculate with.
type PackymeConfig struct {
	Enabled  bool `yaml:"enabled"`
	Phone    bool `yaml:"phone"`
	ID       bool `yaml:"id"`
	BankCard bool `yaml:"bank_card"`
}

// SecretsConfig switches the betterleaks detection layer. It has an effect
// only in binaries built with the betterleaks build tag; ValidationOptions
// stays disabled regardless of this setting, because validation would send found
// credentials to their providers.
type SecretsConfig struct {
	Enabled bool `yaml:"enabled"`
	// RulesTOML is an optional path to custom gitleaks-style rules loaded by
	// betterleaks; empty uses its built-in rules.
	RulesTOML string `yaml:"rules_toml"`
}

// RestoreConfig configures the return path.
type RestoreConfig struct {
	// Stream enables pseudonym restoration for streamed responses. The
	// non-streamed response is always restored; this
	// flag only affects InterceptStreamChunk.
	Stream bool `yaml:"stream"`
}

// LimitsConfig bounds body size and mapping table lifetime.
type LimitsConfig struct {
	// MaxBodyBytes rejects request bodies larger than this many bytes.
	MaxBodyBytes int `yaml:"max_body_bytes"`
	// MappingTTL is a Go duration string, for example "30m". It is measured
	// from the last use of a conversation's table; every request, response
	// and stream chunk counts, so a running conversation keeps its table
	// and a quiet one loses it after this time. validate parses it with
	// time.ParseDuration and rejects the config if it does not parse; the
	// integrator can then parse it again without an error check.
	MappingTTL string `yaml:"mapping_ttl"`
}

type pseudonymizerConfig struct {
	GitleaksTOML string   `yaml:"gitleaks_toml"`
	SkipModels   []string `yaml:"skip_models"`
	SkipFormats  []string `yaml:"skip_formats"`
	// SaltSecretPath is the configured value of salt_secret_path. Empty means
	// the default file name (pseudo.DefaultSecretFile, "pseudonym.secret")
	// resolved next to the plugin's shared object; a relative value is
	// resolved the same way gitleaks_toml is today. Resolution itself is the
	// integrator's job (pseudo.ResolveSecretPath), config.go only carries the
	// raw string so it stays free of a pseudo import.
	SaltSecretPath string `yaml:"salt_secret_path"`

	// Terms decodes the terms[] list, see TermEntry.
	Terms []TermEntry `yaml:"terms"`
	// TermsFile is an optional path to a file with further entries, one per
	// line; see termsfile.go for the format. A relative path resolves next to
	// the plugin's shared object. Entries from the file are appended to Terms
	// at registration.
	TermsFile string `yaml:"terms_file"`
	// AddressTags switches to the address rule with tags:
	// every address pseudonym carries a tag, the configured networks
	// reserve their pseudonym networks, and the host bits inside one are
	// permuted; see pseudo.Generator.WithAddressTags. Default true.
	// Switching it changes every address pseudonym of a running
	// conversation once.
	AddressTags bool `yaml:"address_tags"`
	// Patterns decodes the patterns block, see PatternFlags.
	Patterns PatternFlags `yaml:"patterns"`
	// Path decodes the path block, see PathConfig.
	Path PathConfig `yaml:"path"`
	// Packyme decodes the packyme block, see PackymeConfig.
	Packyme PackymeConfig `yaml:"packyme"`
	// Secrets decodes the secrets block, see SecretsConfig.
	Secrets SecretsConfig `yaml:"secrets"`
	// Restore decodes the restore block, see RestoreConfig.
	Restore RestoreConfig `yaml:"restore"`
	// Limits decodes the limits block, see LimitsConfig.
	Limits LimitsConfig `yaml:"limits"`
	// Audit decodes the audit block, see AuditConfig.
	Audit AuditConfig `yaml:"audit"`

	// OnError is the configured forward-path error behaviour.
	OnError OnError `yaml:"on_error"`
}

// defaultConfig returns the configuration that applies when a key is absent
// from the YAML document.
func defaultConfig() pseudonymizerConfig {
	return pseudonymizerConfig{
		AddressTags: true,
		Patterns: PatternFlags{
			IPv4:        true,
			IPv6:        true,
			CIDR:        true,
			MAC:         true,
			Email:       true,
			IBAN:        true,
			URL:         false,
			UUID:        true,
			HexID:       true,
			Fingerprint: true,
			Serial:      true,
		},
		Path: PathConfig{
			Enabled:        true,
			ReplaceUnknown: true,
			Filenames:      PathFilenamesTerms,
		},
		Packyme: PackymeConfig{
			Enabled:  true,
			Phone:    false,
			ID:       false,
			BankCard: false,
		},
		Secrets: SecretsConfig{
			Enabled: false,
		},
		Restore: RestoreConfig{
			Stream: true,
		},
		Limits: LimitsConfig{
			MaxBodyBytes: 33554432,
			MappingTTL:   "30m",
		},
		OnError: OnErrorBlock,
	}
}

func parseConfig(raw []byte) (pseudonymizerConfig, error) {
	cfg := defaultConfig()
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := yaml.Unmarshal(raw, &cfg); err != nil {
			return cfg, fmt.Errorf("invalid pseudonymizer config: %w", err)
		}
	}
	if err := cfg.validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Values of path.filenames.
const (
	PathFilenamesTerms = "terms"
	PathFilenamesAll   = "all"
)

// validate rejects a configuration parseConfig must not hand to the rest of
// the plugin. It checks only what config.go itself owns: the enums, and
// the shape of a term entry. Everything with a dedicated constructor
// downstream (an unknown Kind, an invalid regex, a malformed CIDR, ...) is
// validated there instead, so this function does not import those packages.
func (cfg *pseudonymizerConfig) validate() error {
	switch cfg.OnError {
	case OnErrorBlock, OnErrorPassthrough:
	default:
		return fmt.Errorf("pseudonymizer: invalid on_error %q, want %q or %q", cfg.OnError, OnErrorBlock, OnErrorPassthrough)
	}

	switch cfg.Path.Filenames {
	case PathFilenamesTerms, PathFilenamesAll:
	default:
		return fmt.Errorf("pseudonymizer: invalid path.filenames %q, want %q or %q", cfg.Path.Filenames, PathFilenamesTerms, PathFilenamesAll)
	}

	for i, t := range cfg.Terms {
		if err := t.validate(); err != nil {
			return fmt.Errorf("pseudonymizer: terms[%d]: %w", i, err)
		}
	}

	if _, err := time.ParseDuration(cfg.Limits.MappingTTL); err != nil {
		return fmt.Errorf("pseudonymizer: invalid limits.mapping_ttl %q: %w", cfg.Limits.MappingTTL, err)
	}

	return nil
}

// resolveGitleaksPath resolves the configured gitleaks rule file. The return is
// split into a path (may be empty) and an embedded flag: when the path is empty
// and embedded is true, the caller should load the rules baked into the binary.
func (cfg *pseudonymizerConfig) resolveGitleaksPath(pluginDir string) (path string, embedded bool) {
	if cfg.GitleaksTOML == "" {
		builtin := filepath.Join(pluginDir, "rules", "gitleaks.toml")
		if _, err := os.Stat(builtin); err == nil {
			return builtin, false
		}
		// No sidecar file: fall back to the rules compiled into the binary.
		return "", true
	}
	if filepath.IsAbs(cfg.GitleaksTOML) {
		return cfg.GitleaksTOML, false
	}
	return filepath.Join(pluginDir, cfg.GitleaksTOML), false
}

func (cfg *pseudonymizerConfig) shouldSkip(model, requestedModel, format string) bool {
	for _, m := range cfg.SkipModels {
		trimmed := strings.TrimSpace(m)
		if strings.EqualFold(trimmed, model) || strings.EqualFold(trimmed, requestedModel) {
			return true
		}
	}
	for _, f := range cfg.SkipFormats {
		if strings.EqualFold(strings.TrimSpace(f), format) {
			return true
		}
	}
	return false
}

func newFilter(pluginDir string, cfg pseudonymizerConfig) (*filter.Filter, error) {
	tomlPath, embedded := cfg.resolveGitleaksPath(pluginDir)

	// The filter loads its rules from a file path. When no sidecar file is
	// present (the common case for store installs), materialize the embedded
	// rules into a temporary file. Compiled rules live in memory, so the temp
	// file is removed right after the filter is constructed.
	if embedded {
		tmp, errTmp := os.CreateTemp("", "pseudonymizer-gitleaks-*.toml")
		if errTmp != nil {
			return nil, fmt.Errorf("create temp rules file: %w", errTmp)
		}
		tmpPath := tmp.Name()
		if _, errWrite := tmp.Write(embeddedGitleaks); errWrite != nil {
			tmp.Close()
			os.Remove(tmpPath)
			return nil, fmt.Errorf("write temp rules file: %w", errWrite)
		}
		if errClose := tmp.Close(); errClose != nil {
			os.Remove(tmpPath)
			return nil, fmt.Errorf("close temp rules file: %w", errClose)
		}
		defer func() { _ = os.Remove(tmpPath) }()
		tomlPath = tmpPath
	}

	// The plugin reads the library's findings, not its rendering, so the
	// labels of filter.Config stay at their defaults.
	f, err := filter.New(tomlPath, filter.Config{})
	if err != nil {
		var source string
		switch {
		case embedded:
			source = "embedded rules"
		case cfg.GitleaksTOML != "":
			source = fmt.Sprintf("gitleaks_toml %q", tomlPath)
		default:
			source = fmt.Sprintf("sidecar rules file %q", tomlPath)
		}
		return nil, fmt.Errorf("failed to load the detection rules from %s: %w", source, err)
	}
	rules, skipped := f.Stats()
	pluginLog(context.Background(), logLevelInfo, fmt.Sprintf("pseudonymizer: %d detection rules loaded, %d skipped", rules, skipped), map[string]any{
		"rules":         rules,
		"skipped_rules": skipped,
	})
	return f, nil
}
