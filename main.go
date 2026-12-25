package main

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
	"github.com/ToS0/cpa-plugin-pseudonymizer/mapping"
	"github.com/ToS0/cpa-plugin-pseudonymizer/payload"
	"github.com/ToS0/cpa-plugin-pseudonymizer/pseudo"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
	log "github.com/sirupsen/logrus"
)

var pluginVersion = "0.0.0-dev"

// maxMappingTables bounds the number of live mapping tables. It is not
// configurable: the tables are freed by the request.complete event, the TTL is
// the safety net, and this is the last line of defence against a host that
// sends neither.
const maxMappingTables = 1024

// runtimeState is the part of the plugin that outlives a plugin instance:
// the mapping tables and the stream holdback, both keyed by RequestID.
//
// The host rebuilds the plugin on every configuration reload, which a token
// refresh triggers every few minutes, and it does so while requests are in
// flight. A request that entered the request interceptor of the old
// instance stores its table after the new instance already exists, and its
// stream is then dispatched to the new one. Moving tables from the old store
// to the new at registration cannot close that gap; the store the stream
// reads must be the store the request wrote. So there is one runtimeState
// per loaded library, created with the first registration and handed to
// every instance after it. Only the TTL follows the newest configuration.
type runtimeState struct {
	store   *mapping.Store
	streams *streams
	// issued remembers which conversation was handed which pseudonym, for
	// the log lines of the return path; see issuedLog in measure.go. It
	// has to span the tables of all instances for the same reason the
	// store does.
	issued *issuedLog
}

func newRuntimeState() *runtimeState {
	return &runtimeState{
		store:   mapping.NewStore(mapping.StoreConfig{MaxTables: maxMappingTables}),
		streams: newStreams(),
		issued:  newIssuedLog(),
	}
}

// buildPlugin parses the configuration and builds one plugin instance. rt is
// the shared runtime state the instance joins; nil builds a fresh one, which
// is what tests want and what the ABI never passes.
func buildPlugin(configYAML []byte, pluginDir string, rt *runtimeState) (pluginapi.Plugin, error) {
	cfg, errParse := parseConfig(configYAML)
	if errParse != nil {
		return pluginapi.Plugin{}, errParse
	}
	if pluginDir == "" {
		pluginDir = inferPluginDir()
	}
	// The host names the plugin directory as it stands in its own
	// configuration, "plugins/linux/amd64" relative to its working
	// directory. Every file the plugin resolves against it, the secret above
	// all, must be found from there and nowhere else, so the directory is
	// made absolute once, here, before anything is resolved against it.
	if pluginDir != "" && !filepath.IsAbs(pluginDir) {
		abs, errAbs := filepath.Abs(pluginDir)
		if errAbs != nil {
			return pluginapi.Plugin{}, fmt.Errorf("pseudonymizer: plugin directory %q: %w", pluginDir, errAbs)
		}
		pluginDir = abs
	}
	if rt == nil {
		rt = newRuntimeState()
	}

	p := &pseudonymizerPlugin{
		cfg:       cfg,
		pluginDir: pluginDir,
		rt:        rt,
	}

	// A failure here does not abort the registration: the host would come up
	// without the filter, log one line and forward every request in clear
	// text, and nobody would see it. So the plugin registers with the error
	// and blocks every request with it instead, until the configuration is
	// fixed and the proxy restarted; the user sees the error in the client at
	// the first request.
	f, errFilter := newFilter(pluginDir, cfg)
	p.filter = f
	p.blocked = errFilter
	if p.blocked == nil {
		p.blocked = p.setUp()
	}
	if p.blocked != nil {
		log.Errorf("pseudonymizer registered in blocking state, every request is answered with this error until the configuration is fixed and the proxy restarted: %v", p.blocked)
	} else {
		log.Infof("pseudonymizer registered: %d terms, patterns [%s], packyme=%t, paths=%t, secrets=%t, stream=%t, address_tags=%t, on_error=%s",
			p.termCount, enabledPatterns(cfg.Patterns), cfg.Packyme.Enabled, cfg.Path.Enabled, cfg.Secrets.Enabled, cfg.Restore.Stream, cfg.AddressTags, cfg.OnError)
	}

	return pluginapi.Plugin{
		Metadata:     pluginMetadata(),
		Capabilities: capabilitiesFor(p),
	}, nil
}

// pluginMetadata describes the plugin and its configuration keys to the
// host. A reconfigure the host rejects is answered with this metadata too,
// see handlePseudonymizerRegister.
func pluginMetadata() pluginapi.Metadata {
	return pluginapi.Metadata{
		Name:             pluginName,
		Version:          pluginVersion,
		Author:           "ToS0",
		GitHubRepository: "https://github.com/ToS0/cpa-plugin-pseudonymizer",
		ConfigFields: []pluginapi.ConfigField{
			{
				Name:        "gitleaks_toml",
				Type:        pluginapi.ConfigFieldTypeString,
				Description: "Path to gitleaks.toml rules file. Empty uses built-in rules.",
			},
			{
				Name:        "skip_models",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Model names whose requests pass unfiltered.",
			},
			{
				Name:        "skip_formats",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Source formats whose requests pass unfiltered, for example openai. Only claude, Anthropic Messages, is pseudonymized; every other format that is not listed here is refused under on_error.",
			},
			{
				Name:        "salt_secret_path",
				Type:        pluginapi.ConfigFieldTypeString,
				Description: "Path to the HMAC secret file. Empty uses pseudonym.secret next to the plugin's shared object and creates it on first use; a configured path must exist, a relative one resolves the same way gitleaks_toml does.",
			},
			{
				Name:        "terms",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Maintained list of literals or regexes to treat as confidential, each with a kind ({value|regex, kind, ignore_case}). Takes precedence over every other detection layer.",
			},
			{
				Name:        "terms_file",
				Type:        pluginapi.ConfigFieldTypeString,
				Description: "Optional file with further terms, one per line (<literal> [kind] [ignore_case], or a YAML flow entry like {regex: ..., kind: host}). A relative path resolves next to the plugin's shared object. cmd/termsgen writes this format.",
			},
			{
				Name:        "address_tags",
				Type:        pluginapi.ConfigFieldTypeBoolean,
				Description: "Every address pseudonym carries a tag, a tilde and four hex digits, and only the tagged spelling is restored, so an address the model computes from a pseudonym never comes back as another host. Configured networks reserve pseudonym networks of their own and permute their host numbers. Default true; switching it changes every address pseudonym once.",
			},
			{
				Name:        "patterns",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Toggles for the structural detectors: ipv4, ipv6, cidr, mac, email, iban, url, uuid, hexid (machine-id, WWN), fingerprint (SSH SHA256), serial (labelled serial numbers). All default to true except url. ipv4, ipv6 and email also govern what the packyme layer reports.",
			},
			{
				Name:        "path",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Segment-wise path pseudonymization: enabled (default true), replace_unknown (default true), preserve (segments added to the built-in list of ordinary directory names), filenames (terms: a file name is replaced only where a term matches inside it, the default; all: every file name outside the preserve list).",
			},
			{
				Name:        "packyme",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Toggles for the packyme/privacy-filter detection layer: enabled (default true), and its digit rules phone (mainland Chinese mobile numbers), id (18-digit identity numbers) and bank_card (Luhn-valid runs of 13 to 19 digits, timestamps included), each default false.",
			},
			{
				Name:        "secrets",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Toggle for the betterleaks detection layer: enabled (default false) and rules_toml. Only has an effect in binaries built with the betterleaks tag.",
			},
			{
				Name:        "restore",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Return-path options: stream (default true) enables pseudonym restoration for streamed responses.",
			},
			{
				Name:        "limits",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "max_body_bytes (default 33554432, 32 MiB) and mapping_ttl (default 30m, a Go duration string, measured from the last use of a conversation's mapping table; a quiet conversation loses its table after this time).",
			},
			{
				Name:        "audit",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Local audit log: path (empty = off; relative resolves next to the shared object) and max_bytes (default 10 MiB, then rotated to .1). Records every mapping table and every restored pseudonym in clear text, mode 0600; switch on for a check, off again after.",
			},
			{
				Name:        "on_error",
				Type:        pluginapi.ConfigFieldTypeEnum,
				EnumValues:  []string{string(OnErrorBlock), string(OnErrorPassthrough)},
				Description: "Forward-path behaviour when detection or parsing fails or the client format is not supported: block (default) terminates the request, passthrough forwards the body unfiltered. The return path always passes through on error.",
			},
		},
	}
}

// capabilitiesFor declares what the plugin does for the host: the request
// interceptor always, and unless the plugin is blocked the response
// interceptor that restores originals and the lifecycle hook that releases
// the mapping tables; with restore.stream the stream interceptor restores
// streamed responses.
func capabilitiesFor(p *pseudonymizerPlugin) pluginapi.Capabilities {
	caps := pluginapi.Capabilities{RequestInterceptor: p}
	if p.blocked == nil {
		caps.ResponseInterceptor = p
		caps.RequestLifecyclePlugin = p
		if p.streams != nil {
			caps.StreamChunkInterceptor = p
		}
	}
	return caps
}

// setUp builds everything the plugin needs once, at registration: the HMAC
// secret, the detection layers in their order of precedence, the deny list and
// the store for the mapping tables. Every failure here puts the plugin into the
// blocking state, because a plugin that cannot pseudonymize must not silently
// forward plain text, and a failed registration would do exactly that. The
// layers are shared by all requests; only the Composite around them and the
// generator are per conversation.
func (p *pseudonymizerPlugin) setUp() error {
	secretPath := pseudo.ResolveSecretPath(p.pluginDir, p.cfg.SaltSecretPath)
	// Only the default file is created. Under a configured path a missing
	// file is more likely a typing error or a volume that is not mounted, and
	// a new secret there would change every pseudonym without a word.
	if !filepath.IsAbs(strings.TrimSpace(p.cfg.SaltSecretPath)) && temporaryPluginDir(p.pluginDir) {
		return errTemporaryPluginDir
	}
	if strings.TrimSpace(p.cfg.SaltSecretPath) == "" {
		created, errCreate := pseudo.CreateSecret(secretPath)
		if errCreate != nil {
			return fmt.Errorf("pseudonymizer: no secret at %s, and it cannot be created there: %w; make the directory writable or set salt_secret_path to an absolute path", secretPath, errCreate)
		}
		if created {
			log.Warnf("pseudonymizer: created a new secret at %s; keep the file, every pseudonym is derived from it", secretPath)
		}
	}
	secret, errSecret := pseudo.LoadSecret(secretPath)
	if errSecret != nil {
		return fmt.Errorf("pseudonymizer: a readable secret of at least %d bytes is needed at %s: %w",
			pseudo.MinSecretLen, secretPath, errSecret)
	}
	p.secret = secret

	entries := p.cfg.Terms
	for i, t := range entries {
		if kind := detect.Kind(t.Kind); !kind.Valid() {
			return fmt.Errorf("pseudonymizer: terms[%d]: invalid kind %q, want one of %s", i, t.Kind, detect.KindNames())
		}
		if class := termUnsafe(t); class != "" {
			return fmt.Errorf("pseudonymizer: terms[%d]: %w", i, unsafeTermError(class))
		}
	}
	if termsPath := resolveTermsFilePath(p.pluginDir, p.cfg.TermsFile); termsPath != "" {
		fromFile, lines, errFile := loadTermsFileLines(termsPath)
		if errFile != nil {
			return fmt.Errorf("pseudonymizer: terms_file: %w", errFile)
		}
		for i, t := range fromFile {
			if errEntry := t.validate(); errEntry != nil {
				return fmt.Errorf("pseudonymizer: terms_file %s line %d: %w", termsPath, lines[i], errEntry)
			}
			if kind := detect.Kind(t.Kind); !kind.Valid() {
				return fmt.Errorf("pseudonymizer: terms_file %s line %d: invalid kind %q, want one of %s", termsPath, lines[i], t.Kind, detect.KindNames())
			}
			// The value of a term is written back into every text the
			// client goes on to run, parse or store. A quote, a shell
			// metacharacter, a comment mark, a percent sign, a slash or a
			// control character in it turns the line the model wrote into a
			// different one for the shell, the crontab, the configuration
			// file or the patch that receives it; see the package harm under
			// internal/testlab. Such a value is refused at start, with the
			// line but without the value.
			if class := termUnsafe(t); class != "" {
				return fmt.Errorf("pseudonymizer: terms_file %s line %d: %w", termsPath, lines[i], unsafeTermError(class))
			}
		}
		entries = mergeTerms(entries, fromFile)
		log.Infof("pseudonymizer: %d terms loaded from %s, %d in total after merging", len(fromFile), termsPath, len(entries))
	}
	p.termCount = len(entries)
	// A literal term that equals an entry of the built-in name list, or the
	// given name of one, leaves that entry out of the list for this plugin.
	// The table avoids a term literal in its exact spelling only; without
	// this, the name could become the pseudonym of another person in another
	// letter case, and the forward pass would take the real name in that
	// spelling for the table's own output and leave it in the clear. The
	// term is detected and rendered like any other person, and every other
	// person pseudonym stays as it was. The count is logged, not the names,
	// which are the user's terms.
	literals := make([]string, 0, len(entries))
	for _, t := range entries {
		if t.Value != "" {
			literals = append(literals, t.Value)
		}
	}
	renderers, dropped := pseudo.RenderersExcludingNames(literals)
	if len(dropped) > 0 {
		log.Warnf("pseudonymizer: %d entries of the built-in name list equal a term and are left out of the person pseudonyms", len(dropped))
	}
	p.renderers = renderers

	// The literal person terms reserve their pseudonyms in every table, in
	// the order the list loads them: two persons that draw the same name
	// then get the same two names from every build of a conversation's
	// table, whichever of them the first request after a gap names first.
	// See mapping.Table.SetPersons.
	var persons []string
	for _, t := range entries {
		if t.Value != "" && detect.Kind(t.Kind) == detect.KindPerson {
			persons = append(persons, t.Value)
		}
	}
	p.persons = mapping.NewPersons(persons)

	// The networks of the term list keep their structure in the pseudonyms;
	// a cidr term that is no plain network (wildcards) is left to the
	// renderer.
	p.networks = p.networks[:0]
	for _, t := range entries {
		if t.Value != "" && detect.Kind(t.Kind) == detect.KindCIDR {
			if n, err := netip.ParsePrefix(t.Value); err == nil {
				p.networks = append(p.networks, n)
			}
		}
	}

	// A literal that lies in the range a kind draws its pseudonyms from, an
	// address out of 100.64.0.0/10 or a MAC with the locally administered
	// prefix, is replaced like any other value: the forward pass excludes
	// what the conversation's table knows, not what looks like a pseudonym.
	// The table in turn never hands such a literal out as the pseudonym of
	// another value, see isTermLiteral and mapping.Table.SetAvoid. The one
	// value that cannot be replaced is a network that covers the whole range
	// its pseudonyms are drawn from: masked into the range it is itself,
	// on every attempt, and the table would spin. shape answers for every
	// conversation, since the renderers do not depend on the salt.
	shape := pseudo.NewGenerator(secret, nil, renderers).WithNetworks(p.networks)
	p.termLiterals = make(map[string]bool, len(entries))
	terms := make([]detect.Term, 0, len(entries))
	for i, t := range entries {
		kind := detect.Kind(t.Kind)
		if t.Value != "" {
			p.termLiterals[t.Value] = true
		}
		if t.Value != "" && kind == detect.KindCIDR &&
			shape.Pseudonym(kind, t.Value, 0) == t.Value && shape.Pseudonym(kind, t.Value, 1) == t.Value {
			return fmt.Errorf("pseudonymizer: terms[%d]: %q covers the range its pseudonyms are drawn from and would map onto itself; leave it out", i, t.Value)
		}
		terms = append(terms, detect.Term{
			Value:      t.Value,
			Regex:      t.Regex,
			Kind:       kind,
			IgnoreCase: t.IgnoreCase,
		})
	}
	// WordBoundary is on unconditionally: without it "lan" would match inside
	// "plan" and a term list of short hostnames would shred ordinary prose.
	termsLayer, errTerms := detect.NewTerms(detect.TermsConfig{WordBoundary: true, Terms: terms})
	if errTerms != nil {
		return fmt.Errorf("pseudonymizer: term list: %w", errTerms)
	}

	patternsLayer, errPatterns := detect.NewPatterns(detect.PatternsConfig{
		IPv4:        p.cfg.Patterns.IPv4,
		IPv6:        p.cfg.Patterns.IPv6,
		CIDR:        p.cfg.Patterns.CIDR,
		MAC:         p.cfg.Patterns.MAC,
		Email:       p.cfg.Patterns.Email,
		IBAN:        p.cfg.Patterns.IBAN,
		URL:         p.cfg.Patterns.URL,
		UUID:        p.cfg.Patterns.UUID,
		HexID:       p.cfg.Patterns.HexID,
		Fingerprint: p.cfg.Patterns.Fingerprint,
		Serial:      p.cfg.Patterns.Serial,
	})
	if errPatterns != nil {
		return fmt.Errorf("pseudonymizer: structural patterns: %w", errPatterns)
	}

	// Order is precedence: the maintained list wins over the structural
	// patterns, those over packyme, then the path segments, and the
	// credential scanner comes last.
	layers := []detect.Detector{termsLayer, patternsLayer}
	if p.cfg.Packyme.Enabled {
		// The pattern toggles reach into this layer too: the library has
		// none of its own, and a user who switches ipv4 off expects no
		// address to be replaced by any layer.
		layers = append(layers, detect.NewPackyme(p.filter, detect.PackymeConfig{
			IPv4:     p.cfg.Patterns.IPv4,
			IPv6:     p.cfg.Patterns.IPv6,
			Email:    p.cfg.Patterns.Email,
			Phone:    p.cfg.Packyme.Phone,
			ID:       p.cfg.Packyme.ID,
			BankCard: p.cfg.Packyme.BankCard,
		}))
	}
	if p.cfg.Path.Enabled {
		known := make(map[string]bool, len(entries))
		for _, t := range entries {
			if t.Value != "" {
				known[t.Value] = true
			}
		}
		pathsLayer, errPaths := detect.NewPaths(detect.PathsConfig{
			ReplaceUnknown: p.cfg.Path.ReplaceUnknown,
			Preserve:       p.cfg.Path.Preserve,
			Known:          known,
			AllFilenames:   p.cfg.Path.Filenames == PathFilenamesAll,
		})
		if errPaths != nil {
			return fmt.Errorf("pseudonymizer: path layer: %w", errPaths)
		}
		layers = append(layers, pathsLayer)
	}
	if p.cfg.Secrets.Enabled {
		secretsLayer, errSecrets := detect.NewSecrets(detect.SecretsConfig{RulesTOML: p.cfg.Secrets.RulesTOML})
		if errSecrets != nil {
			return fmt.Errorf("pseudonymizer: secrets.enabled is set: %w", errSecrets)
		}
		layers = append(layers, secretsLayer)
	}
	p.layers = layers
	p.terms = termsLayer
	p.deny = payload.DefaultDeny()

	audit, errAudit := newAuditLog(p.pluginDir, p.cfg.Audit.Path, p.cfg.Audit.MaxBytes)
	if errAudit != nil {
		return errAudit
	}
	p.audit = audit
	if audit != nil {
		log.Warnf("pseudonymizer: audit log on, every mapping table is written in clear text to %s", audit.path)
	}

	// validate already rejected an unparsable duration, so this cannot fail
	// after parseConfig returned without an error.
	ttl, errTTL := time.ParseDuration(p.cfg.Limits.MappingTTL)
	if errTTL != nil {
		return fmt.Errorf("pseudonymizer: limits.mapping_ttl %q: %w", p.cfg.Limits.MappingTTL, errTTL)
	}
	// The store and the stream states are shared with every other instance
	// of this library, see runtimeState; the instance only points at them,
	// and the newest configuration decides the TTL for all held tables.
	p.rt.store.SetTTL(ttl)
	p.store = p.rt.store
	if p.cfg.Restore.Stream {
		p.streams = p.rt.streams
	}

	return nil
}

// enabledPatterns names the switched-on structural categories for the
// registration log line, in a fixed order.
func enabledPatterns(flags PatternFlags) string {
	var on []string
	for _, c := range []struct {
		name    string
		enabled bool
	}{
		{"ipv4", flags.IPv4},
		{"ipv6", flags.IPv6},
		{"cidr", flags.CIDR},
		{"mac", flags.MAC},
		{"email", flags.Email},
		{"iban", flags.IBAN},
		{"url", flags.URL},
		{"uuid", flags.UUID},
		{"hexid", flags.HexID},
		{"fingerprint", flags.Fingerprint},
		{"serial", flags.Serial},
	} {
		if c.enabled {
			on = append(on, c.name)
		}
	}
	if len(on) == 0 {
		return "none"
	}
	return strings.Join(on, " ")
}
