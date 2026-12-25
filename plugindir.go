package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// The host does not load a plugin from where it is installed. It copies the
// library into a directory .shadow next to it and loads the copy, or, where
// that directory cannot be written, into a cache below the system's temporary
// directory (internal/pluginhost/shadow.go at v8.1.37), and it passes no
// plugin directory. The files of this plugin, the secret above all, belong next
// to the installed library, where they outlive an update and a restart.
const (
	hostShadowDir    = ".shadow"
	hostTempCacheDir = "cliproxy-pluginhost"
)

// installedDir returns the directory the library at libraryPath is installed
// in: its own directory, or the one above for a copy in .shadow. A copy in the
// temporary cache does not tell where it came from; its own directory is
// returned, and temporaryPluginDir recognises it.
func installedDir(libraryPath string) string {
	dir := filepath.Dir(libraryPath)
	if filepath.Base(dir) == hostShadowDir {
		return filepath.Dir(dir)
	}
	return dir
}

// temporaryPluginDir reports whether dir lies in the host's temporary cache,
// where nothing may be kept.
func temporaryPluginDir(dir string) bool {
	rel, err := filepath.Rel(filepath.Join(os.TempDir(), hostTempCacheDir), dir)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// errTemporaryPluginDir is the set-up error for a library that runs from the
// temporary cache without an absolute path to its secret.
var errTemporaryPluginDir = errors.New("pseudonymizer: the proxy loaded the plugin from its temporary cache, because the plugin directory is not writable; make it writable, or set salt_secret_path and every other path in the plugin's configuration to an absolute path")

// errInvalidConfig is what the client is told when the configuration cannot be
// read. The reason goes to the proxy's log only: the message of the YAML
// decoder quotes the value it stumbled over.
var errInvalidConfig = errors.New("pseudonymizer: the configuration is invalid, the log of the proxy names the reason")
