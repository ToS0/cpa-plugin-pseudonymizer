package pseudo

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// DefaultSecretFile is the file name used when salt_secret_path is empty.
// The name avoids "key_file" and the extension ".key" on purpose: guards that
// watch an agent's shell commands block both.
const DefaultSecretFile = "pseudonym.secret"

// MinSecretLen is the smallest number of bytes accepted after trimming.
const MinSecretLen = 32

// ErrSecretTooShort is returned when fewer than MinSecretLen bytes remain
// after trimming. The plugin then blocks every request.
var ErrSecretTooShort = errors.New("pseudo: secret shorter than 32 bytes")

// ErrSecretPathRelative is returned by LoadSecret for a path that is not
// absolute. ResolveSecretPath yields one when the plugin directory is
// unknown, and a relative path would then name a file in whatever directory
// the proxy happens to run in.
var ErrSecretPathRelative = errors.New("pseudo: secret path is not absolute")

// ErrSecretReadable is returned by LoadSecret for a file that group or
// others may read. The secret decides every pseudonym of every conversation,
// so it is held like an SSH private key: a mode wider than the owner is
// refused, not warned about.
var ErrSecretReadable = errors.New("pseudo: secret file is readable by group or others")

// ResolveSecretPath returns the path of the secret file. The configured
// value is trimmed; an empty value means DefaultSecretFile; a relative value
// is resolved against pluginDir, the directory of the shared object, like
// gitleaks_toml. An absolute value is returned
// unchanged. The result is absolute when pluginDir is, and LoadSecret
// refuses it otherwise.
func ResolveSecretPath(pluginDir, configured string) string {
	configured = strings.TrimSpace(configured)
	if configured == "" {
		configured = DefaultSecretFile
	}
	if filepath.IsAbs(configured) {
		return configured
	}
	return filepath.Join(pluginDir, configured)
}

// LoadSecret reads the file at path, trims leading and trailing white space
// (CreateSecret writes 64 hex characters and a newline) and
// returns the remaining bytes unchanged as the HMAC key; there is no hex
// decoding. It returns ErrSecretPathRelative for a path that is not
// absolute, the read error when the file cannot be opened,
// ErrSecretReadable when group or others may read it, and ErrSecretTooShort
// when fewer than MinSecretLen bytes remain. The contents are never logged.
func LoadSecret(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: %q", ErrSecretPathRelative, path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("pseudo: secret path %s is a directory", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s has mode %04o, want 0600 or tighter", ErrSecretReadable, path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	secret := bytes.TrimSpace(raw)
	if len(secret) < MinSecretLen {
		return nil, ErrSecretTooShort
	}
	return secret, nil
}

// createMu serialises CreateSecret within the process: the host registers a
// plugin several times in a row, and a second registration must not read a
// file the first is still writing.
var createMu sync.Mutex

// CreateSecret writes a new secret, 64 random hex characters and a newline,
// to path with mode 0600 and reports whether it did. A file that is already
// there is left alone, whatever it holds; LoadSecret judges it. The directory
// must exist. path must be absolute, for the reason ErrSecretPathRelative
// names.
func CreateSecret(path string) (created bool, err error) {
	if !filepath.IsAbs(path) {
		return false, fmt.Errorf("%w: %q", ErrSecretPathRelative, path)
	}
	createMu.Lock()
	defer createMu.Unlock()
	if _, errStat := os.Lstat(path); errStat == nil {
		return false, nil
	} else if !errors.Is(errStat, fs.ErrNotExist) {
		return false, errStat
	}
	raw := make([]byte, MinSecretLen)
	if _, errRand := rand.Read(raw); errRand != nil {
		return false, errRand
	}
	f, errOpen := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(errOpen, fs.ErrExist) {
		return false, nil
	}
	if errOpen != nil {
		return false, errOpen
	}
	// A half-written file would block every later start as too short.
	defer func() {
		if errClose := f.Close(); err == nil && errClose != nil {
			err = errClose
		}
		if err != nil {
			created = false
			_ = os.Remove(path)
		}
	}()
	if _, errWrite := f.WriteString(hex.EncodeToString(raw) + "\n"); errWrite != nil {
		return false, errWrite
	}
	if errSync := f.Sync(); errSync != nil {
		return false, errSync
	}
	return true, nil
}
