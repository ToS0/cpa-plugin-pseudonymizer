package pseudo

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestCreateSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultSecretFile)

	// The host registers a plugin several times; one call creates the file.
	var wg sync.WaitGroup
	results := make(chan bool, 8)
	for range cap(results) {
		wg.Go(func() {
			created, err := CreateSecret(path)
			if err != nil {
				t.Error(err)
			}
			if _, err := LoadSecret(path); err != nil {
				t.Errorf("LoadSecret after CreateSecret: %v", err)
			}
			results <- created
		})
	}
	wg.Wait()
	close(results)
	n := 0
	for created := range results {
		if created {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d calls report a new file, want 1", n)
	}
	if st, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Fatalf("stat: %v, mode %v, want 0600", err, st.Mode())
	}
}

func TestCreateSecret_LeavesAnExistingFileAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultSecretFile)
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if created, err := CreateSecret(path); created || err != nil {
		t.Fatalf("created=%v err=%v, want the file left alone", created, err)
	}
	if _, err := LoadSecret(path); !errors.Is(err, ErrSecretTooShort) {
		t.Fatalf("LoadSecret = %v, want ErrSecretTooShort", err)
	}
	if _, err := CreateSecret(DefaultSecretFile); !errors.Is(err, ErrSecretPathRelative) {
		t.Fatalf("relative path: %v, want ErrSecretPathRelative", err)
	}
}
