//nolint:testpackage //whitebox testing
package config

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestWithFileLockSerialisesWriters(t *testing.T) {
	SetCustomConfigFilePath(t.TempDir())
	t.Cleanup(func() { SetCustomConfigFilePath("") })

	// The counter lives in a file, as the lock protects files and not memory.
	const writers = 20
	counterPath := filepath.Join(t.TempDir(), "counter")
	if err := os.WriteFile(counterPath, []byte("0"), 0o600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := WithFileLock(func() error {
				raw, err := os.ReadFile(counterPath)
				if err != nil {
					return err
				}
				current, err := strconv.Atoi(string(raw))
				if err != nil {
					return err
				}
				return os.WriteFile(counterPath, []byte(strconv.Itoa(current+1)), 0o600)
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	raw, err := os.ReadFile(counterPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != strconv.Itoa(writers) {
		t.Errorf("counter = %s, want %d: writers interleaved", raw, writers)
	}
}

func TestWriteConfigFileReplacesTheFile(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), configFileName)
	if err := WriteConfigFile("first", configPath); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}

	if err = WriteConfigFile("second", configPath); err != nil {
		t.Fatal(err)
	}

	after, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Error("the file was rewritten in place, a reader could have seen it half-written")
	}
	if got, _ := os.ReadFile(configPath); string(got) != "second" {
		t.Errorf("content = %q, want %q", got, "second")
	}
	if leftovers, _ := filepath.Glob(configPath + ".tmp-*"); len(leftovers) != 0 {
		t.Errorf("temporary files left behind: %v", leftovers)
	}
}

func TestWriteConfigFileWritesThroughASymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real-file")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}

	if err := WriteConfigFile("new", link); err != nil {
		t.Fatal(err)
	}

	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the symlink was replaced by a file: %v, %v", info, err)
	}
	if got, _ := os.ReadFile(target); string(got) != "new" {
		t.Errorf("content of the linked file = %q, want %q", got, "new")
	}
}

func TestGetActiveCloudConfigWaitsForAWriter(t *testing.T) {
	SetCustomConfigFilePath(t.TempDir())
	t.Cleanup(func() { SetCustomConfigFilePath("") })
	if err := LoadCloudConfig("domain"); err != nil {
		t.Fatal(err)
	}

	writing := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- WithFileLock(func() error {
			close(writing)
			<-release
			return nil
		})
	}()
	<-writing
	read := make(chan struct{})
	go func() {
		_, _ = GetActiveCloudConfig()
		close(read)
	}()

	select {
	case <-read:
		t.Error("the config was read while another process held the lock")
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	<-read
}
