package squawk

import (
	"os"
	"path/filepath"
	"strings"
)

// tempPrefix names squawk's temporary files. They live only between create
// and rename, and stale ones from an interrupted process are removed at start.
const tempPrefix = ".squawk-tmp-"

// writeFileAtomic writes data to path in one step: a temporary file in the
// same directory, mode 0600 set before any content (whatever the directory's
// group, setgid bit or the process umask), then renamed over path. On any
// failure the temporary file is removed and path is unchanged.
func writeFileAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, tempPrefix+"*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// removeStaleTemps removes squawk's own temporary files from dir.
func removeStaleTemps(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tempPrefix) && e.Type().IsRegular() {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
