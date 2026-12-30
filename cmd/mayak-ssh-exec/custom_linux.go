package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/rkislov/mayak/internal/sshgate/operation"
)

// The gateway cannot choose executable paths. Each local extension requires
// a separately installed binary and exact argument grants on this machine.
func resolveCustom(name, line string) (string, []string, bool) {
	if !operation.Custom(name) {
		return "", nil, false
	}
	dir := "/etc/mayak/ssh-operations.d/"
	program := "/usr/local/libexec/mayak/" + name
	manifest := dir + name + ".json"
	if !trustedFile(manifest, false) || !trustedFile(program, true) {
		return "", nil, false
	}
	f, err := os.Open(manifest)
	if err != nil {
		return "", nil, false
	}
	defer f.Close()
	args, ok := checkManifest(f, name, line)
	if !ok {
		return "", nil, false
	}
	return program, args, true
}

// Check ancestors as well as the leaf, reject symlinks, writable paths and
// set-ID files. The unprivileged executor must not control any part of either path.
func trustedFile(file string, executable bool) bool {
	for path := file; ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode()&(0022|os.ModeSymlink|os.ModeSetuid|os.ModeSetgid) != 0 {
			return false
		}
		if path == file {
			if !info.Mode().IsRegular() || executable && info.Mode()&0111 == 0 {
				return false
			}
		} else if !info.IsDir() {
			return false
		}
		if path == "/" {
			return true
		}
	}
}

func checkManifest(in io.Reader, name, line string) ([]string, bool) {
	data, err := io.ReadAll(io.LimitReader(in, 8193))
	if err != nil || len(data) > 8192 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var e operation.Entry
	if dec.Decode(&e) != nil || dec.Decode(new(any)) != io.EOF || e.Name != name || !operation.Custom(name) {
		return nil, false
	}
	c := operation.Catalog{e}
	if c.Validate() != nil {
		return nil, false
	}
	matched, args, ok := c.Match(line)
	return args, ok && matched == name
}
