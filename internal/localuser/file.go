package localuser

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

// Only these on-disk types contain hashes.
type account struct {
	User
	Hash string `json:"hash"`
}

type database struct {
	Revision string    `json:"revision"`
	Users    []account `json:"users"`
}

const fileLimit = 8 << 20

var (
	errInvalidFile = errors.New("некорректный файл локальных пользователей")
	hashRE         = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[a-zA-Z0-9./]{53}$`)
)

func (d database) validate() error {
	if d.Revision == "" {
		return errInvalidFile
	}
	ids, names := map[string]bool{}, map[string]bool{}
	keys := map[string]bool{}
	hasAdmin := false
	for _, a := range d.Users {
		if !usernameRE.MatchString(a.Username) {
			return errUsername
		}
		if a.PublicKey != "" {
			key, err := publicKey(a.PublicKey)
			if err != nil || key != a.PublicKey || keys[key] {
				return errors.New("проверьте открытый ключ SSH и его уникальность")
			}
			keys[key] = true
		}
		if names[a.Username] {
			return errors.New("это имя пользователя уже занято")
		}
		cost, err := bcrypt.Cost([]byte(a.Hash))
		if a.ID == "" || ids[a.ID] || !hashRE.MatchString(a.Hash) || err != nil || cost < passwordCost {
			return errInvalidFile
		}
		ids[a.ID], names[a.Username] = true, true
		grants := make(map[string]bool)
		for _, grant := range a.Grants {
			if grant == "" || strings.ContainsAny(grant, "\x00\r\n") || grants[grant] {
				return errors.New("проверьте список доступных подключений")
			}
			grants[grant] = true
		}
		if a.Admin && !a.Disabled {
			hasAdmin = true
		}
	}
	if !hasAdmin {
		return errAdmin
	}
	return nil
}

func checkPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("укажите абсолютный путь к файлу локальных пользователей")
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 {
		return errors.New("нужен каталог пользователей без права записи для группы и остальных")
	}
	return nil
}

func read(path string) (database, error) {
	if err := checkPath(path); err != nil {
		return database{}, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > fileLimit {
		return database{}, errors.New("нужен обычный файл локальных пользователей с доступом только владельцу")
	}
	f, err := os.Open(path)
	if err != nil {
		return database{}, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || current.Mode().Perm()&0077 != 0 {
		return database{}, errInvalidFile
	}
	var data database
	dec := json.NewDecoder(io.LimitReader(f, fileLimit+1))
	dec.DisallowUnknownFields()
	if dec.Decode(&data) != nil || dec.Decode(new(any)) != io.EOF {
		return database{}, errInvalidFile
	}
	return data, data.validate()
}

// Serialize the final revision check and rename across Store handles opened
// by this process. A deployment has a single control service per user file.
var installMu sync.Mutex

func write(path string, data database, previous string) error {
	if err := checkPath(path); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".mayak-users-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(data); err == nil {
		if size, statErr := f.Stat(); statErr != nil || size.Size() > fileLimit {
			err = errInvalidFile
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if previous == "" {
		// Link publishes the complete file without replacing an existing
		// file or symlink, even if another local-init runs concurrently.
		return os.Link(f.Name(), path)
	}
	installMu.Lock()
	defer installMu.Unlock()
	current, err := read(path)
	if err != nil {
		return err
	}
	if current.Revision != previous {
		return ErrConflict
	}
	return os.Rename(f.Name(), path)
}
