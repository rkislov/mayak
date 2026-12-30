// Package localuser stores Mayak accounts independently of SSH target credentials.
package localuser

import (
	"crypto/rand"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

const passwordCost = 12

var (
	ErrConflict = errors.New("список пользователей уже изменён. Обновите страницу")
	usernameRE  = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)
	errUsername = errors.New("укажите имя длиной от 1 до 64 символов из строчных латинских букв, цифр, точки, дефиса и подчёркивания")
	errAdmin    = errors.New("должен остаться хотя бы один действующий администратор")
)

// ID changes on every edit so an existing session cannot inherit new grants.
// Grants identify SSH publication versions, never hosts or target accounts.
type User struct {
	ID       string   `json:"id"`
	Username string   `json:"username"`
	Admin    bool     `json:"admin"`
	Disabled bool     `json:"disabled"`
	Grants   []string `json:"grants"`
}

func (u User) clone() User {
	u.Grants = slices.Clone(u.Grants)
	return u
}

type List struct {
	Revision string `json:"revision"`
	Users    []User `json:"users"`
}

type Edit struct {
	Revision string   `json:"revision"`
	ID       string   `json:"id"`
	Username string   `json:"username"`
	Password string   `json:"password"`
	Admin    bool     `json:"admin"`
	Disabled bool     `json:"disabled"`
	Remove   bool     `json:"remove"`
	Grants   []string `json:"grants"`
}

type Store struct {
	path  string
	dummy string
	// Serialize writers, keeping the previous snapshot readable during
	// password hashing and disk I/O. Published snapshots are immutable.
	edit sync.Mutex
	mu   sync.RWMutex
	data database
}

func validPassword(password string) bool {
	return len(password) >= 12 && len(password) <= 72 && !strings.ContainsAny(password, "\x00\r\n")
}

func hashPassword(password string) (string, error) {
	if !validPassword(password) {
		return "", errors.New("введите пароль одной строкой от 12 до 72 байт")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), passwordCost)
	return string(hash), err
}

// Init installs the first administrator, atomically refusing existing paths.
func Init(path, username, password string) error {
	if !usernameRE.MatchString(username) {
		return errUsername
	}
	if err := checkPath(path); err != nil {
		return err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	admin := User{ID: rand.Text(), Username: username, Admin: true, Grants: []string{}}
	return write(path, database{Revision: rand.Text(), Users: []account{{User: admin, Hash: hash}}}, "")
}

// Generate once before accepting logins so the first unknown user also
// incurs a single password comparison. The dummy hash can never grant access.
var dummyHash = sync.OnceValues(func() (string, error) { return hashPassword(rand.Text()) })

func Open(path string) (*Store, error) {
	data, err := read(path)
	if err != nil {
		return nil, err
	}
	dummy, err := dummyHash()
	if err != nil {
		return nil, err
	}
	return &Store{path: path, dummy: dummy, data: data}, nil
}

func (s *Store) snapshot() database {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data
}

func (s *Store) Current(id string) (User, bool) {
	for _, a := range s.snapshot().Users {
		if a.ID == id && !a.Disabled {
			return a.User.clone(), true
		}
	}
	return User{}, false
}

func (s *Store) Verify(username, password string) (User, bool) {
	if !validPassword(password) {
		return User{}, false
	}
	hash, id := s.dummy, ""
	for _, a := range s.snapshot().Users {
		if a.Username == username && !a.Disabled {
			hash, id = a.Hash, a.ID
			break
		}
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || id == "" {
		return User{}, false
	}
	// Recheck after bcrypt in case an administrator revoked this session.
	return s.Current(id)
}

func (s *Store) List() List {
	data := s.snapshot()
	out := List{Revision: data.Revision, Users: make([]User, 0, len(data.Users))}
	for _, a := range data.Users {
		out.Users = append(out.Users, a.User.clone())
	}
	return out
}

func (s *Store) Edit(e Edit) error {
	s.edit.Lock()
	defer s.edit.Unlock()
	next := s.snapshot()
	if next.Revision != e.Revision {
		return ErrConflict
	}
	next.Users = slices.Clone(next.Users)
	index := slices.IndexFunc(next.Users, func(a account) bool { return a.ID == e.ID })
	if e.ID != "" && index < 0 {
		return errors.New("пользователь отсутствует или уже изменён")
	}
	if e.Remove {
		if index < 0 {
			return errors.New("выберите пользователя для удаления")
		}
		next.Users = slices.Delete(next.Users, index, index+1)
	} else {
		a := account{User: User{
			ID: rand.Text(), Username: e.Username, Admin: e.Admin, Disabled: e.Disabled,
			Grants: append([]string{}, e.Grants...),
		}}
		if index >= 0 {
			old := next.Users[index]
			if e.Username != "" && e.Username != old.Username {
				return errors.New("имя пользователя нельзя изменить")
			}
			a.Username, a.Hash = old.Username, old.Hash
		}
		if !usernameRE.MatchString(a.Username) {
			return errUsername
		}
		if index < 0 || e.Password != "" {
			hash, err := hashPassword(e.Password)
			if err != nil {
				return err
			}
			a.Hash = hash
		}
		if index < 0 {
			next.Users = append(next.Users, a)
		} else {
			next.Users[index] = a
		}
	}
	next.Revision = rand.Text()
	if err := next.validate(); err != nil {
		return err
	}
	if err := write(s.path, next, e.Revision); err != nil {
		return err
	}
	s.mu.Lock()
	s.data = next
	s.mu.Unlock()
	return nil
}
