// Package dbeaver runs one isolated desktop per database session. Its only
// connection to the broker is a framed, bidirectional standard I/O stream.
package dbeaver

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
)

type Config struct {
	Podman string `json:"podman"`
	Image  string `json:"image"`
	FFmpeg string `json:"ffmpeg"`
}

var (
	imageID   = regexp.MustCompile(`^(sha256:)?[0-9a-f]{64}$`)
	sessionID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	keyCode   = regexp.MustCompile(`^(Key[A-Z]|Digit[0-9]|F([1-9]|1[0-2])|Backquote|Minus|Equal|Backspace|Tab|Bracket(Left|Right)|Enter|(Control|Shift|Alt)(Left|Right)|Semicolon|Quote|Backslash|Comma|Period|Slash|Space|CapsLock|Escape|Home|End|Insert|Delete|Page(Up|Down)|Arrow(Left|Right|Up|Down)|Numpad([0-9]|Enter|Subtract|Add|Divide|Multiply|Decimal)|NumLock)$`)
)

func (c Config) Validate() error {
	if !imageID.MatchString(c.Image) {
		return errors.New("DBeaver: нужен полный идентификатор образа Podman")
	}
	for _, path := range []string{c.Podman, c.FFmpeg} {
		if !filepath.IsAbs(path) {
			return errors.New("DBeaver: укажите абсолютные пути к Podman и FFmpeg")
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("DBeaver: не найден исполняемый файл Podman или FFmpeg")
		}
		if _, err := exec.LookPath(path); err != nil {
			return errors.New("DBeaver: нет прав на запуск Podman или FFmpeg")
		}
	}
	return nil
}

// Input carries physical US key codes, never composed text or clipboard data.
type Input struct {
	Type   string `json:"type"`
	X      int    `json:"x"`
	Y      int    `json:"y"`
	Button int    `json:"button"`
	Delta  int    `json:"delta"`
	Code   string `json:"code"`
}

func (in Input) Valid() bool {
	if in.X < 0 || in.X >= 1280 || in.Y < 0 || in.Y >= 800 {
		return false
	}
	switch in.Type {
	case "move":
		return in.Button == 0 && in.Delta == 0 && in.Code == ""
	case "down", "up":
		return in.Button >= 1 && in.Button <= 3 && in.Delta == 0 && in.Code == ""
	case "wheel":
		return in.Delta >= -5 && in.Delta <= 5 && in.Delta != 0 && in.Button == 0 && in.Code == ""
	case "keyDown", "keyUp":
		return in.Button == 0 && in.Delta == 0 && in.X == 0 && in.Y == 0 && keyCode.MatchString(in.Code)
	case "reset", "close":
		return in == (Input{Type: in.Type})
	default:
		return false
	}
}
