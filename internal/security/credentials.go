package security

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var consoleUsername = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,63}$`)

func ValidateUsername(name string) error {
	if !consoleUsername.MatchString(name) {
		return errors.New("用户名需为 1–64 位字母、数字或 _.@-")
	}
	return nil
}
func ValidateNodeName(name string) error {
	if !utf8.ValidString(name) || strings.TrimSpace(name) != name || len(name) == 0 || len(name) > 100 || strings.ContainsFunc(name, unicode.IsControl) {
		return errors.New("节点名称需为 1–100 字节，不能包含控制字符或首尾空格")
	}
	return nil
}
func PasswordHash(password string) (string, string, error) {
	if len(password) < 12 || len(password) > 256 || strings.TrimSpace(password) == "" {
		return "", "", errors.New("密码需为 12–256 字节")
	}
	salt := hex.EncodeToString(RandomBytes(16))
	key, err := pbkdf2.Key(sha256.New, password, []byte(salt), 210000, 32)
	return salt, hex.EncodeToString(key), err
}
