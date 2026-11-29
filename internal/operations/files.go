package operations

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"stunturn/internal/httpx"
	"stunturn/internal/security"
)

func ValidatePath(value string) (string, error) {
	if value == "" {
		value = "."
	}
	if strings.Contains(value, "\\") || strings.ContainsRune(value, 0) || !filepath.IsLocal(value) || len(value) > 4096 {
		return "", errors.New("请使用收发目录内的相对路径")
	}
	for _, part := range strings.Split(value, "/") {
		if part == ".." || strings.HasPrefix(part, ".upload-") {
			return "", errors.New("路径不可用")
		}
	}
	return path.Clean(value), nil
}

func (o *Node) upload(w http.ResponseWriter, r *http.Request, root *os.Root, name string) {
	if name == "." || r.ContentLength > MaxFileBytes {
		httpx.Error(w, 413, errors.New("单文件上限为 512 MiB"))
		return
	}
	// Open the parent through os.Root, then use its directory FD for an atomic,
	// no-replace commit. No path re-resolution or clobbering of existing files.
	dir, err := root.Open(path.Dir(name))
	if err != nil {
		httpx.Error(w, 400, errors.New("目标目录不存在"))
		return
	}
	defer dir.Close()
	tmp := ".upload-" + security.RandomID()
	fd, err := unix.Openat(int(dir.Fd()), tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		httpx.Error(w, 400, errors.New("目标目录不可写"))
		return
	}
	defer unix.Unlinkat(int(dir.Fd()), tmp, 0)
	f := os.NewFile(uintptr(fd), tmp)
	defer f.Close()
	digest := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, digest), http.MaxBytesReader(w, r.Body, MaxFileBytes))
	if err != nil || r.Context().Err() != nil || (r.ContentLength >= 0 && n != r.ContentLength) {
		httpx.Error(w, 400, errors.New("上传中断或超过 512 MiB，未保存文件"))
		return
	}
	if err = f.Sync(); err != nil {
		httpx.Error(w, 500, errors.New("写入失败"))
		return
	}
	if err = unix.Linkat(int(dir.Fd()), tmp, int(dir.Fd()), path.Base(name), 0); err != nil {
		httpx.Error(w, 409, errors.New("保存失败：目标已存在或目录不可写，请换一个文件名"))
		return
	}
	_ = dir.Sync()
	httpx.Reply(w, 201, map[string]any{"bytes": n, "sha256": hex.EncodeToString(digest.Sum(nil)), "path": name})
}
