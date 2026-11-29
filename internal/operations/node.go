package operations

// Operations deliberately run as the existing service user, never via sudo.
import (
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"stunturn/internal/httpx"
)

const MaxFileBytes int64 = 512 << 20

type Node struct {
	config Config
	shells chan struct{}
	files  chan struct{}
}

func New(c Config) (*Node, error) {
	if !c.Enabled {
		return nil, nil
	}
	if os.Geteuid() == 0 {
		return nil, errors.New("remote operations require a non-root service account")
	}
	if !filepath.IsAbs(c.Directory) || filepath.Clean(c.Directory) == "/" {
		return nil, errors.New("operations.directory must be a dedicated absolute directory")
	}
	if err := os.MkdirAll(c.Directory, 0700); err != nil {
		return nil, err
	}
	return &Node{config: c, shells: make(chan struct{}, 2), files: make(chan struct{}, 4)}, nil
}
func (o *Node) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if o == nil {
		httpx.Reply(w, 409, map[string]string{"error": "节点尚未启用远程操作，请配置 operations.enabled 和独立 directory"})
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/operations/")
	if action == "info" && r.Method == "GET" {
		httpx.Reply(w, 200, map[string]any{"enabled": true, "uid": os.Geteuid(), "directory": o.config.Directory, "max_file_bytes": MaxFileBytes, "max_shells": 2})
		return
	}
	if action == "shell" && r.Method == "GET" {
		o.shell(w, r)
		return
	}
	if !((action == "files" && r.Method == "GET") || (action == "file" && (r.Method == "GET" || r.Method == "PUT")) || (action == "directory" && r.Method == "POST")) {
		http.NotFound(w, r)
		return
	}
	select {
	case o.files <- struct{}{}:
		defer func() { <-o.files }()
	default:
		httpx.Reply(w, 429, map[string]string{"error": "节点文件任务已满，请稍后重试"})
		return
	}
	name, err := ValidatePath(r.URL.Query().Get("path"))
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	root, err := os.OpenRoot(o.config.Directory)
	if err != nil {
		httpx.Error(w, 500, errors.New("收发目录不可用"))
		return
	}
	defer root.Close()
	if action == "directory" {
		if err = root.Mkdir(name, 0700); err != nil {
			httpx.Error(w, 409, errors.New("无法创建目录，路径可能已存在"))
			return
		}
		httpx.Reply(w, 201, map[string]bool{"ok": true})
		return
	}
	if action == "file" && r.Method == "PUT" {
		o.upload(w, r, root, name)
		return
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		httpx.Error(w, 404, errors.New("文件不存在或不可访问"))
		return
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		httpx.Error(w, 400, errors.New("无法读取文件信息"))
		return
	}
	if action == "files" {
		if !stat.IsDir() {
			httpx.Error(w, 400, errors.New("请选择目录"))
			return
		}
		entries, err := f.ReadDir(1001)
		if err != nil && err != io.EOF {
			httpx.Error(w, 400, errors.New("无法读取目录"))
			return
		}
		truncated := len(entries) > 1000
		if truncated {
			entries = entries[:1000]
		}
		items := []map[string]any{}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".upload-") {
				continue
			}
			i, err := e.Info()
			if err != nil {
				continue
			}
			items = append(items, map[string]any{"name": e.Name(), "directory": i.IsDir(), "regular": i.Mode().IsRegular(), "size": i.Size(), "modified": i.ModTime()})
		}
		httpx.Reply(w, 200, map[string]any{"path": name, "entries": items, "truncated": truncated})
		return
	}
	if !stat.Mode().IsRegular() || stat.Size() > MaxFileBytes {
		httpx.Error(w, 400, errors.New("只允许下载不超过 512 MiB 的普通文件"))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(name)}))
	w.Header().Set("Content-Length", strconv.FormatInt(stat.Size(), 10))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.CopyN(w, f, stat.Size())
}
