package operations

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/creack/pty"
	"golang.org/x/sys/unix"

	"stunturn/internal/httpx"
)

func (o *Node) shell(w http.ResponseWriter, r *http.Request) {
	select {
	case o.shells <- struct{}{}:
		defer func() { <-o.shells }()
	default:
		httpx.Reply(w, 429, map[string]string{"error": "每节点最多两个 Shell 会话"})
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(64 << 10)
	ctx, cancel := context.WithTimeout(r.Context(), time.Hour)
	defer cancel()
	cmd := exec.Command("/bin/bash", "--noprofile", "--norc", "-i")
	cmd.Dir = o.config.Directory
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + o.config.Directory, "TERM=xterm-256color", "LANG=C.UTF-8", "HISTFILE=/dev/null", "PS1=\\u@\\h:\\w\\$ "}
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 24, Cols: 100})
	if err != nil {
		_ = c.Close(websocket.StatusInternalError, "无法启动 Shell")
		return
	}
	// A blocking PTY read may survive Close until the slave exits. Terminate
	// its foreground job and shell before waiting for the output goroutine.
	var stopOnce sync.Once
	stopProcess := func() {
		stopOnce.Do(func() {
			if pgid, err := unix.IoctlGetInt(int(f.Fd()), unix.TIOCGPGRP); err == nil && pgid > 0 && pgid != syscall.Getpgrp() {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = f.Close()
		})
	}
	go func() { <-ctx.Done(); stopProcess() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		buf := make([]byte, 16<<10)
		for {
			n, e := f.Read(buf)
			if n > 0 {
				if c.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
					return
				}
			}
			if e != nil {
				return
			}
		}
	}()
	defer func() { cancel(); stopProcess(); _ = cmd.Wait(); <-done }()
	// The node transport owns link liveness. Do not add a second ping deadline
	// inside a stream sharing bandwidth with file transfers; the gateway keeps
	// the browser leg alive and closes this stream on logout/disconnection.

	for {
		kind, data, err := c.Read(ctx)
		if err != nil {
			break
		}
		if kind == websocket.MessageBinary {
			if _, err = f.Write(data); err != nil {
				break
			}
			continue
		}
		var size struct {
			Cols uint16 `json:"cols"`
			Rows uint16 `json:"rows"`
		}
		if json.Unmarshal(data, &size) != nil || size.Cols < 2 || size.Rows < 2 || size.Cols > 500 || size.Rows > 200 {
			continue
		}
		_ = pty.Setsize(f, &pty.Winsize{Cols: size.Cols, Rows: size.Rows})
	}
	cancel()
	stopProcess()
	_ = c.Close(websocket.StatusNormalClosure, fmt.Sprintf("Shell closed (uid %d)", os.Geteuid()))
}
