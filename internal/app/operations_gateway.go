package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"

	"stunturn/internal/httpx"
	"stunturn/internal/operations"
	"stunturn/internal/security"
)

func (g *Gateway) operationAudit(action, detail string) {
	_ = g.store.updateExecution(func(d *DiskState) error { audit(d, action, detail); return nil })
}
func (g *Gateway) operationRequest(ctx context.Context, id, method, action, query string, body io.Reader, length int64) (*http.Response, error) {
	p, ok := g.nodePolicies()[id]
	if !ok {
		return nil, errors.New("接入节点不存在")
	}
	u, err := nodeURL(p)
	if err != nil {
		return nil, err
	}
	u.Path = "/operations/" + action
	u.RawQuery = query
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = length
	req.Header.Set(tunnelTokenHeader, p.Token)
	return (&http.Client{Transport: g.nodeTransport(id, p), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
}
func (g *Gateway) operations(w http.ResponseWriter, r *http.Request) {
	s, ok := g.auth.get(r)
	if !ok {
		httpx.Error(w, 401, errors.New("请先登录"))
		return
	}
	if !sameOrigin(r) || (r.Method != "GET" && !security.TokenOK(r.Header.Get("X-CSRF-Token"), s.CSRF)) {
		httpx.Error(w, 403, errors.New("请求验证失败"))
		return
	}
	if g.plane != nil && g.plane.active {
		if err := g.plane.prepare(); err != nil {
			httpx.Error(w, 503, err)
			return
		}
	}
	id, action := r.PathValue("id"), r.PathValue("action")
	if action == "shell" && r.Method == "GET" {
		g.operationShell(w, r, s)
		return
	}
	if action == "copy" && r.Method == "POST" {
		g.operationCopy(w, r, id)
		return
	}
	if !((action == "info" || action == "files" || action == "file") && r.Method == "GET" || action == "file" && r.Method == "PUT" || action == "directory" && r.Method == "POST") {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	// Revoke active transfers on logout, session expiry, or node removal.
	go g.watchOperation(ctx, cancel, r, id, s.CSRF)
	name, err := operations.ValidatePath(r.URL.Query().Get("path"))
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, operations.MaxFileBytes)
	resp, err := g.operationRequest(ctx, id, r.Method, action, url.Values{"path": {name}}.Encode(), r.Body, r.ContentLength)
	if err != nil {
		httpx.Error(w, 502, errors.New("节点连接中断或当前路径不可用"))
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Content-Length", "Content-Disposition"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, copyErr := io.Copy(w, resp.Body)
	if action == "file" || action == "directory" {
		outcome := "完成"
		if resp.StatusCode >= 300 || copyErr != nil {
			outcome = "失败/中断"
		}
		g.operationAudit("operation.file", id+" "+r.Method+" "+name+" "+outcome)
	}
}
func (g *Gateway) watchOperation(ctx context.Context, cancel context.CancelFunc, r *http.Request, id, csrf string) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s, ok := g.auth.get(r)
			_, exists := g.nodePolicies()[id]
			if !ok || !exists || !security.TokenOK(s.CSRF, csrf) {
				cancel()
				return
			}
		}
	}
}
func (g *Gateway) operationShell(w http.ResponseWriter, r *http.Request, s session) {
	// Browser WebSockets cannot set X-CSRF-Token. Authenticate the first frame
	// before opening any node stream or process; never put secrets in URLs.
	if r.Header.Get("Origin") != "https://"+r.Host {
		httpx.Error(w, 403, errors.New("终端来源验证失败"))
		return
	}
	front, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer front.CloseNow()
	front.SetReadLimit(64 << 10)
	ctx, cancel := context.WithTimeout(r.Context(), time.Hour)
	defer cancel()
	authCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	_, data, err := front.Read(authCtx)
	stop()
	var first struct {
		CSRF string `json:"csrf_token"`
	}
	if err != nil || json.Unmarshal(data, &first) != nil || !security.TokenOK(first.CSRF, s.CSRF) {
		_ = front.Close(websocket.StatusPolicyViolation, "终端验证失败")
		return
	}
	id := r.PathValue("id")
	p, ok := g.nodePolicies()[id]
	if !ok {
		_ = front.Close(websocket.StatusPolicyViolation, "节点不存在")
		return
	}
	u, err := nodeURL(p)
	if err != nil {
		return
	}
	u.Scheme = "ws"
	u.Path = "/operations/shell"
	dialCtx, stop := context.WithTimeout(ctx, 15*time.Second)
	back, resp, err := websocket.Dial(dialCtx, u.String(), &websocket.DialOptions{HTTPClient: &http.Client{Transport: g.nodeTransport(id, p)}, HTTPHeader: http.Header{tunnelTokenHeader: {p.Token}}})
	stop()
	if err != nil {
		message := "节点终端不可用，请检查节点远程操作配置"
		if resp != nil && resp.StatusCode == 429 {
			message = "节点终端会话已满"
		}
		_ = front.Close(websocket.StatusPolicyViolation, message)
		return
	}
	defer back.CloseNow()
	back.SetReadLimit(64 << 10)
	g.operationAudit("operation.shell.open", id)
	defer g.operationAudit("operation.shell.close", id)
	go g.watchOperation(ctx, cancel, r, id, s.CSRF)
	// Keep the browser leg alive independently of the node-side ping loop.
	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				pingCtx, stop := context.WithTimeout(ctx, 60*time.Second)
				err := front.Ping(pingCtx)
				stop()
				if err != nil {
					if ctx.Err() == nil {
						slog.Warn("terminal heartbeat failed", "leg", "browser", "error", err)
					}
					cancel()
					return
				}
			}
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		for {
			kind, data, err := back.Read(ctx)
			if err != nil {
				return
			}
			if front.Write(ctx, kind, data) != nil {
				return
			}
		}
	}()
	for {
		kind, data, err := front.Read(ctx)
		if err != nil {
			break
		}
		if back.Write(ctx, kind, data) != nil {
			break
		}
	}
	cancel()
	_ = back.CloseNow()
	<-done
	_ = front.Close(websocket.StatusNormalClosure, "终端连接已结束")
}
func (g *Gateway) operationCopy(w http.ResponseWriter, r *http.Request, source string) {
	var input struct {
		Target     string `json:"target_node"`
		SourcePath string `json:"source_path"`
		TargetPath string `json:"target_path"`
	}
	if err := httpx.Decode(w, r, &input); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	src, err := operations.ValidatePath(input.SourcePath)
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	dst, err := operations.ValidatePath(input.TargetPath)
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if _, ok := g.nodePolicies()[input.Target]; !ok {
		httpx.Error(w, 404, errors.New("目标节点不存在"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	s, _ := g.auth.get(r)
	go g.watchOperation(ctx, cancel, r, source, s.CSRF)
	go g.watchOperation(ctx, cancel, r, input.Target, s.CSRF)
	from, err := g.operationRequest(ctx, source, "GET", "file", url.Values{"path": {src}}.Encode(), nil, 0)
	if err != nil {
		httpx.Error(w, 502, errors.New("源节点不可达"))
		return
	}
	defer from.Body.Close()
	if from.StatusCode != 200 || from.ContentLength < 0 || from.ContentLength > operations.MaxFileBytes {
		httpx.Error(w, 400, errors.New("源文件不可读取或超过限制"))
		return
	}
	to, err := g.operationRequest(ctx, input.Target, "PUT", "file", url.Values{"path": {dst}}.Encode(), io.LimitReader(from.Body, operations.MaxFileBytes+1), from.ContentLength)
	outcome := "失败"
	defer func() {
		g.operationAudit("operation.copy", strings.Join([]string{source, src, "→", input.Target, dst, outcome}, " "))
	}()
	if err != nil {
		httpx.Error(w, 502, errors.New("复制中断，目标文件未提交"))
		return
	}
	defer to.Body.Close()
	if to.StatusCode == 201 {
		outcome = "完成"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(to.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(to.Body, 64<<10))
}
