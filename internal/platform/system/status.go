// Package system inspects host networking without changing it or elevating privileges.
package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Interface struct {
	Name      string   `json:"name"`
	Index     int      `json:"index"`
	MAC       string   `json:"mac"`
	MTU       int      `json:"mtu"`
	Up        bool     `json:"up"`
	Kind      string   `json:"kind"`
	Addresses []string `json:"addresses"`
}
type Result struct {
	Available bool            `json:"available"`
	Data      json.RawMessage `json:"data,omitempty"`
	Error     string          `json:"error,omitempty"`
}
type Snapshot struct {
	At             time.Time   `json:"at"`
	Interfaces     []Interface `json:"interfaces"`
	InterfaceError string      `json:"interface_error,omitempty"`
	TUNDevice      bool        `json:"tun_device"`
	Routes4        Result      `json:"routes4"`
	Routes6        Result      `json:"routes6"`
	Rules4         Result      `json:"rules4"`
	Rules6         Result      `json:"rules6"`
	Firewall       Result      `json:"firewall"`
	ReadOnly       bool        `json:"read_only"`
}
type boundedOutput struct{ buffer bytes.Buffer }

func (b *boundedOutput) Len() int       { return b.buffer.Len() }
func (b *boundedOutput) Bytes() []byte  { return b.buffer.Bytes() }
func (b *boundedOutput) String() string { return b.buffer.String() }

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 1<<20 {
		return 0, errors.New("output limit exceeded")
	}
	return b.buffer.Write(p)
}
func query(parent context.Context, name string, args ...string) Result {
	executable, e := exec.LookPath(name)
	if e != nil {
		return Result{Error: "工具未安装"}
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...)
	var stdout, stderr boundedOutput
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 200 * time.Millisecond
	if e = cmd.Run(); e != nil {
		message := "读取失败"
		if ctx.Err() != nil {
			message = "读取超时"
		} else if strings.Contains(strings.ToLower(stderr.String()), "permi") || strings.Contains(strings.ToLower(stderr.String()), "root") {
			message = "需要系统读取权限"
		}
		return Result{Error: message}
	}
	if !json.Valid(stdout.Bytes()) {
		return Result{Error: "无法解析系统输出"}
	}
	return Result{Available: true, Data: append(json.RawMessage{}, stdout.Bytes()...)}
}

// ReadFirewall executes one fixed, bounded, read-only command. It accepts no
// caller-supplied executable, arguments, namespace or file path.
func ReadFirewall(ctx context.Context) Result {
	return query(ctx, "nft", "-j", "list", "ruleset")
}

func Read(ctx context.Context) Snapshot { return ReadWithFirewall(ctx, ReadFirewall) }

// ReadWithFirewall lets the unprivileged application obtain the privileged
// firewall snapshot through its authenticated local network helper.
func ReadWithFirewall(ctx context.Context, firewall func(context.Context) Result) Snapshot {
	s := Snapshot{At: time.Now().UTC(), Interfaces: []Interface{}, ReadOnly: true}
	if st, e := os.Stat("/dev/net/tun"); e == nil {
		s.TUNDevice = st.Mode()&os.ModeDevice != 0
	}
	list, e := net.Interfaces()
	if e != nil {
		s.InterfaceError = "无法读取接口"
	}
	for _, n := range list {
		kind := "网络接口"
		if n.Flags&net.FlagLoopback != 0 {
			kind = "loopback"
		} else if _, e := os.Stat(filepath.Join("/sys/class/net", n.Name, "bridge")); e == nil {
			kind = "bridge"
		} else if b, e := os.ReadFile(filepath.Join("/sys/class/net", n.Name, "tun_flags")); e == nil {
			flags, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 0, 64)
			if flags&2 != 0 {
				kind = "tap"
			} else {
				kind = "tun"
			}
		}
		addresses := []string{}
		if a, e := n.Addrs(); e == nil {
			for _, v := range a {
				addresses = append(addresses, v.String())
			}
		}
		s.Interfaces = append(s.Interfaces, Interface{Name: n.Name, Index: n.Index, MAC: n.HardwareAddr.String(), MTU: n.MTU, Up: n.Flags&net.FlagUp != 0, Kind: kind, Addresses: addresses})
	}
	s.Routes4 = query(ctx, "ip", "-j", "-4", "route", "show", "table", "all")
	s.Routes6 = query(ctx, "ip", "-j", "-6", "route", "show", "table", "all")
	s.Rules4 = query(ctx, "ip", "-j", "-4", "rule", "show")
	s.Rules6 = query(ctx, "ip", "-j", "-6", "rule", "show")
	s.Firewall = firewall(ctx)
	return s
}
