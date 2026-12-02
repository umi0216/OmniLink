package cli

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
	"stunturn/internal/app"
	"stunturn/internal/cluster"
	"stunturn/internal/security"
)

type initialization struct{ Config, StateDir, Listen, Username, Password, Name, RaftMemberID string }

func initCommand(args []string) error {
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	config := flags.String("config", "/etc/omnilink/node.json", "new node configuration")
	state := flags.String("state-dir", "/var/lib/omnilink", "new private state directory")
	listen := flags.String("listen", "0.0.0.0:18443", "node panel listener")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if _, err := os.Lstat(*config); err == nil {
		return errors.New("已初始化，拒绝覆盖；请在面板修改账号与节点名称")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("初始化需要交互终端；请在 Linux Shell 中运行，SSH 使用 -t")
	}
	defer tty.Close()
	fd := int(tty.Fd())
	original, err := term.GetState(fd)
	if err != nil {
		return err
	}
	defer term.Restore(fd, original)
	signals := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	defer close(done)
	go func() {
		select {
		case <-signals:
			term.Restore(fd, original)
			fmt.Fprintln(tty, "\n初始化已取消")
			os.Exit(130)
		case <-done:
		}
	}()
	reader := bufio.NewReader(tty)
	prompt := func(label, defaultValue string) (string, error) {
		fmt.Fprintf(tty, "%s [%s]: ", label, defaultValue)
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			line = defaultValue
		}
		return line, nil
	}
	fmt.Fprintln(tty, "OmniLink · 首次初始化")
	username, err := prompt("用户名", "admin")
	if err != nil {
		return err
	}
	if err = security.ValidateUsername(username); err != nil {
		return err
	}
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "omnilink-node"
	}
	name, err := prompt("本节点名称", hostname)
	if err != nil {
		return err
	}
	if err = security.ValidateNodeName(name); err != nil {
		return err
	}
	var idEntropy [8]byte
	if _, err = rand.Read(idEntropy[:]); err != nil {
		return err
	}
	fmt.Fprintln(tty, "Raft ID 仅在参与控制面时使用；小写字母开头，可含数字和连字符。")
	var memberID string
	for {
		memberID, err = prompt("Raft 成员 ID", "node-"+hex.EncodeToString(idEntropy[:]))
		if err != nil {
			return err
		}
		if err = cluster.ValidateMemberID(memberID); err == nil {
			break
		}
		fmt.Fprintln(tty, err)
	}
	fmt.Fprint(tty, "密码（至少 12 字节，不回显）: ")
	password, err := term.ReadPassword(fd)
	fmt.Fprintln(tty)
	if err != nil {
		return err
	}
	fmt.Fprint(tty, "再次输入密码: ")
	confirmation, err := term.ReadPassword(fd)
	fmt.Fprintln(tty)
	if err != nil {
		return err
	}
	if string(password) != string(confirmation) {
		return errors.New("两次密码不一致，未初始化")
	}
	if err = initialize(initialization{*config, *state, *listen, username, string(password), name, memberID}); err != nil {
		return err
	}
	fmt.Fprintf(tty, "初始化完成。启动 OmniLink 服务后访问 HTTPS 面板，监听 %s。\n", *listen)
	fmt.Fprintln(tty, "初始证书为自签名；登录后可在面板访问设置中配置域名证书。")
	return nil
}

// Publish the config last. An interrupted initialization can never expose a
// default-password panel. Existing configurations and state are never replaced.
func initialize(in initialization) (err error) {
	if err = cluster.ValidateMemberID(in.RaftMemberID); err != nil {
		return err
	}
	if err = security.ValidateUsername(in.Username); err != nil {
		return err
	}
	if err = security.ValidateNodeName(in.Name); err != nil {
		return err
	}
	salt, hash, err := security.PasswordHash(in.Password)
	if err != nil {
		return err
	}
	host, port, e := net.SplitHostPort(in.Listen)
	n, e2 := strconv.Atoi(port)
	if e != nil || e2 != nil || n < 1024 || n > 65535 || (host != "" && net.ParseIP(host) == nil) {
		return errors.New("面板需使用有效 IP 和 1024–65535 端口")
	}
	in.Config, err = filepath.Abs(in.Config)
	if err != nil {
		return err
	}
	in.StateDir, err = filepath.Abs(in.StateDir)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(in.Config), 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(in.Config+".init.lock", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	lock.Close()
	defer os.Remove(in.Config + ".init.lock")
	if _, err = os.Lstat(in.Config); !errors.Is(err, os.ErrNotExist) {
		return errors.New("配置已存在，拒绝覆盖")
	}
	if err = os.MkdirAll(in.StateDir, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(in.StateDir)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("状态目录非空，拒绝覆盖已有节点")
	}
	probe, err := net.Listen("tcp", in.Listen)
	if err != nil {
		return fmt.Errorf("面板端口不可用: %w", err)
	}
	probe.Close()
	var created []string
	defer func() {
		if err != nil {
			for _, p := range created {
				_ = os.Remove(p)
			}
		}
	}()
	write := func(path string, data []byte) error {
		f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		created = append(created, path)
		_, e = f.Write(data)
		if e == nil {
			e = f.Sync()
		}
		closeErr := f.Close()
		if e == nil {
			e = closeErr
		}
		return e
	}
	writeJSON := func(path string, v any) error {
		b, e := json.MarshalIndent(v, "", "  ")
		if e != nil {
			return e
		}
		return write(path, append(b, '\n'))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "OmniLink node"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}}
	if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
		cert.IPAddresses = append(cert.IPAddresses, ip)
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	crtPath, keyPath := filepath.Join(in.StateDir, "identity.crt"), filepath.Join(in.StateDir, "identity.key")
	if err = write(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return err
	}
	if err = write(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return err
	}
	accountPath := filepath.Join(in.StateDir, "console-account.json")
	if err = writeJSON(accountPath, map[string]any{"schema": 1, "username": in.Username, "password_salt": salt, "password_hash": hash}); err != nil {
		return err
	}
	_, identity, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	statePath := filepath.Join(in.StateDir, "node-state.json")
	if err = writeJSON(statePath, map[string]any{"identity_key": identity, "name": in.Name}); err != nil {
		return err
	}
	c := app.NodeConfig{RaftMemberID: in.RaftMemberID, SchemaVersion: 2, Roles: []string{"agent", "gateway"}, Local: app.ClientConfig{Listen: in.Listen, StatePath: statePath, Certificate: crtPath, PrivateKey: keyPath, Username: in.Username, AccountPath: accountPath, PasswordSalt: salt, PasswordHash: hash}}
	if err = writeJSON(in.Config, c); err != nil {
		return err
	}
	for _, dir := range []string{in.StateDir, filepath.Dir(in.Config)} {
		f, e := os.Open(dir)
		if e != nil {
			return e
		}
		e = f.Sync()
		f.Close()
		if e != nil {
			return e
		}
	}
	return nil
}
