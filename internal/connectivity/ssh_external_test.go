package connectivity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"stunturn/internal/transport/stream"
)

// Verify standard SSH direct-tcpip interoperability using the system client,
// pinned ephemeral host keys, and only loopback listeners owned by this test.
func TestSSHOpenSSHDirectTCPInterop(t *testing.T) {
	binary, e := exec.LookPath("ssh")
	if e != nil {
		t.Skip("OpenSSH client unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, _ := ssh.NewSignerFromKey(private)
	clientKey := &SSHKey{signer: signer}
	serverKey, _ := NewSSHKey()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "identity")
	hostPath := filepath.Join(dir, "known_hosts")
	der, e := x509.MarshalPKCS8PrivateKey(private)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	if e = os.WriteFile(hostPath, append([]byte("["+host+"]:"+port+" "), ssh.MarshalAuthorizedKey(serverKey.signer.PublicKey())...), 0600); e != nil {
		t.Fatal(e)
	}
	target, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer target.Close()
	echoDone := make(chan struct{})
	go func() {
		defer close(echoDone)
		c, e := target.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	defer func() { target.Close(); <-echoDone }()
	done := make(chan error, 1)
	go func() {
		c, e := listener.Accept()
		if e != nil {
			done <- e
			return
		}
		defer c.Close()
		done <- ServeSSH(ctx, c, serverKey, clientKey.Public(), StreamServiceOptions{Current: func() error { return nil }, Dial: func(ctx context.Context, address string) (net.Conn, error) {
			if address != "service.example:443" {
				return nil, errors.New("denied")
			}
			c, e := (&net.Dialer{}).DialContext(ctx, "tcp", target.Addr().String())
			if e != nil {
				return nil, e
			}
			return stream.Guard(ctx, c, func() error { return nil }, nil), nil
		}})
	}()
	defer func() { cancel(); listener.Close(); <-done }()
	command := exec.CommandContext(ctx, binary, "-F", "/dev/null", "-T", "-o", "UserKnownHostsFile="+hostPath, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5", "-p", port, "-l", "omnilink", "-i", keyPath, "-W", "service.example:443", host)
	payload := bytes.Repeat([]byte("standard-ssh-stream\n"), 1024)
	command.Stdin = bytes.NewReader(payload)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, e := command.Output()
	if e != nil {
		t.Fatalf("OpenSSH interoperability: %v: %s", e, stderr.String())
	}
	if !bytes.Equal(output, payload) {
		t.Fatalf("OpenSSH payload mismatch: %d/%d", len(output), len(payload))
	}
}
