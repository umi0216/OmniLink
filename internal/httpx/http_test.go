package httpx

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPartialControlBodyDeadline(t *testing.T) {
	done := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v map[string]string
		err := decodeWithin(w, r, &v, 100*time.Millisecond)
		done <- err
		if err != nil {
			Error(w, 400, err)
			return
		}
		Reply(w, 200, v)
	}))
	defer server.Close()
	c, err := net.DialTimeout("tcp", strings.TrimPrefix(server.URL, "http://"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: local\r\nContent-Length: 10000\r\nConnection: close\r\n\r\n{\"x\":\"")
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("partial JSON accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("partial body did not expire")
	}
	response, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 400 {
		t.Fatal(response.Status)
	}
	// A stalled connection must not prevent a complete report from another node.
	response, err = server.Client().Post(server.URL, "application/json", strings.NewReader(`{"x":"ok"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal(response.Status)
	}
}
