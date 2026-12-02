package shuffle

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	gomemcache "github.com/bradfitz/gomemcache/memcache"
)

// fakeMemcached answers add and gets. With loseResponse it stores the next add
// but closes the connection instead of answering.
type fakeMemcached struct {
	listener     net.Listener
	mutex        sync.Mutex
	values       map[string]string
	conns        []net.Conn
	stopped      bool
	loseResponse bool
}

func startFakeMemcached(t *testing.T) *fakeMemcached {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeMemcached{listener: listener, values: map[string]string{}}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			f.mutex.Lock()
			f.conns = append(f.conns, conn)
			if f.stopped {
				conn.Close()
			}
			f.mutex.Unlock()
			go f.serve(conn)
		}
	}()
	t.Cleanup(f.stop)
	return f
}

func (f *fakeMemcached) stop() {
	f.listener.Close()
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.stopped = true
	for _, conn := range f.conns {
		conn.Close()
	}
}

func (f *fakeMemcached) serve(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(line)
		f.mutex.Lock()
		switch fields[0] {
		case "add":
			var size int
			fmt.Sscan(fields[4], &size)
			data := make([]byte, size+2)
			io.ReadFull(reader, data)
			if _, found := f.values[fields[1]]; found {
				io.WriteString(conn, "NOT_STORED\r\n")
				break
			}
			f.values[fields[1]] = string(data[:size])
			if f.loseResponse {
				f.loseResponse = false
				f.mutex.Unlock()
				return
			}
			io.WriteString(conn, "STORED\r\n")
		case "gets":
			if value, found := f.values[fields[1]]; found {
				fmt.Fprintf(conn, "VALUE %s 0 %d 1\r\n%s\r\n", fields[1], len(value), value)
			}
			io.WriteString(conn, "END\r\n")
		}
		f.mutex.Unlock()
	}
}

func claimItem(key, value string) *gomemcache.Item {
	return &gomemcache.Item{Key: key, Value: []byte(value), Expiration: 60}
}

func mustClaim(t *testing.T, client *shuffleMemcacheClient, key, value string, want bool) {
	t.Helper()
	claimed, err := client.Claim(claimItem(key, value))
	if err != nil || claimed != want {
		t.Fatalf("Claim(%s, %s) = %v, %v, want %v", key, value, claimed, err, want)
	}
}

// The name does not resolve when the client is created and for the first
// attempts, and points to a new server after a restart.
func TestMemcacheClaimFollowsDNS(t *testing.T) {
	first := startFakeMemcached(t)
	var mutex sync.Mutex
	target, lookups := "", 0
	setTarget := func(address string) {
		mutex.Lock()
		defer mutex.Unlock()
		target = address
	}

	client := newShuffleMemcacheClient("memcached.invalid:11211")
	client.servers[0].client.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		mutex.Lock()
		defer mutex.Unlock()
		if address != "memcached.invalid:11211" {
			t.Errorf("dialed %s, want the configured name", address)
		}
		if lookups++; lookups == 2 {
			target = first.listener.Addr().String()
		}
		if target == "" {
			return nil, &net.DNSError{Err: "no such host", Name: address, IsNotFound: true}
		}
		return net.Dial(network, target)
	}
	mustClaim(t, client, "one", "a", true)
	mustClaim(t, client, "one", "b", false)

	second := startFakeMemcached(t)
	setTarget(second.listener.Addr().String())
	first.stop()
	mustClaim(t, client, "two", "a", true)
}

func TestMemcacheClaimSurvivesLostResponse(t *testing.T) {
	server := startFakeMemcached(t)
	server.loseResponse = true
	client := newShuffleMemcacheClient(server.listener.Addr().String())
	mustClaim(t, client, "key", "a", true)
	mustClaim(t, client, "key", "b", false)
}

func TestMemcacheClaimGivesUp(t *testing.T) {
	old := claimRetryTime
	claimRetryTime = 300 * time.Millisecond
	defer func() { claimRetryTime = old }()

	server := startFakeMemcached(t)
	client := newShuffleMemcacheClient(server.listener.Addr().String())
	if _, err := client.Claim(claimItem("bad key", "a")); !errors.Is(err, gomemcache.ErrMalformedKey) {
		t.Fatalf("err = %v, want ErrMalformedKey", err)
	}
	server.stop()
	if claimed, err := client.Claim(claimItem("key", "a")); err == nil || claimed {
		t.Fatalf("Claim = %v, %v, want an error", claimed, err)
	}
}
