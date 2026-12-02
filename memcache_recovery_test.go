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
	"sync/atomic"
	"testing"
	"time"

	gomemcache "github.com/bradfitz/gomemcache/memcache"
)

// fakeMemcached answers add, set, gets and delete. With loseResponse it stores
// the next add but closes the connection instead of answering; the next hang
// commands get no answer. While frozen, commands wait and run later, even if the
// client is gone. setError is the answer to every set.
type fakeMemcached struct {
	listener     net.Listener
	mutex        sync.Mutex
	values       map[string]string
	conns        []net.Conn
	stopped      bool
	loseResponse bool
	hang         int
	frozen       chan struct{}
	setError     string
}

func (f *fakeMemcached) with(change func()) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	change()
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

func (f *fakeMemcached) freeze() {
	f.with(func() { f.frozen = make(chan struct{}) })
}

func (f *fakeMemcached) thaw() {
	f.with(func() {
		if f.frozen != nil {
			close(f.frozen)
			f.frozen = nil
		}
	})
}

func (f *fakeMemcached) stop() {
	f.thaw()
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
		var data []byte
		size := 0
		if fields[0] == "add" || fields[0] == "set" {
			fmt.Sscan(fields[4], &size)
			data = make([]byte, size+2)
			io.ReadFull(reader, data)
		}
		f.mutex.Lock()
		if frozen := f.frozen; frozen != nil {
			f.mutex.Unlock()
			<-frozen
			f.mutex.Lock()
		}
		if f.hang > 0 {
			f.hang--
			f.mutex.Unlock()
			continue
		}
		switch fields[0] {
		case "set":
			if f.setError != "" {
				io.WriteString(conn, f.setError+"\r\n")
				break
			}
			f.values[fields[1]] = string(data[:size])
			io.WriteString(conn, "STORED\r\n")
		case "delete":
			if _, found := f.values[fields[1]]; !found {
				io.WriteString(conn, "NOT_FOUND\r\n")
				break
			}
			delete(f.values, fields[1])
			io.WriteString(conn, "DELETED\r\n")
		case "add":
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
	claimed, err := client.Claim(claimItem(key, value), claimRetryTime)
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
	if _, err := client.Claim(claimItem("bad key", "a"), claimRetryTime); !errors.Is(err, gomemcache.ErrMalformedKey) {
		t.Fatalf("err = %v, want ErrMalformedKey", err)
	}
	server.stop()
	if claimed, err := client.Claim(claimItem("key", "a"), claimRetryTime); err == nil || claimed {
		t.Fatalf("Claim = %v, %v, want an error", claimed, err)
	}
}

func startFakeMemcachedClient(t *testing.T, count int) (*shuffleMemcacheClient, []*fakeMemcached) {
	t.Helper()
	servers, addresses := []*fakeMemcached{}, []string{}
	for i := 0; i < count; i++ {
		server := startFakeMemcached(t)
		servers = append(servers, server)
		addresses = append(addresses, server.listener.Addr().String())
	}
	client := newShuffleMemcacheClient(addresses...)
	for _, server := range client.servers {
		server.client.Timeout = time.Second
	}
	return client, servers
}

// One unanswered request used to lock the only server out for 30 seconds.
func TestMemcacheSurvivesSingleTimeout(t *testing.T) {
	client, servers := startFakeMemcachedClient(t, 1)
	operations := map[string]func() error{
		"set":    func() error { return client.Set(claimItem("key", "a")) },
		"get":    func() error { _, err := client.Get("key"); return err },
		"delete": func() error { return client.Delete("key") },
	}
	for _, name := range []string{"set", "get", "delete"} {
		servers[0].with(func() { servers[0].hang = 1 })
		if err := operations[name](); err != nil {
			t.Errorf("%s after a timeout: %v", name, err)
		}
	}
}

// eventually waits for servers that are watched in the background.
func eventually(t *testing.T, what string, check func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !check(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within 10 seconds", what)
		}
	}
}

// An outage costs the first request its timeouts, not every request.
func TestMemcacheOutageFailsFast(t *testing.T) {
	client, servers := startFakeMemcachedClient(t, 1)
	servers[0].freeze()
	if err := client.Set(claimItem("key", "a")); err == nil {
		t.Fatal("Set worked on a frozen server")
	}
	start := time.Now()
	for time.Since(start) < 2*time.Second {
		before := time.Now()
		if _, err := client.Get("key"); !errors.Is(err, gomemcache.ErrNoServers) {
			t.Fatalf("Get during the outage: %v, want ErrNoServers", err)
		}
		if took := time.Since(before); took > 250*time.Millisecond {
			t.Fatalf("Get during the outage took %s", took)
		}
		time.Sleep(10 * time.Millisecond)
	}
	servers[0].thaw()
	eventually(t, "Set after the outage", func() bool { return client.Set(claimItem("key", "a")) == nil })
}

func TestMemcacheWithThreeServers(t *testing.T) {
	client, servers := startFakeMemcachedClient(t, 3)
	set := func() bool { return client.Set(claimItem("key", "a")) == nil }
	servers[0].freeze()
	if !set() {
		t.Fatal("Set failed with one server down")
	}
	servers[1].freeze()
	if set() {
		t.Fatal("Set worked without a majority")
	}
	servers[0].thaw()
	eventually(t, "Set with the first server back", set)
}

// A frozen server stores the claim after the client gave up on it.
func TestMemcacheFrozenServerKeepsNoReleasedClaim(t *testing.T) {
	for frozen := 0; frozen < 3; frozen++ {
		client, servers := startFakeMemcachedClient(t, 3)
		servers[frozen].freeze()
		mustClaim(t, client, "lock", "a", true)
		if err := client.Delete("lock"); err != nil {
			t.Fatalf("release: %v", err)
		}
		servers[frozen].thaw()
		eventually(t, "leftover removed", func() bool {
			client.servers[frozen].mutex.Lock()
			defer client.servers[frozen].mutex.Unlock()
			return !client.servers[frozen].down && len(client.servers[frozen].leftovers) == 0
		})
		mustClaim(t, client, "lock", "b", true)
	}

	client, servers := startFakeMemcachedClient(t, 1)
	servers[0].freeze()
	if claimed, err := client.Claim(claimItem("lock", "a"), 0); err == nil || claimed {
		t.Fatalf("Claim on a frozen server = %v, %v", claimed, err)
	}
	servers[0].thaw()
	eventually(t, "claim after the outage", func() bool {
		claimed, _ := client.Claim(claimItem("lock", "b"), 0)
		return claimed
	})
}

func TestMemcacheReleasesOnlyOwnClaim(t *testing.T) {
	client, servers := startFakeMemcachedClient(t, 1)
	mustClaim(t, client, "lock", "a", true)
	servers[0].with(func() { servers[0].values["lock"] = "other" })
	if err := client.Delete("lock"); err != nil {
		t.Fatal(err)
	}
	mustClaim(t, client, "lock", "b", false)
}

// An answer like "object too large" says nothing about the next request.
func TestMemcacheServerErrorIsNoOutage(t *testing.T) {
	client, servers := startFakeMemcachedClient(t, 1)
	servers[0].with(func() { servers[0].setError = "SERVER_ERROR object too large for cache" })
	if err := client.Set(claimItem("key", "a")); err == nil {
		t.Fatal("Set returned no error")
	}
	servers[0].with(func() { servers[0].setError = "" })
	if err := client.Set(claimItem("key", "a")); err != nil {
		t.Fatalf("Set after a server error: %v", err)
	}
}

// A claim that could not be released blocks its execution until it expires.
func TestMemcacheReleasesClaimAfterOutage(t *testing.T) {
	client, servers := startFakeMemcachedClient(t, 1)
	mustClaim(t, client, "lock", "a", true)
	servers[0].freeze()
	time.AfterFunc(2*time.Second, servers[0].thaw)
	if err := client.Delete("lock"); err != nil {
		t.Fatalf("release: %v", err)
	}
	mustClaim(t, client, "lock", "b", true)
}

func TestOpenIDStateSurvivesMemcachedOutage(t *testing.T) {
	oldClient, oldAddress := mc, memcached
	defer func() { mc, memcached = oldClient, oldAddress }()
	client, servers := startFakeMemcachedClient(t, 1)
	mc, memcached = client, servers[0].listener.Addr().String()

	servers[0].freeze()
	time.AfterFunc(2*time.Second, servers[0].thaw)
	if err := storeOpenIDLoginTransaction("outage", oidcLoginTransaction{OrgID: "org"}); err != nil {
		t.Fatalf("store: %v", err)
	}
	servers[0].freeze()
	time.AfterFunc(2*time.Second, servers[0].thaw)
	transaction, err := consumeOpenIDLoginTransaction("outage")
	if err != nil || transaction.OrgID != "org" {
		t.Fatalf("consume = %+v, %v", transaction, err)
	}
	start := time.Now()
	if _, err := consumeOpenIDLoginTransaction("outage"); err == nil {
		t.Fatal("the state was used twice")
	}
	if time.Since(start) > time.Second {
		t.Error("an unknown state was retried")
	}
}

func TestOpenIDStateIsUsedOnce(t *testing.T) {
	oldClient, oldAddress := mc, memcached
	defer func() { mc, memcached = oldClient, oldAddress }()
	client, servers := startFakeMemcachedClient(t, 1)
	for _, address := range []string{servers[0].listener.Addr().String(), ""} {
		mc, memcached = client, address
		for round := 0; round < 20; round++ {
			state := fmt.Sprintf("once-%s-%d", address, round)
			if err := storeOpenIDLoginTransaction(state, oidcLoginTransaction{OrgID: "org"}); err != nil {
				t.Fatal(err)
			}
			var used atomic.Int32
			var group sync.WaitGroup
			for i := 0; i < 10; i++ {
				group.Add(1)
				go func() {
					defer group.Done()
					if _, err := consumeOpenIDLoginTransaction(state); err == nil {
						used.Add(1)
					}
				}()
			}
			group.Wait()
			if used.Load() != 1 {
				t.Fatalf("state was used %d times", used.Load())
			}
		}
	}
}

// Releases must not pile up work for a server that stays down.
func TestMemcacheReleasesWithServerDown(t *testing.T) {
	client, servers := startFakeMemcachedClient(t, 3)
	servers[0].stop()
	for i := 0; i < 1000; i++ {
		key := fmt.Sprintf("lock_%d", i)
		mustClaim(t, client, key, "a", true)
		if err := client.Delete(key); err != nil {
			t.Fatal(err)
		}
	}
	server := client.servers[0]
	server.mutex.Lock()
	defer server.mutex.Unlock()
	if len(server.leftovers) > 1 {
		t.Errorf("%d leftovers", len(server.leftovers))
	}
}

func TestMemcacheChecksRelapsingServerLessOften(t *testing.T) {
	server := newShuffleMemcacheClient("127.0.0.1:1").servers[0]
	client := &shuffleMemcacheClient{servers: []*shuffleMemcacheServer{server}}
	server.watching = true // no background checks
	for _, want := range []time.Duration{1, 2, 4, 8, 16, 16} {
		client.disableServer(server, io.EOF)
		if server.interval != want*memcacheWatchInterval {
			t.Errorf("interval %s, want %s", server.interval, want*memcacheWatchInterval)
		}
		server.down, server.upSince = false, time.Now()
	}
	server.upSince = time.Now().Add(-time.Minute)
	client.disableServer(server, io.EOF)
	if server.interval != memcacheWatchInterval {
		t.Errorf("interval %s after a minute without failures", server.interval)
	}
}

// Replicas take the same locks while one server after the other freezes.
func TestMemcacheLocksStayExclusive(t *testing.T) {
	_, servers := startFakeMemcachedClient(t, 3)
	addresses := []string{}
	for _, server := range servers {
		addresses = append(addresses, server.listener.Addr().String())
	}
	var holders [4]atomic.Int32
	var claims atomic.Int32
	end := time.Now().Add(12 * time.Second)
	var group sync.WaitGroup
	for replica := 0; replica < 3; replica++ {
		client := newShuffleMemcacheClient(addresses...)
		for _, server := range client.servers {
			server.client.Timeout = time.Second
		}
		for worker := 0; worker < 3; worker++ {
			group.Add(1)
			go func() {
				defer group.Done()
				for i := 0; time.Now().Before(end); i++ {
					lock := (i + worker) % len(holders)
					key := fmt.Sprintf("lock_%d", lock)
					value := fmt.Sprintf("%d-%d-%d", replica, worker, i)
					claimed, err := client.Claim(claimItem(key, value), claimRetryTime)
					if err != nil {
						t.Errorf("claim: %v", err)
					}
					if !claimed {
						time.Sleep(time.Millisecond)
						continue
					}
					claims.Add(1)
					if holders[lock].Add(1) != 1 {
						t.Errorf("%s has two holders", key)
					}
					time.Sleep(time.Millisecond)
					holders[lock].Add(-1)
					if err := client.Delete(key); err != nil {
						t.Errorf("release: %v", err)
					}
				}
			}()
		}
	}
	for i := 0; time.Now().Before(end.Add(-3 * time.Second)); i++ {
		servers[i%3].freeze()
		time.Sleep(1500 * time.Millisecond)
		servers[i%3].thaw()
		time.Sleep(1500 * time.Millisecond)
	}
	group.Wait()
	if claims.Load() < 100 {
		t.Errorf("only %d claims", claims.Load())
	}
	eventually(t, "locks are free", func() bool {
		free := true
		for _, server := range servers {
			server.with(func() { free = free && len(server.values) == 0 })
		}
		return free
	})
}

func TestMemcacheDialerSurvivesDNSOutage(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())

	ips, lookupErr := []string{"127.0.0.1"}, error(nil)
	dialer := &memcacheDialer{lookup: func(context.Context, string) ([]string, error) { return ips, lookupErr }}
	dial := func() error {
		conn, err := dialer.dial(context.Background(), "tcp", net.JoinHostPort("memcached", port))
		if err == nil {
			conn.Close()
		}
		return err
	}

	timeout := &net.DNSError{Err: "i/o timeout", Name: "memcached", IsTimeout: true}
	ips, lookupErr = nil, timeout
	if err := dial(); err == nil {
		t.Error("connected without ever knowing an address")
	}
	ips, lookupErr = []string{"127.0.0.1"}, nil
	if err := dial(); err != nil {
		t.Fatal(err)
	}
	ips, lookupErr = nil, timeout
	if err := dial(); err != nil {
		t.Errorf("DNS timeout: %s", err)
	}
	lookupErr = &net.DNSError{Err: "no such host", Name: "memcached", IsNotFound: true}
	if err := dial(); err == nil {
		t.Error("connected to the old address of a name that does not exist any more")
	}
	lookupErr = timeout
	if err := dial(); err == nil {
		t.Error("the old address came back with the next DNS timeout")
	}

	ips, lookupErr = []string{"127.0.0.1"}, nil
	if err := dial(); err != nil {
		t.Fatal(err)
	}
	dialer.seen = time.Now().Add(-memcacheAddressAge - time.Second)
	ips, lookupErr = nil, timeout
	if err := dial(); err == nil {
		t.Error("used an address DNS confirmed too long ago")
	}
}
