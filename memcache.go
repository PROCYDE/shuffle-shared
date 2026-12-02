package shuffle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/crc32"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	gomemcache "github.com/bradfitz/gomemcache/memcache"
)

type shuffleMemcacheServer struct {
	address string
	client  *gomemcache.Client

	mutex     sync.Mutex
	down      bool
	upSince   time.Time
	interval  time.Duration // between two checks while down
	watching  bool
	leftovers map[string]*memcacheLeftover
}

// memcacheLeftover is a claim that must not stay on a server.
type memcacheLeftover struct {
	item    *gomemcache.Item
	expires time.Time
	answers int
}

type shuffleMemcacheClient struct {
	servers []*shuffleMemcacheServer
	claims  sync.Map // key -> *memcacheClaim, claims of this process
}

// memcacheClaim is a claim, the servers that stored it and those that may still
// store it later: a frozen server runs a request after the client gave up on it.
type memcacheClaim struct {
	item   *gomemcache.Item
	timer  *time.Timer
	stored map[*shuffleMemcacheServer]bool
	unsure map[*shuffleMemcacheServer]bool
}

// memcacheMaxIdleConns is how many idle connections are kept per memcached
// server (SHUFFLE_MEMCACHED_MAX_IDLE_CONNS, default 64). gomemcache keeps only
// 2, so concurrent requests keep opening new connections; behind a service
// mesh every one of them is a new mTLS handshake, and under load the
// resulting delays exceed the timeout and take servers out of the quorum.
func memcacheMaxIdleConns() int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("SHUFFLE_MEMCACHED_MAX_IDLE_CONNS"))); err == nil && n > 0 {
		return n
	}
	return 64
}

// memcacheAddress is a memcached server as configured. gomemcache.ServerList
// resolves the name once and keeps the IP, or no server at all if the lookup
// fails at startup. Here the name is resolved for every new connection.
type memcacheAddress string

func (address memcacheAddress) Network() string {
	if strings.Contains(string(address), "/") {
		return "unix"
	}
	return "tcp"
}

func (address memcacheAddress) String() string { return string(address) }

func (address memcacheAddress) PickServer(string) (net.Addr, error) { return address, nil }

func (address memcacheAddress) Each(f func(net.Addr) error) error { return f(address) }

// memcacheDialer resolves the name for every connection, because a restarted
// server may have a new address, but goes on with the last one while DNS does
// not answer. Otherwise a short DNS problem takes all servers away at once.
type memcacheDialer struct {
	dialer net.Dialer
	lookup func(ctx context.Context, host string) ([]string, error)
	mutex  sync.Mutex
	last   string
	seen   time.Time // when DNS last confirmed it
}

// memcacheAddressAge is how long an address is used without DNS. After a longer
// time another server may have it.
const memcacheAddressAge = 10 * time.Minute

func (d *memcacheDialer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if network != "tcp" || err != nil || net.ParseIP(host) != nil {
		return d.dialer.DialContext(ctx, network, address)
	}

	d.mutex.Lock()
	if time.Since(d.seen) > memcacheAddressAge {
		d.last = ""
	}
	last := d.last
	d.mutex.Unlock()
	lookupCtx, cancel := ctx, context.CancelFunc(func() {})
	if last != "" {
		lookupCtx, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
	}
	ips, err := d.lookup(lookupCtx, host)
	cancel()
	if err != nil {
		// A name that does not exist is an answer: the server is gone, and
		// another one may have its address.
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			d.mutex.Lock()
			d.last = ""
			d.mutex.Unlock()
			return nil, err
		}
		if last == "" {
			return nil, err
		}
		return d.dialer.DialContext(ctx, network, last)
	}

	var conn net.Conn
	for i, ip := range ips {
		target := net.JoinHostPort(ip, port)
		// An address that does not answer must leave time for the next one.
		dialCtx, cancel := ctx, context.CancelFunc(func() {})
		if deadline, ok := ctx.Deadline(); ok {
			dialCtx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(ips)-i))
		}
		conn, err = d.dialer.DialContext(dialCtx, network, target)
		cancel()
		if err == nil {
			d.mutex.Lock()
			d.last, d.seen = target, time.Now()
			d.mutex.Unlock()
			return conn, nil
		}
	}
	return nil, err
}

func newShuffleMemcacheClient(addresses ...string) *shuffleMemcacheClient {
	client := &shuffleMemcacheClient{}
	for _, address := range addresses {
		address = strings.TrimSpace(address)
		if address == "" {
			continue
		}

		memcacheClient := gomemcache.NewFromSelector(memcacheAddress(address))
		memcacheClient.Timeout = 2 * time.Second
		memcacheClient.DialContext = (&memcacheDialer{lookup: net.DefaultResolver.LookupHost}).dial
		memcacheClient.MaxIdleConns = memcacheMaxIdleConns()
		client.servers = append(client.servers, &shuffleMemcacheServer{
			address: address,
			client:  memcacheClient,
		})
	}

	return client
}

// availableServers returns the servers that are not down, in the order in which
// every replica asks them for the key.
func (client *shuffleMemcacheClient) availableServers(key string) []*shuffleMemcacheServer {
	if len(client.servers) == 0 {
		return nil
	}

	servers := make([]*shuffleMemcacheServer, 0, len(client.servers))
	start := int(crc32.ChecksumIEEE([]byte(key)) % uint32(len(client.servers)))
	for offset := 0; offset < len(client.servers); offset++ {
		server := client.servers[(start+offset)%len(client.servers)]
		if !server.isDown() {
			servers = append(servers, server)
		}
	}

	return servers
}

// memcacheUnreachable tells failures of the connection from answers of the
// server: a miss, but also an error like "object too large", which says
// nothing about the next request.
func memcacheUnreachable(err error) bool {
	if err == nil || errors.Is(err, gomemcache.ErrCacheMiss) || errors.Is(err, gomemcache.ErrCASConflict) ||
		errors.Is(err, gomemcache.ErrNotStored) || errors.Is(err, gomemcache.ErrMalformedKey) ||
		errors.Is(err, gomemcache.ErrServerError) {
		return false
	}
	return !strings.Contains(err.Error(), "unexpected response line")
}

func (server *shuffleMemcacheServer) isDown() bool {
	server.mutex.Lock()
	defer server.mutex.Unlock()
	return server.down
}

// call runs an operation and repeats it once if the server was unreachable: a
// single timeout or a connection that died with a restarted server is no
// outage. Only for operations that may run twice.
func (server *shuffleMemcacheServer) call(operation func() error) error {
	err := operation()
	if !memcacheUnreachable(err) || server.isDown() {
		return err
	}
	// After a restart of the server all idle connections are dead. Keep them
	// after a timeout: under load new connections would make it worse.
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		_ = server.client.Close()
	}
	return operation()
}

// A server that is down is asked every memcacheWatchInterval whether it is back.
// The interval doubles each time the server fails again soon after it was back,
// e.g. because it is overloaded.
const (
	memcacheWatchInterval    = 500 * time.Millisecond
	memcacheMaxWatchInterval = 8 * time.Second
	memcacheRelapseTime      = 10 * time.Second
)

// disableServer skips an unreachable server until it answers again. It is
// asked in the background, so that an outage does not cost every request a
// timeout.
func (client *shuffleMemcacheClient) disableServer(server *shuffleMemcacheServer, err error) {
	if !memcacheUnreachable(err) {
		return
	}
	server.mutex.Lock()
	defer server.mutex.Unlock()
	if server.down {
		return
	}
	server.down = true
	if !server.upSince.IsZero() && time.Since(server.upSince) < memcacheRelapseTime {
		if server.interval *= 2; server.interval > memcacheMaxWatchInterval {
			server.interval = memcacheMaxWatchInterval
		}
	} else {
		server.interval = memcacheWatchInterval
	}
	// The idle connections may all be dead.
	_ = server.client.Close()
	log.Printf("[WARNING] Memcached server %s is unavailable: %s", server.address, err)
	server.startWatching()
}

// startWatching needs the mutex.
func (server *shuffleMemcacheServer) startWatching() {
	if !server.watching {
		server.watching = true
		go server.watch()
	}
}

// watch runs until the server is back and has no leftovers.
func (server *shuffleMemcacheServer) watch() {
	for {
		server.mutex.Lock()
		interval := memcacheWatchInterval
		if server.down {
			interval = server.interval
		}
		server.mutex.Unlock()
		time.Sleep(interval)
		_, err := server.client.Get("shuffle_ping")
		reachable := !memcacheUnreachable(err)
		reachable = server.removeLeftovers(reachable)

		server.mutex.Lock()
		if reachable && server.down {
			server.down = false
			server.upSince = time.Now()
			log.Printf("[INFO] Memcached server %s is available again", server.address)
		}
		if !server.down && len(server.leftovers) == 0 {
			server.watching = false
			server.mutex.Unlock()
			return
		}
		server.mutex.Unlock()
	}
}

// removeOwn removes a key if it still has the value of the item: the key may
// belong to another replica meanwhile.
func (server *shuffleMemcacheServer) removeOwn(item *gomemcache.Item) error {
	stored, err := server.client.Get(item.Key)
	if err == nil && bytes.Equal(stored.Value, item.Value) {
		err = server.client.Delete(item.Key)
	}
	if errors.Is(err, gomemcache.ErrCacheMiss) {
		return nil
	}
	return err
}

// removeLater removes a claim in the background once the server answers.
func (server *shuffleMemcacheServer) removeLater(item *gomemcache.Item) {
	server.mutex.Lock()
	defer server.mutex.Unlock()
	if server.leftovers == nil {
		server.leftovers = map[string]*memcacheLeftover{}
	}
	server.leftovers[item.Key+" "+string(item.Value)] = &memcacheLeftover{
		item:    item,
		expires: time.Now().Add(time.Duration(item.Expiration)*time.Second + 10*time.Minute),
	}
	server.startWatching()
}

// removeLeftovers reports whether the server is reachable, and only drops
// expired leftovers if it is not. A leftover is checked twice: a server that
// just thawed may store it after the first check.
func (server *shuffleMemcacheServer) removeLeftovers(reachable bool) bool {
	server.mutex.Lock()
	leftovers := map[string]*memcacheLeftover{}
	for id, leftover := range server.leftovers {
		leftovers[id] = leftover
	}
	server.mutex.Unlock()

	for id, leftover := range leftovers {
		if reachable {
			if err := server.removeOwn(leftover.item); memcacheUnreachable(err) {
				reachable = false
			} else if err == nil {
				leftover.answers++
			}
		}
		if leftover.answers >= 2 || time.Now().After(leftover.expires) {
			server.mutex.Lock()
			if server.leftovers[id] == leftover {
				delete(server.leftovers, id)
			}
			server.mutex.Unlock()
		}
	}
	return reachable
}

func (client *shuffleMemcacheClient) Get(key string) (*gomemcache.Item, error) {
	serverCount := len(client.servers)
	quorum := serverCount/2 + 1

	servers := client.availableServers(key)
	if len(servers) < quorum {
		return nil, gomemcache.ErrNoServers
	}

	type cacheValue struct {
		item  *gomemcache.Item
		count int
	}
	values := map[[sha256.Size]byte]cacheValue{}
	var lastErr error
	cacheMiss := false
	for _, server := range servers {
		var item *gomemcache.Item
		err := server.call(func() (err error) {
			item, err = server.client.Get(key)
			return err
		})
		if err == nil {
			hash := sha256.Sum256(item.Value)
			value := values[hash]
			value.item = item
			value.count++
			values[hash] = value
			if value.count >= quorum {
				return item, nil
			}
			continue
		}
		if err == gomemcache.ErrCacheMiss {
			cacheMiss = true
			continue
		}
		if err == gomemcache.ErrMalformedKey {
			return nil, err
		}

		lastErr = err
		client.disableServer(server, err)
	}

	if len(values) > 0 {
		return nil, fmt.Errorf("memcached read quorum unavailable for key %s", key)
	}
	if cacheMiss {
		return nil, gomemcache.ErrCacheMiss
	}
	if lastErr != nil {
		return nil, lastErr
	}

	return nil, gomemcache.ErrNoServers
}

func (client *shuffleMemcacheClient) Set(item *gomemcache.Item) error {
	serverCount := len(client.servers)
	quorum := serverCount/2 + 1

	servers := client.availableServers(item.Key)
	if len(servers) < quorum {
		return gomemcache.ErrNoServers
	}

	var lastErr error
	successfulWrites := 0
	for _, server := range servers {
		err := server.call(func() error { return server.client.Set(item) })
		if err == nil {
			successfulWrites += 1
			continue
		}
		if err == gomemcache.ErrMalformedKey {
			return err
		}

		lastErr = err
		client.disableServer(server, err)
	}

	if successfulWrites >= quorum {
		return nil
	}
	if lastErr != nil {
		return fmt.Errorf("memcached write quorum unavailable: got %d of %d: %w", successfulWrites, quorum, lastErr)
	}

	return fmt.Errorf("memcached write quorum unavailable: got %d of %d", successfulWrites, quorum)
}

// Add stores a key that does not exist yet on a majority of the servers. For
// locks use Claim.
func (client *shuffleMemcacheClient) Add(item *gomemcache.Item) (bool, error) {
	quorum := len(client.servers)/2 + 1
	servers := client.availableServers(item.Key)
	if len(servers) < quorum {
		return false, gomemcache.ErrNoServers
	}

	added := []*shuffleMemcacheServer{}
	undo := func() {
		for _, server := range added {
			if err := server.client.Delete(item.Key); err != nil {
				client.disableServer(server, err)
			}
		}
	}
	var lastErr error
	for _, server := range servers {
		err := server.client.Add(item)
		if err == nil {
			added = append(added, server)
			if len(added) >= quorum {
				return true, nil
			}
			continue
		}
		if err == gomemcache.ErrNotStored {
			undo()
			return false, nil
		}
		if err == gomemcache.ErrMalformedKey {
			return false, err
		}

		lastErr = err
		client.disableServer(server, err)
	}
	undo()
	return false, fmt.Errorf("memcached add quorum unavailable: got %d of %d: %w", len(added), quorum, lastErr)
}

// claimRetryTime is how long Claim waits for memcached to come back.
var claimRetryTime = 30 * time.Second

// Claim is Add for locks. It retries while memcached is unavailable, as callers
// drop the execution on an error. The value must be unique: an attempt may
// have stored the key although its response got lost. Delete releases the claim.
func (client *shuffleMemcacheClient) Claim(item *gomemcache.Item, retryTime time.Duration) (bool, error) {
	claim := &memcacheClaim{item: item, stored: map[*shuffleMemcacheServer]bool{}, unsure: map[*shuffleMemcacheServer]bool{}}
	deadline := time.Now().Add(retryTime)
	for {
		claimed, err := client.tryClaim(claim)
		if claimed {
			// Kept a while longer, so that a late release does not remove the
			// claim of another replica.
			claim.timer = time.AfterFunc(time.Duration(item.Expiration)*time.Second+5*time.Minute, func() {
				client.claims.CompareAndDelete(item.Key, claim)
			})
			client.claims.Store(item.Key, claim)
			return true, nil
		}
		if err == nil || errors.Is(err, gomemcache.ErrMalformedKey) || !time.Now().Before(deadline) {
			for server := range claim.unsure {
				server.removeLater(item)
			}
			return false, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// tryClaim stores the claim on a majority of the servers. Two claims cannot
// both get one, so servers that are down need not be asked.
func (client *shuffleMemcacheClient) tryClaim(claim *memcacheClaim) (bool, error) {
	item := claim.item
	quorum := len(client.servers)/2 + 1
	servers := client.availableServers(item.Key)
	if len(servers) < quorum {
		return false, gomemcache.ErrNoServers
	}

	clear(claim.stored)
	// A failed partial claim must not block the others.
	undo := func() {
		for server := range claim.stored {
			if err := server.removeOwn(item); err != nil {
				claim.unsure[server] = true
				client.disableServer(server, err)
			}
		}
	}
	var lastErr error
	for _, server := range servers {
		err := server.call(func() error {
			err := server.client.Add(item)
			if memcacheUnreachable(err) {
				claim.unsure[server] = true
			}
			return err
		})
		if err == gomemcache.ErrNotStored {
			existing, getErr := server.client.Get(item.Key)
			if getErr != nil {
				err = getErr
			} else if bytes.Equal(existing.Value, item.Value) {
				err = nil
			}
		}
		if err == nil {
			claim.stored[server] = true
			if len(claim.stored) >= quorum {
				return true, nil
			}
			continue
		}
		if err == gomemcache.ErrNotStored {
			undo()
			return false, nil
		}
		if err == gomemcache.ErrMalformedKey {
			return false, err
		}

		lastErr = err
		claim.unsure[server] = true
		client.disableServer(server, err)
	}
	undo()
	return false, fmt.Errorf("memcached claim quorum unavailable: got %d of %d: %w", len(claim.stored), quorum, lastErr)
}

// release removes a claim of this process. It waits until a majority is free
// of it, as a claim that stays behind blocks its execution until it expires;
// the other servers are cleaned up in the background.
func (client *shuffleMemcacheClient) release(claim *memcacheClaim) error {
	claim.timer.Stop()
	quorum := len(client.servers)/2 + 1
	// Servers that never got the claim need no cleanup.
	remaining := map[*shuffleMemcacheServer]bool{}
	for server := range claim.stored {
		remaining[server] = true
	}
	for server := range claim.unsure {
		remaining[server] = true
	}
	err := retryMemcache(func() error {
		lastErr := gomemcache.ErrNoServers
		for _, server := range client.availableServers(claim.item.Key) {
			if !remaining[server] {
				continue
			}
			if err := server.removeOwn(claim.item); err != nil {
				lastErr = err
				client.disableServer(server, err)
				continue
			}
			delete(remaining, server)
		}
		if len(client.servers)-len(remaining) >= quorum {
			return nil
		}
		return fmt.Errorf("memcached delete quorum unavailable: %w", lastErr)
	})
	for server := range claim.unsure {
		remaining[server] = true
	}
	for server := range remaining {
		server.removeLater(claim.item)
	}
	return err
}

func (client *shuffleMemcacheClient) CompareAndSwap(item *gomemcache.Item) error {
	servers := client.availableServers(item.Key)
	if len(servers) == 0 {
		return gomemcache.ErrNoServers
	}

	var lastErr error
	cacheMiss := false
	for _, server := range servers {
		err := server.client.CompareAndSwap(item)
		if err == nil {
			replicaItem := *item
			replicaItem.CasID = 0
			for _, replica := range servers {
				if replica == server {
					continue
				}
				if replicaErr := replica.client.Set(&replicaItem); replicaErr != nil {
					client.disableServer(replica, replicaErr)
				}
			}

			return nil
		}
		if err == gomemcache.ErrCASConflict {
			return err
		}
		if err == gomemcache.ErrCacheMiss {
			cacheMiss = true
			continue
		}
		if err == gomemcache.ErrMalformedKey {
			return err
		}

		lastErr = err
		client.disableServer(server, err)
	}

	if cacheMiss {
		return gomemcache.ErrCacheMiss
	}
	if lastErr != nil {
		return lastErr
	}

	return gomemcache.ErrNoServers
}

// Increment mirrors gomemcache's Increment across every available server, so
// replicas stay in sync. The first successful value is returned.
func (client *shuffleMemcacheClient) Increment(key string, delta uint64) (uint64, error) {
	servers := client.availableServers(key)
	if len(servers) == 0 {
		return 0, gomemcache.ErrNoServers
	}

	var lastErr error
	cacheMiss := false
	incremented := false
	newValue := uint64(0)
	for _, server := range servers {
		value, err := server.client.Increment(key, delta)
		if err == nil {
			if !incremented {
				newValue = value
				incremented = true
			}

			continue
		}
		if err == gomemcache.ErrCacheMiss {
			cacheMiss = true
			continue
		}
		if err == gomemcache.ErrMalformedKey {
			return 0, err
		}

		lastErr = err
		client.disableServer(server, err)
	}

	if incremented {
		return newValue, nil
	}
	if cacheMiss {
		return 0, gomemcache.ErrCacheMiss
	}
	if lastErr != nil {
		return 0, lastErr
	}

	return 0, gomemcache.ErrNoServers
}

// Touch resets the expiration on every available server holding the key.
func (client *shuffleMemcacheClient) Touch(key string, seconds int32) error {
	servers := client.availableServers(key)
	if len(servers) == 0 {
		return gomemcache.ErrNoServers
	}

	var lastErr error
	cacheMiss := false
	touched := false
	for _, server := range servers {
		err := server.call(func() error { return server.client.Touch(key, seconds) })
		if err == nil {
			touched = true
			continue
		}
		if err == gomemcache.ErrCacheMiss {
			cacheMiss = true
			continue
		}
		if err == gomemcache.ErrMalformedKey {
			return err
		}

		lastErr = err
		client.disableServer(server, err)
	}

	if touched {
		return nil
	}
	if cacheMiss {
		return gomemcache.ErrCacheMiss
	}
	if lastErr != nil {
		return lastErr
	}

	return gomemcache.ErrNoServers
}

// memcacheRetryTime is how long operations are repeated whose failure is worse
// than the delay.
var memcacheRetryTime = 10 * time.Second

// retryMemcache repeats an operation while memcached is unavailable.
func retryMemcache(operation func() error) error {
	deadline := time.Now().Add(memcacheRetryTime)
	for {
		err := operation()
		if !memcacheUnreachable(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Delete removes a key, or releases it if this process claimed it.
func (client *shuffleMemcacheClient) Delete(key string) error {
	if claim, claimed := client.claims.LoadAndDelete(key); claimed {
		return client.release(claim.(*memcacheClaim))
	}
	return client.deleteKey(key)
}

func (client *shuffleMemcacheClient) deleteKey(key string) error {
	serverCount := len(client.servers)
	quorum := serverCount/2 + 1

	servers := client.availableServers(key)
	if len(servers) < quorum {
		return gomemcache.ErrNoServers
	}

	var lastErr error
	cacheMiss := false
	confirmedAbsent := 0
	for _, server := range servers {
		err := server.call(func() error { return server.client.Delete(key) })
		if err == nil {
			confirmedAbsent++
			continue
		}
		if err == gomemcache.ErrCacheMiss {
			cacheMiss = true
			confirmedAbsent++
			continue
		}
		if err == gomemcache.ErrMalformedKey {
			return err
		}

		lastErr = err
		client.disableServer(server, err)
	}

	if confirmedAbsent >= quorum {
		return nil
	}
	if lastErr != nil {
		return fmt.Errorf("memcached delete quorum unavailable: %w", lastErr)
	}
	if cacheMiss {
		return gomemcache.ErrCacheMiss
	}

	return fmt.Errorf("memcached delete quorum unavailable")
}
