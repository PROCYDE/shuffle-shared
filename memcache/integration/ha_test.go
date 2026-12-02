// Integration tests for the memcached client against real memcached servers.
// Several replicas, each a process of its own, share the servers while one of
// them freezes, restarts or stays down.
//
//	cd memcache/integration && go test ./...
package integration

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	shuffle "github.com/shuffle/shuffle-shared"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	replicas   = 3
	executions = 300
)

func TestMain(m *testing.M) {
	if name := os.Getenv("TEST_REPLICA"); name != "" {
		runReplica(name)
		return
	}
	os.Exit(m.Run())
}

// runReplica claims every execution, as the other replicas do, writes and reads
// a cache key of its own, and takes and releases a lock, which must be free
// again in the end. It reports on stdout.
func runReplica(name string) {
	ctx := context.Background()
	for i := 0; i < executions; i++ {
		claimed, err := shuffle.ClaimCacheKey(fmt.Sprintf("execution_%d", i), 120)
		if err != nil {
			fmt.Printf("claim-error %d %s\n", i, err)
		} else if claimed {
			fmt.Printf("claimed %d\n", i)
		}

		key, value := fmt.Sprintf("replica_%s_%d", name, i), []byte(fmt.Sprintf("value %d", i))
		if err := shuffle.SetCache(ctx, key, value, 5); err != nil {
			fmt.Printf("cache-error %d set: %s\n", i, err)
		} else if got, err := shuffle.GetCache(ctx, key); err != nil {
			fmt.Printf("cache-error %d get: %s\n", i, err)
		} else if data, ok := got.([]byte); !ok || !bytes.Equal(data, value) {
			fmt.Printf("cache-error %d got %q\n", i, got)
		}

		lock := fmt.Sprintf("lock_%s_%d", name, i)
		if claimed, err := shuffle.ClaimCacheKey(lock, 120); err != nil || !claimed {
			fmt.Printf("claim-error %d lock: %v %v\n", i, claimed, err)
		} else if err := shuffle.DeleteCache(ctx, lock); err != nil {
			fmt.Printf("claim-error %d release: %s\n", i, err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	time.Sleep(3 * time.Second)
	for i := 0; i < executions; i++ {
		if claimed, err := shuffle.ClaimCacheKey(fmt.Sprintf("lock_%s_%d", name, i), 120); err != nil || !claimed {
			fmt.Printf("claim-error %d released lock is taken: %v %v\n", i, claimed, err)
		}
	}
	fmt.Println("done")
}

type server struct {
	id      string
	address string
}

func docker(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker %s: %s: %s", strings.Join(args, " "), err, out)
	}
}

// freePort is fixed by the test: a port chosen by Docker changes on a restart.
func freePort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	return port
}

func startServers(t *testing.T, count int) []server {
	t.Helper()
	image := os.Getenv("MEMCACHED_IMAGE")
	if image == "" {
		image = "memcached:1.6.45-alpine"
	}
	servers := []server{}
	for i := 0; i < count; i++ {
		port := freePort(t)
		ctr, err := testcontainers.GenericContainer(context.Background(), testcontainers.GenericContainerRequest{
			ContainerRequest: testcontainers.ContainerRequest{
				Image:        image,
				ExposedPorts: []string{"11211/tcp"},
				HostConfigModifier: func(config *container.HostConfig) {
					config.PortBindings = network.PortMap{
						network.MustParsePort("11211/tcp"): {{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: port}},
					}
				},
				WaitingFor: wait.ForListeningPort("11211/tcp"),
			},
			Started: true,
		})
		testcontainers.CleanupContainer(t, ctr)
		if err != nil {
			t.Fatalf("start memcached: %s", err)
		}
		servers = append(servers, server{id: ctr.GetContainerID(), address: "127.0.0.1:" + port})
	}
	return servers
}

// run starts the replicas, breaks the first server after two seconds and
// returns the reports of all replicas.
func run(t *testing.T, servers []server, fault func(t *testing.T, id string)) (claims map[string]int, claimErrors, cacheErrors []string) {
	t.Helper()
	addresses := []string{}
	for _, s := range servers {
		addresses = append(addresses, s.address)
	}
	claims = map[string]int{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	outputs := make([]bytes.Buffer, replicas)
	logs := make([]bytes.Buffer, replicas)
	commands := make([]*exec.Cmd, replicas)
	for i := range commands {
		cmd := exec.CommandContext(ctx, os.Args[0])
		cmd.Env = append(os.Environ(), fmt.Sprintf("TEST_REPLICA=%d", i), "SHUFFLE_MEMCACHED="+strings.Join(addresses, ","))
		cmd.Stdout, cmd.Stderr = &outputs[i], &logs[i]
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		commands[i] = cmd
	}

	time.Sleep(2 * time.Second)
	fault(t, servers[0].id)

	for i, cmd := range commands {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("replica %d: %s\n%s", i, err, logs[i].String())
		}
		done := false
		scanner := bufio.NewScanner(&outputs[i])
		for scanner.Scan() {
			kind, rest, _ := strings.Cut(scanner.Text(), " ")
			switch kind {
			case "claimed":
				claims[rest]++
			case "claim-error":
				claimErrors = append(claimErrors, rest)
			case "cache-error":
				cacheErrors = append(cacheErrors, rest)
			case "done":
				done = true
			}
		}
		if !done {
			t.Errorf("replica %d did not finish", i)
		}
	}
	return claims, claimErrors, cacheErrors
}

func freeze(t *testing.T, id string) {
	docker(t, "pause", id)
	time.Sleep(6 * time.Second)
	docker(t, "unpause", id)
}

func restart(t *testing.T, id string) { docker(t, "restart", "-t", "1", id) }

func kill(t *testing.T, id string) { docker(t, "kill", id) }

func TestReplicasSurviveMemcachedFaults(t *testing.T) {
	for _, test := range []struct {
		name    string
		servers int
		fault   func(*testing.T, string)
		// A single server that restarts forgets its claims and values.
		forgets bool
	}{
		{"three servers, one freezes", 3, freeze, false},
		{"three servers, one restarts", 3, restart, false},
		{"three servers, one stays down", 3, kill, false},
		{"one server freezes", 1, freeze, false},
		{"one server restarts", 1, restart, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			claims, claimErrors, cacheErrors := run(t, startServers(t, test.servers), test.fault)
			if len(claimErrors) > 0 {
				t.Errorf("%d claims failed, first: %s", len(claimErrors), claimErrors[0])
			}
			// The cache of a single server is gone while it is down.
			if test.servers > 1 && len(cacheErrors) > 0 {
				t.Errorf("%d cache operations failed, first: %s", len(cacheErrors), cacheErrors[0])
			}
			if test.servers == 1 && len(cacheErrors) > executions*replicas/4 {
				t.Errorf("%d cache operations failed, the outage lasted too long", len(cacheErrors))
			}
			for i := 0; i < executions; i++ {
				count := claims[fmt.Sprint(i)]
				if count == 0 || count > 1 && !test.forgets {
					t.Errorf("execution %d was claimed %d times", i, count)
				}
			}
		})
	}
}
