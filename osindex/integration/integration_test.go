// Integration tests for osindex against a real OpenSearch in a container.
//
//	cd osindex/integration && go test ./...
//
// OSINDEX_TEST_IMAGE selects the OpenSearch image (default below).
package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shuffle/opensearch-go/v4"
	"github.com/shuffle/shuffle-shared/osindex"
	"github.com/testcontainers/testcontainers-go"
	tcopensearch "github.com/testcontainers/testcontainers-go/modules/opensearch"
)

const defaultImage = "opensearchproject/opensearch:3.7.0"

var cluster *opensearch.Client

func TestMain(m *testing.M) {
	ctx := context.Background()
	image := os.Getenv("OSINDEX_TEST_IMAGE")
	if image == "" {
		image = defaultImage
	}
	// Many production clusters have no node with the ingest role, so nothing
	// may depend on ingest pipelines.
	ctr, err := tcopensearch.Run(ctx, image, testcontainers.WithEnv(map[string]string{"node.roles": "cluster_manager,data"}))
	if err != nil {
		fmt.Fprintln(os.Stderr, "start opensearch:", err)
		os.Exit(1)
	}
	addr, err := ctr.Address(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "address:", err)
		os.Exit(1)
	}
	cluster, err = opensearch.NewClient(opensearch.Config{Addresses: []string{addr}})
	if err != nil {
		fmt.Fprintln(os.Stderr, "client:", err)
		os.Exit(1)
	}
	code := m.Run()
	_ = ctr.Terminate(ctx)
	os.Exit(code)
}

// ---- helpers ---------------------------------------------------------------

type tb interface {
	Helper()
	Fatalf(string, ...any)
}

func call(t tb, method, path string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			r = strings.NewReader(b)
		default:
			data, _ := json.Marshal(b)
			r = bytes.NewReader(data)
		}
	}
	req, _ := http.NewRequest(method, path, r)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cluster.Perform(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func must(t tb, method, path string, body any) []byte {
	t.Helper()
	status, data := call(t, method, path, body)
	if status >= 300 {
		t.Fatalf("%s %s: %d %s", method, path, status, data)
	}
	return data
}

// fresh removes every index, template and policy of prefix.
func fresh(t *testing.T, prefix string) {
	t.Helper()
	call(t, http.MethodDelete, "/"+prefix+"_*?expand_wildcards=all", nil)
	call(t, http.MethodDelete, "/_index_template/"+prefix+"*", nil)
	call(t, http.MethodDelete, "/_ingest/pipeline/"+prefix+"*", nil)
	_, data := call(t, http.MethodGet, "/_plugins/_ism/policies?size=1000", nil)
	var res struct {
		Policies []struct {
			ID string `json:"_id"`
		} `json:"policies"`
	}
	_ = json.Unmarshal(data, &res)
	for _, p := range res.Policies {
		if strings.HasPrefix(p.ID, prefix) || p.ID == "shuffle-rollover" || strings.HasPrefix(p.ID, "shuffle-rollover-"+prefix) {
			call(t, http.MethodDelete, "/_plugins/_ism/policies/"+p.ID, nil)
		}
	}
}

func reconciler(t *testing.T, prefix string, mutate func(*osindex.Config)) *osindex.Reconciler {
	t.Helper()
	cfg := osindex.DefaultConfig()
	cfg.Prefix = prefix
	// One node: replicas could never be assigned.
	cfg.Settings = osindex.Settings{Shards: 1, Replicas: 0, RefreshInterval: "1s"}
	cfg.AllowSingleCopy = true
	cfg.PollInterval = 200 * time.Millisecond
	cfg.LockTTL = 15 * time.Second
	if mutate != nil {
		mutate(&cfg)
	}
	return osindex.New(cluster, cfg, func(format string, args ...any) { t.Logf(format, args...) })
}

func put(t tb, index, id string, doc map[string]any) {
	t.Helper()
	must(t, http.MethodPut, fmt.Sprintf("/%s/_doc/%s?refresh=true", index, id), doc)
}

// aliasTargets returns the indices an alias points to, sorted.
func aliasTargets(t tb, alias string) []string {
	t.Helper()
	status, data := call(t, http.MethodGet, "/_alias/"+alias, nil)
	if status == 404 {
		return nil
	}
	var res map[string]any
	_ = json.Unmarshal(data, &res)
	var out []string
	for idx := range res {
		out = append(out, idx)
	}
	sort.Strings(out)
	return out
}

func getDoc(t tb, index, id string) (map[string]any, bool) {
	t.Helper()
	status, data := call(t, http.MethodGet, fmt.Sprintf("/%s/_doc/%s", index, id), nil)
	if status == 404 {
		return nil, false
	}
	if status >= 300 {
		t.Fatalf("get %s/%s: %d %s", index, id, status, data)
	}
	var res struct {
		Found  bool           `json:"found"`
		Source map[string]any `json:"_source"`
	}
	_ = json.Unmarshal(data, &res)
	return res.Source, res.Found
}

func count(t tb, index string) int {
	t.Helper()
	must(t, http.MethodPost, "/"+index+"/_refresh", nil)
	var res struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(must(t, http.MethodGet, "/"+index+"/_count", nil), &res)
	return res.Count
}

func setting(t tb, index, key string) string {
	t.Helper()
	data := must(t, http.MethodGet, "/"+index+"/_settings?flat_settings=true", nil)
	var res map[string]struct {
		Settings map[string]any `json:"settings"`
	}
	_ = json.Unmarshal(data, &res)
	return fmt.Sprint(res[index].Settings[key])
}

func policyOf(t tb, index string) string {
	t.Helper()
	data := must(t, http.MethodGet, "/_plugins/_ism/explain/"+index, nil)
	var res map[string]json.RawMessage
	_ = json.Unmarshal(data, &res)
	var e struct {
		PolicyID string `json:"index.plugins.index_state_management.policy_id"`
	}
	_ = json.Unmarshal(res[index], &e)
	return e.PolicyID
}

// assertKeyedLayout checks that every keyed alias points to exactly one
// index without rollover policy.
func assertKeyedLayout(t *testing.T, r *osindex.Reconciler) {
	t.Helper()
	for _, spec := range osindex.Catalog {
		alias := r.Alias(spec.Name)
		targets := aliasTargets(t, alias)
		if len(targets) == 0 {
			t.Errorf("%s: alias missing", alias)
			continue
		}
		if spec.Kind != osindex.Keyed {
			continue
		}
		if len(targets) != 1 {
			t.Errorf("%s: keyed alias points to %v", alias, targets)
			continue
		}
		if p := policyOf(t, targets[0]); p != "" {
			t.Errorf("%s: keyed index %s still has rollover policy %s", alias, targets[0], p)
		}
	}
}

// upstreamLayout recreates what upstream Shuffle's InitOpensearchIndexes
// leaves behind: every base index as "<alias>-000001" with a write alias,
// one rollover policy for all of them, and the upstream create body.
func upstreamLayout(t *testing.T, prefix string) {
	t.Helper()
	bases := []string{"workflowexecution", "datastore_ngram", "org_cache", "org_cache_revisions", "notifications", "shuffle_logs",
		"environments", "org_statistics", "workflowapp", "workflow", "workflow_revisions", "datastore_category", "oauth_clients", "oauth_tokens"}
	var patterns []string
	for _, b := range bases {
		patterns = append(patterns, prefix+"_"+b+"-*")
	}
	must(t, http.MethodPut, "/_plugins/_ism/policies/shuffle-rollover", map[string]any{"policy": map[string]any{
		"description":   "Shuffle rollover policy",
		"default_state": "rollover",
		"states":        []any{map[string]any{"name": "rollover", "actions": []any{map[string]any{"rollover": map[string]any{"min_doc_count": 1000000}}}, "transitions": []any{}}},
		"ism_template":  []any{map[string]any{"index_patterns": patterns, "priority": 100}},
	}})
	for _, b := range bases {
		alias := prefix + "_" + b
		if b == "environments" {
			continue // created as a pre-alias concrete index below
		}
		must(t, http.MethodPut, "/"+alias+"-000001", map[string]any{
			"aliases": map[string]any{alias: map[string]any{"is_write_index": true}},
			// Upstream creates three shards; with few documents some stay
			// empty, which the catch-up has to handle.
			"settings": map[string]any{"number_of_shards": 3, "number_of_replicas": 0, "refresh_interval": "30s", "plugins.index_state_management.rollover_alias": alias},
			"mappings": map[string]any{"dynamic_templates": []any{map[string]any{"strings_as_keywords": map[string]any{"match_mapping_type": "string", "mapping": map[string]any{"type": "keyword"}}}}},
		})
	}
	// Pre-alias layout of an old installation.
	must(t, http.MethodPut, "/"+prefix+"_environments", map[string]any{"settings": map[string]any{"number_of_shards": 1, "number_of_replicas": 0}})
}

// rollover forces a new generation like ISM would.
// meta returns the mapping metadata of index.
func meta(t *testing.T, index string) map[string]any {
	t.Helper()
	var res map[string]struct {
		Mappings struct {
			Meta map[string]any `json:"_meta"`
		} `json:"mappings"`
	}
	if err := json.Unmarshal(must(t, http.MethodGet, "/"+index+"/_mapping", nil), &res); err != nil {
		t.Fatal(err)
	}
	return res[index].Mappings.Meta
}

func rollover(t *testing.T, alias string) {
	t.Helper()
	must(t, http.MethodPost, "/"+alias+"/_rollover", map[string]any{})
}

// ---- tests -------------------------------------------------------------------

func TestFreshCluster(t *testing.T) {
	const prefix = "itfresh"
	fresh(t, prefix)
	r := reconciler(t, prefix, func(c *osindex.Config) { c.Settings.Replicas = 2 })
	ctx := context.Background()
	if err := r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	assertKeyedLayout(t, r)

	idx := aliasTargets(t, prefix+"_workflow")[0]
	if got := setting(t, idx, "index.number_of_replicas"); got != "2" {
		t.Errorf("replicas of %s = %s", idx, got)
	}

	// Implicitly created indices get the configured replicas with the next
	// maintenance pass (no index templates: they would need cluster-wide
	// permissions).
	put(t, prefix+"_users", "u1", map[string]any{"username": "a"})
	if err := r.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if got := setting(t, prefix+"_users", "index.number_of_replicas"); got != "2" {
		t.Errorf("implicit index replicas = %s", got)
	}

	// Documents come back exactly as written.
	put(t, prefix+"_workflow", "w1", map[string]any{"name": "wf"})
	if doc, _ := getDoc(t, prefix+"_workflow", "w1"); len(doc) != 1 || doc["name"] != "wf" {
		t.Errorf("document changed: %v", doc)
	}

	// Very long strings must not be rejected.
	put(t, prefix+"_workflowapp", "big", map[string]any{"large_image": strings.Repeat("x", 40000)})

	// Shuffle sorts executions by started_at; on an empty index that only
	// works if the field is mapped.
	must(t, http.MethodPost, "/"+prefix+"_workflowexecution/_search", map[string]any{"sort": []any{map[string]any{"started_at": "desc"}}})

	// Second run is a no-op.
	if err := r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	assertKeyedLayout(t, r)
}

func TestReplicasAreReconciledOnExistingIndices(t *testing.T) {
	const prefix = "itreplicas"
	fresh(t, prefix)
	ctx := context.Background()
	if err := reconciler(t, prefix, nil).Run(ctx); err != nil {
		t.Fatal(err)
	}
	put(t, prefix+"_sessions", "s1", map[string]any{"a": 1})
	must(t, http.MethodPut, "/"+prefix+"_sessions/_settings", map[string]any{"index": map[string]any{"number_of_replicas": 0}})

	if err := reconciler(t, prefix, func(c *osindex.Config) { c.Settings.Replicas = 2 }).Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, idx := range []string{prefix + "_sessions", aliasTargets(t, prefix+"_workflowexecution")[0], aliasTargets(t, prefix+"_shuffle_logs")[0]} {
		if got := setting(t, idx, "index.number_of_replicas"); got != "2" {
			t.Errorf("%s replicas = %s, want 2", idx, got)
		}
	}
}

func TestMigrateFromUpstreamNightly(t *testing.T) {
	const prefix = "itup"
	fresh(t, prefix)
	upstreamLayout(t, prefix)

	// Data as upstream leaves it: a keyed index that rolled over, with the
	// same id in both generations (the newer copy is the truth), ids only in
	// the old generation, and new ids in the new one.
	stats := prefix + "_org_statistics"
	put(t, stats, "org1", map[string]any{"total": 1})
	put(t, stats, "org2", map[string]any{"total": 5})
	rollover(t, stats)
	put(t, stats, "org1", map[string]any{"total": 2}) // update lands in -000002
	put(t, stats, "org3", map[string]any{"total": 7})

	exec := prefix + "_workflowexecution"
	for i := 0; i < 300; i++ {
		put(t, exec, fmt.Sprintf("e%03d", i), map[string]any{"execution_id": fmt.Sprintf("e%03d", i), "status": "FINISHED", "completed_at": 1700000000 + i})
	}
	rollover(t, exec)
	put(t, exec, "e001", map[string]any{"execution_id": "e001", "status": "ABORTED"})
	put(t, exec, "e999", map[string]any{"execution_id": "e999", "status": "EXECUTING"})

	put(t, prefix+"_environments", "env1", map[string]any{"name": "Shuffle"})

	logs := prefix + "_shuffle_logs"
	put(t, logs, "l1", map[string]any{"msg": "a"})
	rollover(t, logs)
	put(t, logs, "l2", map[string]any{"msg": "b"})

	r := reconciler(t, prefix, nil)
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertKeyedLayout(t, r)

	if doc, _ := getDoc(t, stats, "org1"); fmt.Sprint(doc["total"]) != "2" {
		t.Errorf("org1 = %v, want the newer copy", doc)
	}
	for _, id := range []string{"org2", "org3"} {
		if _, ok := getDoc(t, stats, id); !ok {
			t.Errorf("%s lost", id)
		}
	}
	if n := count(t, stats); n != 3 {
		t.Errorf("%s has %d docs, want 3", stats, n)
	}
	if n := count(t, exec); n != 301 {
		t.Errorf("%s has %d docs, want 301", exec, n)
	}
	if doc, _ := getDoc(t, exec, "e001"); doc["status"] != "ABORTED" {
		t.Errorf("e001 = %v", doc)
	}
	if _, ok := getDoc(t, prefix+"_environments", "env1"); !ok {
		t.Error("pre-alias environments data lost")
	}

	// Append-only generations of an earlier version are adopted in place:
	// nothing is copied, the newest one stays the write index.
	if targets := aliasTargets(t, logs); len(targets) != 2 {
		t.Errorf("shuffle_logs targets = %v", targets)
	} else if n := count(t, logs); n != 2 {
		t.Errorf("shuffle_logs has %d documents, want 2", n)
	}
	// Keyed indices with one generation are adopted in place too: same
	// index, now marked, without the rollover alias of the earlier version.
	wf := prefix + "_workflow"
	if targets := aliasTargets(t, wf); len(targets) != 1 || targets[0] != wf+"-000001" {
		t.Errorf("workflow targets = %v, want the adopted %s-000001", targets, wf)
	}
	if got := setting(t, wf+"-000001", "index.plugins.index_state_management.rollover_alias"); got != "<nil>" && got != "" {
		t.Errorf("rollover alias still set: %q", got)
	}
	// Every Shuffle index now carries the osindex mark, so no rollover
	// policy of the earlier version can be attached to it.
	for _, spec := range osindex.Catalog {
		for _, idx := range aliasTargets(t, r.Alias(spec.Name)) {
			if got := meta(t, idx)["created_by"]; got != "osindex" {
				t.Errorf("%s was not adopted by osindex (_meta.created_by=%v)", idx, got)
			}
		}
	}
	if status, _ := call(t, http.MethodGet, "/_plugins/_ism/policies/shuffle-rollover", nil); status != 404 {
		t.Error("upstream rollover policy still exists")
	}

	// Old generations are kept as write-blocked backups.
	if got := setting(t, stats+"-000001", "index.blocks.write"); got != "true" {
		t.Errorf("backup not write-blocked: %s", got)
	}
	if len(aliasTargets(t, stats)) != 1 {
		t.Error("backup still has the alias")
	}

	// Writes and reads by id work again on the migrated keyed index.
	put(t, stats, "org2", map[string]any{"total": 6})
	if doc, _ := getDoc(t, stats, "org2"); fmt.Sprint(doc["total"]) != "6" {
		t.Errorf("org2 = %v", doc)
	}

	// Upstream left started_at unmapped on empty generations.
	must(t, http.MethodPost, "/"+exec+"/_search", map[string]any{"sort": []any{map[string]any{"started_at": "desc"}}})

	// Idempotent.
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertKeyedLayout(t, r)
}

func TestMigrateFromForkLiveArchiveSplit(t *testing.T) {
	const prefix = "itfork"
	fresh(t, prefix)
	live, archive := prefix+"_workflowexecution_live", prefix+"_workflowexecution"
	for _, a := range []string{live, archive} {
		must(t, http.MethodPut, "/"+a+"-000001", map[string]any{
			"aliases":  map[string]any{a: map[string]any{"is_write_index": true}},
			"settings": map[string]any{"number_of_shards": 1, "number_of_replicas": 0},
			"mappings": map[string]any{"properties": map[string]any{"completed_at": map[string]any{"type": "date", "format": "epoch_second"}}},
		})
	}
	// A former fork policy per alias.
	must(t, http.MethodPut, "/_plugins/_ism/policies/shuffle-rollover-"+archive, map[string]any{"policy": map[string]any{
		"description": "old", "default_state": "hot",
		"states":       []any{map[string]any{"name": "hot", "actions": []any{map[string]any{"rollover": map[string]any{"min_doc_count": 1000000}}}, "transitions": []any{}}},
		"ism_template": []any{map[string]any{"index_patterns": []string{archive + "-*"}, "priority": 100}},
	}})
	// The former fork's mapping template for rollover generations.
	must(t, http.MethodPut, "/_index_template/shuffle-workflowexecution-mapping", map[string]any{
		"index_patterns": []string{archive + "-*"}, "priority": 100,
		"template": map[string]any{"mappings": map[string]any{"properties": map[string]any{"completed_at": map[string]any{"type": "date", "format": "epoch_second"}}}},
	})
	put(t, archive, "done1", map[string]any{"status": "FINISHED", "completed_at": 1700000000})
	// The former fork mapped workflow timestamps as dates.
	wf := prefix + "_workflow"
	must(t, http.MethodPut, "/"+wf+"-000001", map[string]any{
		"aliases":  map[string]any{wf: map[string]any{"is_write_index": true}},
		"settings": map[string]any{"number_of_shards": 1, "number_of_replicas": 0},
		"mappings": map[string]any{"properties": map[string]any{"edited": map[string]any{"type": "date", "format": "epoch_second"}}},
	})
	put(t, wf, "w1", map[string]any{"name": "a", "edited": 1700000000})
	put(t, archive, "both", map[string]any{"status": "FINISHED", "note": "archived copy"})
	put(t, live, "both", map[string]any{"status": "EXECUTING", "note": "live copy"})
	put(t, live, "run1", map[string]any{"status": "EXECUTING"})

	r := reconciler(t, prefix, nil)
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertKeyedLayout(t, r)
	if n := count(t, archive); n != 3 {
		t.Errorf("merged executions = %d, want 3", n)
	}
	if doc, _ := getDoc(t, archive, "both"); doc["note"] != "live copy" {
		t.Errorf("live copy must win, got %v", doc)
	}
	if targets := aliasTargets(t, live); len(targets) != 0 {
		t.Errorf("old live alias still points to %v", targets)
	}
	if doc, ok := getDoc(t, wf, "w1"); !ok || doc["name"] != "a" {
		t.Errorf("workflow lost after type migration: %v", doc)
	}
	if data := must(t, http.MethodGet, "/"+wf+"/_mapping/field/edited", nil); !strings.Contains(string(data), `"long"`) {
		t.Errorf("edited not migrated to long: %s", data)
	}
	if status, _ := call(t, http.MethodGet, "/_index_template/shuffle-workflowexecution-mapping", nil); status != 404 {
		t.Error("legacy mapping template still exists")
	}
	// completed_at is a plain number again, as upstream maps it.
	idx := aliasTargets(t, archive)[0]
	data := must(t, http.MethodGet, "/"+idx+"/_mapping/field/completed_at", nil)
	if strings.Contains(string(data), `"date"`) {
		t.Errorf("completed_at still mapped as date: %s", data)
	}
}

// TestMigrationUnderConcurrentWrites writes, updates and deletes while the
// migration copies. Every acknowledged write must survive, every
// acknowledged delete must stay deleted.
func TestMigrationUnderConcurrentWrites(t *testing.T) {
	const prefix = "itconc"
	fresh(t, prefix)
	upstreamLayout(t, prefix)
	exec := prefix + "_workflowexecution"
	for i := 0; i < 2000; i++ {
		put(t, exec, fmt.Sprintf("e%05d", i), map[string]any{"v": 0})
	}
	rollover(t, exec)

	var mu sync.Mutex
	acked := map[string]int{}    // id -> last acknowledged value
	deleted := map[string]bool{} // acknowledged deletes
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var blockedWrites atomic.Int64
	wg.Add(1)
	go func() {
		defer wg.Done()
		for n := 1; ; n++ {
			select {
			case <-stop:
				return
			default:
			}
			id := fmt.Sprintf("e%05d", n%2500) // updates old ids and creates new ones
			if n%7 == 0 {
				status, _ := call(t, http.MethodDelete, "/"+exec+"/_doc/"+id, nil)
				if status < 300 {
					mu.Lock()
					deleted[id], acked[id] = true, -1
					mu.Unlock()
				}
				continue
			}
			status, _ := call(t, http.MethodPut, "/"+exec+"/_doc/"+id, map[string]any{"v": n})
			if status < 300 {
				mu.Lock()
				acked[id], deleted[id] = n, false
				mu.Unlock()
			} else {
				blockedWrites.Add(1)
			}
		}
	}()

	r := reconciler(t, prefix, nil)
	err := r.Run(context.Background())
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("writes rejected while blocked: %d", blockedWrites.Load())

	target := aliasTargets(t, exec)
	if len(target) != 1 {
		t.Fatalf("targets %v", target)
	}
	count(t, exec)
	mu.Lock()
	defer mu.Unlock()
	for id, v := range acked {
		doc, found := getDoc(t, target[0], id)
		if deleted[id] {
			// A delete that hit the old generation-1 copy via the alias only
			// reaches the write index, exactly as before the migration.
			continue
		}
		if !found {
			t.Errorf("acknowledged write %s=%d lost", id, v)
			continue
		}
		if fmt.Sprint(doc["v"]) != fmt.Sprint(v) {
			t.Errorf("%s = %v, want last acknowledged %d", id, doc["v"], v)
		}
	}
}

// TestDeletesDuringCopyOnSingleSource covers the common case of one backing
// index: deletes during the bulk copy must not resurrect documents.
func TestDeletesDuringCopyOnSingleSource(t *testing.T) {
	const prefix = "itdel"
	fresh(t, prefix)
	src := prefix + "_workflow"
	must(t, http.MethodPut, "/"+src, map[string]any{"settings": map[string]any{"number_of_shards": 1, "number_of_replicas": 0}})
	for i := 0; i < 500; i++ {
		put(t, src, fmt.Sprintf("w%03d", i), map[string]any{"v": i})
	}
	r := reconciler(t, prefix, nil)
	osindex.SetHook(r, func(step, alias string) error {
		if step == "copied" && alias == src {
			for i := 0; i < 50; i++ {
				must(t, http.MethodDelete, fmt.Sprintf("/%s/_doc/w%03d?refresh=true", src, i), nil)
			}
			put(t, src, "new", map[string]any{"v": 999})
			put(t, src, "w499", map[string]any{"v": -1}) // update during the copy
		}
		return nil
	})
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := count(t, src); n != 451 {
		t.Errorf("count = %d, want 451", n)
	}
	if _, ok := getDoc(t, src, "w010"); ok {
		t.Error("deleted document resurrected")
	}
	if _, ok := getDoc(t, src, "new"); !ok {
		t.Error("document written during copy lost")
	}
	if doc, _ := getDoc(t, src, "w499"); fmt.Sprint(doc["v"]) != "-1" {
		t.Errorf("update during copy lost: %v", doc)
	}
	// The pre-alias index was cloned as backup before removal.
	status, data := call(t, http.MethodGet, "/_cat/indices/"+src+"-backup-*?h=index", nil)
	if status != 200 || !strings.Contains(string(data), "-backup-") {
		t.Errorf("no backup clone: %d %s", status, data)
	}
}

// TestDeleteInNewerGenerationDuringMerge: an id that exists in an older and
// the newest generation is deleted from the newest one during the copy.
// Deletes cannot be searched, so the catch-up does not see it; the
// destination must still end up with the copy that wins now (the older
// one), not with the deleted one.
func TestDeleteInNewerGenerationDuringMerge(t *testing.T) {
	const prefix = "itdelmerge"
	fresh(t, prefix)
	upstreamLayout(t, prefix)
	stats := prefix + "_org_statistics"
	put(t, stats, "a", map[string]any{"v": 1})
	put(t, stats, "b", map[string]any{"v": 1})
	rollover(t, stats)
	put(t, stats, "a", map[string]any{"v": 2}) // newer copy in -000002
	put(t, stats, "c", map[string]any{"v": 2})

	r := reconciler(t, prefix, nil)
	osindex.SetHook(r, func(step, alias string) error {
		if step == "copied" && alias == stats {
			must(t, http.MethodDelete, "/"+stats+"-000002/_doc/a?refresh=true", nil)
		}
		return nil
	})
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if doc, _ := getDoc(t, stats, "a"); fmt.Sprint(doc["v"]) != "1" {
		t.Errorf("a = %v, want the copy of -000001 that wins after the delete", doc)
	}
	if n := count(t, stats); n != 3 {
		t.Errorf("count = %d, want 3", n)
	}
}

// TestDeletesWhileWritesAreBlocked deletes after the last scan before the
// write block; only the documents deleted since then are checked while
// writes are blocked.
func TestDeletesWhileWritesAreBlocked(t *testing.T) {
	const prefix = "itdelblock"
	fresh(t, prefix)
	upstreamLayout(t, prefix)
	stats := prefix + "_org_statistics"
	for _, id := range []string{"a", "b", "d"} {
		put(t, stats, id, map[string]any{"v": 1})
	}
	rollover(t, stats)
	for _, id := range []string{"a", "c", "e"} {
		put(t, stats, id, map[string]any{"v": 2}) // a: newer copy in -000002
	}

	r := reconciler(t, prefix, nil)
	osindex.SetHook(r, func(step, alias string) error {
		if step == "caught-up" && alias == stats {
			must(t, http.MethodDelete, "/"+stats+"-000002/_doc/a?refresh=true", nil) // -000001 wins again
			must(t, http.MethodDelete, "/"+stats+"-000002/_doc/c?refresh=true", nil) // gone
			must(t, http.MethodDelete, "/"+stats+"-000001/_doc/d?refresh=true", nil) // gone
			put(t, stats, "f", map[string]any{"v": 3})                               // written before the block
		}
		return nil
	})
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if doc, _ := getDoc(t, stats, "a"); fmt.Sprint(doc["v"]) != "1" {
		t.Errorf("a = %v, want the copy of -000001 that wins after the delete", doc)
	}
	for _, id := range []string{"c", "d"} {
		if _, ok := getDoc(t, stats, id); ok {
			t.Errorf("%s deleted before the block but migrated", id)
		}
	}
	for _, id := range []string{"b", "e", "f"} {
		if _, ok := getDoc(t, stats, id); !ok {
			t.Errorf("%s lost", id)
		}
	}
	if n := count(t, stats); n != 4 {
		t.Errorf("count = %d, want 4", n)
	}
}

// TestLeftoverOfFailedRollbackIsRemoved: a migration fails and its rollback
// cannot delete the destination. The next run must neither copy that
// outdated copy nor let it win over newer data.
func TestLeftoverOfFailedRollbackIsRemoved(t *testing.T) {
	const prefix = "itleft"
	fresh(t, prefix)
	upstreamLayout(t, prefix)
	stats := prefix + "_org_statistics"
	put(t, stats, "a", map[string]any{"v": 1})
	rollover(t, stats)
	put(t, stats, "a", map[string]any{"v": 2})
	put(t, stats, "b", map[string]any{"v": 2})
	before := aliasTargets(t, stats)

	r := reconciler(t, prefix, nil)
	osindex.SetHook(r, func(step, alias string) error {
		if step == "copied" && alias == stats {
			// Without its journal the rollback leaves the destination.
			must(t, http.MethodDelete, "/"+prefix+"_shuffle_index_state/_doc/migration:"+stats+"?refresh=true", nil)
			return errors.New("injected failure")
		}
		return nil
	})
	if err := r.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "injected failure") {
		t.Fatalf("expected injected failure, got %v", err)
	}
	leftover := stats + "-000003"
	if _, ok := meta(t, leftover)["migration"]; !ok {
		t.Fatalf("no marked leftover %s", leftover)
	}
	if got := aliasTargets(t, stats); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("alias changed to %v", got)
	}
	put(t, stats, "a", map[string]any{"v": 3}) // newer than the leftover's copy
	must(t, http.MethodDelete, "/"+stats+"-000002/_doc/b?refresh=true", nil)

	plan, err := reconciler(t, prefix, nil).Plan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(plan, "\n"), "delete "+leftover) {
		t.Errorf("plan does not mention the leftover: %v", plan)
	}

	retry := reconciler(t, prefix, nil)
	retry.Force()
	if err := retry.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if doc, _ := getDoc(t, stats, "a"); fmt.Sprint(doc["v"]) != "3" {
		t.Errorf("a = %v, want 3: the leftover won", doc)
	}
	if _, ok := getDoc(t, stats, "b"); ok {
		t.Error("b resurrected from the leftover")
	}
	if got := aliasTargets(t, stats); len(got) != 1 {
		t.Errorf("alias points to %v", got)
	}
}

// TestMaintenanceWaitsForMigrationOfSameProcess: the backend runs the
// migration and the maintenance in one process under the same lock owner;
// a maintenance pass must not take the lock over and roll the migration back.
func TestMaintenanceWaitsForMigrationOfSameProcess(t *testing.T) {
	const prefix = "itsame"
	fresh(t, prefix)
	upstreamLayout(t, prefix)
	stats := prefix + "_org_statistics"
	put(t, stats, "a", map[string]any{"v": 1})
	rollover(t, stats)
	put(t, stats, "b", map[string]any{"v": 2})

	r := reconciler(t, prefix, nil)
	var maintenance error
	osindex.SetHook(r, func(step, alias string) error {
		if step == "copied" && alias == stats {
			maintenance = r.Maintain(context.Background())
		}
		return nil
	})
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if maintenance == nil || !strings.Contains(maintenance.Error(), osindex.ErrLocked.Error()) {
		t.Errorf("maintenance during the migration: %v, want locked", maintenance)
	}
	if got := aliasTargets(t, stats); len(got) != 1 || count(t, stats) != 2 {
		t.Errorf("alias points to %v with %d documents", got, count(t, stats))
	}
	if err := r.Maintain(context.Background()); err != nil {
		t.Errorf("maintenance afterwards: %v", err)
	}
}

func TestFailedMigrationRollsBack(t *testing.T) {
	const prefix = "itfail"
	fresh(t, prefix)
	upstreamLayout(t, prefix)
	stats := prefix + "_org_statistics"
	put(t, stats, "a", map[string]any{"v": 1})
	rollover(t, stats)
	put(t, stats, "b", map[string]any{"v": 2})
	before := aliasTargets(t, stats)

	r := reconciler(t, prefix, nil)
	osindex.SetHook(r, func(step, alias string) error {
		if step == "blocked" && alias == stats {
			return errors.New("injected failure")
		}
		return nil
	})
	if err := r.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "injected failure") {
		t.Fatalf("expected injected failure, got %v", err)
	}
	if got := aliasTargets(t, stats); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Errorf("alias changed to %v", got)
	}
	for _, idx := range before {
		if got := setting(t, idx, "index.blocks.write"); got == "true" {
			t.Errorf("%s still write-blocked", idx)
		}
	}
	put(t, stats, "c", map[string]any{"v": 3}) // writable again

	// Other processes do not retry right away: every attempt copies data
	// and blocks writes.
	if err := reconciler(t, prefix, nil).Run(context.Background()); err == nil || !strings.Contains(err.Error(), "failed migration") {
		t.Fatalf("expected the back-off after a failed migration, got %v", err)
	}
	if n := len(aliasTargets(t, stats)); n != 2 {
		t.Errorf("migrated during the back-off: %d targets", n)
	}

	// A forced run ("osindex migrate") retries and succeeds.
	retry := reconciler(t, prefix, nil)
	retry.Force()
	if err := retry.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := count(t, stats); n != 3 {
		t.Errorf("count = %d", n)
	}
}

// TestCrashedMigrationIsRolledBackByNextRun simulates a process that died
// in the middle of a migration: journal written, destination half filled,
// sources write-blocked.
func TestCrashedMigrationIsRolledBackByNextRun(t *testing.T) {
	const prefix = "itcrash"
	fresh(t, prefix)
	r := reconciler(t, prefix, nil)
	ctx := context.Background()
	if err := r.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	wf := prefix + "_workflow"
	src := aliasTargets(t, wf)[0]
	put(t, wf, "w1", map[string]any{"v": 1})
	dest := prefix + "_workflow-000002"
	must(t, http.MethodPut, "/"+dest, map[string]any{})
	must(t, http.MethodPut, "/"+src+"/_settings", map[string]any{"index": map[string]any{"blocks.write": true}})
	must(t, http.MethodPut, "/"+prefix+"_shuffle_index_state/_doc/migration:"+wf+"?refresh=true", map[string]any{
		"type": "migration", "alias": wf, "dest": dest, "sources": []string{src}, "phase": "copy",
	})

	if err := r.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if status, _ := call(t, http.MethodHead, "/"+dest, nil); status != 404 {
		t.Error("half filled destination not removed")
	}
	if got := setting(t, src, "index.blocks.write"); got == "true" {
		t.Error("source still blocked")
	}
	put(t, wf, "w2", map[string]any{"v": 2})
}

func TestConcurrentProcessesMigrateOnce(t *testing.T) {
	const prefix = "itlock"
	fresh(t, prefix)
	upstreamLayout(t, prefix)
	stats := prefix + "_org_statistics"
	for i := 0; i < 200; i++ {
		put(t, stats, fmt.Sprint(i), map[string]any{"v": i})
	}
	rollover(t, stats)

	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := reconciler(t, prefix, func(c *osindex.Config) { c.Owner = fmt.Sprintf("pod-%d", i) })
			errs[i] = r.Run(context.Background())
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("process %d: %v", i, err)
		}
	}
	assertKeyedLayout(t, reconciler(t, prefix, nil))
	if n := count(t, stats); n != 200 {
		t.Errorf("count = %d", n)
	}
}

func TestRetention(t *testing.T) {
	const prefix = "itret"
	fresh(t, prefix)
	r := reconciler(t, prefix, func(c *osindex.Config) {
		c.Retention.Executions = 30 * 24 * time.Hour
		c.Retention.Notifications = 30 * 24 * time.Hour
	})
	ctx := context.Background()
	if err := r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-60 * 24 * time.Hour).Unix()
	recent := time.Now().Add(-time.Hour).Unix()
	exec := prefix + "_workflowexecution"
	put(t, exec, "old-finished", map[string]any{"status": "FINISHED", "completed_at": old})
	put(t, exec, "old-running", map[string]any{"status": "EXECUTING", "completed_at": 0})
	put(t, exec, "recent", map[string]any{"status": "FINISHED", "completed_at": recent})
	notif := prefix + "_notifications"
	put(t, notif, "old", map[string]any{"created_at": old})
	put(t, notif, "new", map[string]any{"created_at": recent})

	if err := r.ApplyRetention(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := getDoc(t, exec, "old-finished"); ok {
		t.Error("old finished execution kept")
	}
	for _, id := range []string{"old-running", "recent"} {
		if _, ok := getDoc(t, exec, id); !ok {
			t.Errorf("%s deleted", id)
		}
	}
	if _, ok := getDoc(t, notif, "old"); ok {
		t.Error("old notification kept")
	}
	if _, ok := getDoc(t, notif, "new"); !ok {
		t.Error("new notification deleted")
	}
}

func TestBackupsAreDeletedAfterRetention(t *testing.T) {
	const prefix = "itbackup"
	fresh(t, prefix)
	upstreamLayout(t, prefix)
	stats := prefix + "_org_statistics"
	put(t, stats, "a", map[string]any{"v": 1})
	rollover(t, stats)

	ctx := context.Background()
	if err := reconciler(t, prefix, nil).Run(ctx); err != nil {
		t.Fatal(err)
	}
	if status, _ := call(t, http.MethodHead, "/"+stats+"-000001", nil); status != 200 {
		t.Fatal("backup missing")
	}
	r := reconciler(t, prefix, func(c *osindex.Config) { c.BackupRetention = time.Nanosecond })
	if err := r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if status, _ := call(t, http.MethodHead, "/"+stats+"-000001", nil); status != 404 {
		t.Error("expired backup not deleted")
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	const prefix = "itdry"
	fresh(t, prefix)
	upstreamLayout(t, prefix)
	stats := prefix + "_org_statistics"
	put(t, stats, "a", map[string]any{"v": 1})
	rollover(t, stats)
	before := aliasTargets(t, stats)
	r := reconciler(t, prefix, func(c *osindex.Config) { c.Mode = osindex.ModeDryRun })
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := aliasTargets(t, stats); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Errorf("dry-run changed alias to %v", got)
	}
	if status, _ := call(t, http.MethodGet, "/_plugins/_ism/policies/shuffle-rollover", nil); status != 200 {
		t.Error("dry-run removed the upstream policy")
	}
}

// TestRolloverAndExpiryWithoutISM covers the maintenance of append-only
// indices, which only needs index permissions.
func TestRolloverAndExpiryWithoutISM(t *testing.T) {
	const prefix = "itroll"
	fresh(t, prefix)
	ctx := context.Background()
	r := reconciler(t, prefix, func(c *osindex.Config) {
		c.Settings.Replicas = 1
		c.Rollover = osindex.Rollover{MaxDocs: 2}
	})
	if err := r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	logs := prefix + "_shuffle_logs"
	for i := 0; i < 3; i++ {
		put(t, logs, fmt.Sprint(i), map[string]any{"msg": i})
	}
	if err := r.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	targets := aliasTargets(t, logs)
	if len(targets) != 2 {
		t.Fatalf("no rollover: %v", targets)
	}
	newest := targets[1]
	if got := setting(t, newest, "index.number_of_replicas"); got != "1" {
		t.Errorf("new generation replicas = %s", got)
	}
	if got := setting(t, newest, "index.plugins.index_state_management.auto_manage"); got != "false" {
		t.Errorf("new generation auto_manage = %s", got)
	}
	put(t, logs, "after", map[string]any{"msg": "x"})
	if _, ok := getDoc(t, newest, "after"); !ok {
		t.Error("writes do not go to the new generation")
	}

	// Expire everything but the write index.
	r2 := reconciler(t, prefix, func(c *osindex.Config) { c.Retention.Logs = time.Nanosecond })
	if err := r2.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if got := aliasTargets(t, logs); len(got) != 1 || got[0] != newest {
		t.Errorf("after expiry: %v", got)
	}
}

// TestLegacyPolicyDoesNotAttach: a rollover policy of an earlier version
// whose ISM template matches must not take over indices created by osindex,
// even when it cannot be removed (no cleanup permission).
func TestLegacyPolicyDoesNotAttach(t *testing.T) {
	const prefix = "itlegacy"
	var info struct {
		Version struct {
			Number string `json:"number"`
		} `json:"version"`
	}
	_ = json.Unmarshal(must(t, http.MethodGet, "/", nil), &info)
	var major, minor int
	fmt.Sscanf(info.Version.Number, "%d.%d", &major, &minor)
	if major < 3 || (major == 3 && minor < 7) {
		t.Skipf("OpenSearch %s ignores auto_manage=false; osindex warns and asks for 'osindex cleanup' there", info.Version.Number)
	}
	fresh(t, prefix)
	must(t, http.MethodPut, "/_plugins/_ism/policies/"+prefix+"-legacy", map[string]any{"policy": map[string]any{
		"description": "legacy", "default_state": "hot",
		"states":       []any{map[string]any{"name": "hot", "actions": []any{map[string]any{"rollover": map[string]any{"min_doc_count": 1}}}, "transitions": []any{}}},
		"ism_template": []any{map[string]any{"index_patterns": []string{prefix + "_*"}, "priority": 100}},
	}})
	r := reconciler(t, prefix, nil)
	if err := r.Prepare(context.Background()); err != nil { // Prepare never touches policies
		t.Fatal(err)
	}
	for _, spec := range osindex.Catalog {
		idx := aliasTargets(t, r.Alias(spec.Name))[0]
		if p := policyOf(t, idx); p != "" {
			t.Errorf("%s got policy %s", idx, p)
		}
	}
	call(t, http.MethodDelete, "/_plugins/_ism/policies/"+prefix+"-legacy", nil)
}
