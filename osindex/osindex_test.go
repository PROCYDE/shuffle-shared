package osindex

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestConfigFromEnvDefaults(t *testing.T) {
	cfg, err := ConfigFromEnv(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	// Without a prefix the indices have generic names: off unless asked for.
	if cfg.Mode != ModeOff || cfg.Settings != (Settings{Shards: 3, Replicas: 1, RefreshInterval: "30s"}) {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.CopyRate != 1000 || cfg.MaxWriteBlock != 30*time.Second {
		t.Fatalf("unexpected migration defaults: %+v", cfg)
	}
	withPrefix, err := ConfigFromEnv(env(map[string]string{"SHUFFLE_OPENSEARCH_INDEX_PREFIX": "acme"}))
	if err != nil || withPrefix.Mode != ModeAuto {
		t.Fatalf("with a prefix: mode %s, %v", withPrefix.Mode, err)
	}
	explicit, err := ConfigFromEnv(env(map[string]string{"SHUFFLE_OPENSEARCH_INDEX_MANAGEMENT": "auto"}))
	if err != nil || explicit.Mode != ModeAuto {
		t.Fatalf("explicit auto without prefix: mode %s, %v", explicit.Mode, err)
	}
	if cfg.Retention != (Retention{}) {
		t.Fatalf("retention must be off by default, got %+v", cfg.Retention)
	}
	if cfg.BackupRetention != 7*24*time.Hour {
		t.Fatalf("backup retention = %s", cfg.BackupRetention)
	}
}

func TestConfigFromEnv(t *testing.T) {
	cfg, err := ConfigFromEnv(env(map[string]string{
		"SHUFFLE_OPENSEARCH_INDEX_PREFIX":         "Acme",
		"SHUFFLE_OPENSEARCH_REPLICAS":             "2",
		"SHUFFLE_OPENSEARCH_SHARDS":               "5",
		"SHUFFLE_OPENSEARCH_REFRESH_INTERVAL":     "5s",
		"SHUFFLE_OPENSEARCH_RETENTION_EXECUTIONS": "365d",
		"SHUFFLE_OPENSEARCH_BACKUP_RETENTION":     "0",
		"SHUFFLE_OPENSEARCH_INDEX_MANAGEMENT":     "dry-run",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := Settings{Shards: 5, Replicas: 2, RefreshInterval: "5s"}
	if cfg.Settings != want || cfg.Prefix != "Acme" || cfg.Mode != ModeDryRun {
		t.Fatalf("got %+v", cfg)
	}
	if cfg.Retention.Executions != 365*24*time.Hour || cfg.BackupRetention != 0 {
		t.Fatalf("durations: %+v / %s", cfg.Retention, cfg.BackupRetention)
	}
}

func TestConfigFromEnvLegacyUpstreamVariables(t *testing.T) {
	cfg, err := ConfigFromEnv(env(map[string]string{
		"OPENSEARCH_INDEX_CONFIG":     `{"settings":{"index":{"number_of_shards":1,"number_of_replicas":0}},"mappings":{"dynamic":"strict"}}`,
		"OPENSEARCH_INDEX_ROLLOVER":   `{"conditions":{"max_age":"30d","max_docs":10}}`,
		"SHUFFLE_OPENSEARCH_REPLICAS": "2", // dedicated variable wins
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Settings.Shards != 1 || cfg.Settings.Replicas != 2 {
		t.Fatalf("settings: %+v", cfg.Settings)
	}
	if cfg.Rollover.MaxAge != "30d" || cfg.Rollover.MaxDocs != 10 {
		t.Fatalf("rollover: %+v", cfg.Rollover)
	}
}

func TestConfigFromEnvRejectsInvalidValues(t *testing.T) {
	for k, v := range map[string]string{
		"SHUFFLE_OPENSEARCH_REPLICAS":             "-1",
		"SHUFFLE_OPENSEARCH_SHARDS":               "0",
		"SHUFFLE_OPENSEARCH_INDEX_MANAGEMENT":     "yes",
		"SHUFFLE_OPENSEARCH_RETENTION_EXECUTIONS": "forever",
	} {
		if _, err := ConfigFromEnv(env(map[string]string{k: v})); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s=%s: expected error naming the variable, got %v", k, v, err)
		}
	}
}

func TestBelongsTo(t *testing.T) {
	n := naming{prefix: "shuffle"}
	cases := map[string]bool{
		"shuffle_workflow":                        true, // pre-alias concrete index
		"shuffle_workflow-000001":                 true,
		"shuffle_workflow-000012":                 true,
		"shuffle_shuffle_workflow-000003":         true, // double prefix bug
		"shuffle_workflow_revisions-000001":       false,
		"shuffle_workflowapp-000001":              false,
		"shuffle_workflow-backup-20261127t120000": false,
		"shuffle_workflow-1":                      false,
	}
	for index, want := range cases {
		if got := n.belongsTo(index, "workflow"); got != want {
			t.Errorf("belongsTo(%q) = %v, want %v", index, got, want)
		}
	}
	if !(naming{}).belongsTo("workflow-000002", "workflow") || (naming{}).belongsTo("workflowexecution_live-000001", "workflowexecution") {
		t.Error("unprefixed naming broken")
	}
}

func state(indices map[string][]string) *clusterState {
	st := &clusterState{indices: map[string]*indexInfo{}, aliases: map[string][]string{}, backups: map[string]bool{}}
	for name, aliases := range indices {
		info := &indexInfo{Name: name, Aliases: map[string]aliasInfo{}, Settings: indexSettings{Shards: "3"}}
		// created by osindex unless a test says otherwise
		info.Mappings = map[string]any{"_meta": map[string]any{createdByKey: createdByValue}}
		for _, a := range aliases {
			info.Aliases[a] = aliasInfo{}
			st.aliases[a] = append(st.aliases[a], name)
		}
		st.indices[name] = info
	}
	return st
}

func specByName(name string) Spec {
	for _, s := range Catalog {
		if s.Name == name {
			return s
		}
	}
	panic(name)
}

func TestPlan(t *testing.T) {
	r := New(nil, Config{Prefix: "shuffle", Settings: Settings{Shards: 3}}, func(string, ...any) {})

	cases := []struct {
		name        string
		spec        string
		indices     map[string][]string
		wantAction  action
		wantSources []string
		wantDest    string
	}{
		{
			name:       "fresh cluster",
			spec:       "workflow",
			indices:    map[string][]string{},
			wantAction: actionNone,
		},
		{
			name:       "single healthy generation",
			spec:       "workflow",
			indices:    map[string][]string{"shuffle_workflow-000001": {"shuffle_workflow"}},
			wantAction: actionInPlace,
		},
		{
			name: "upstream rolled a keyed index over",
			spec: "org_statistics",
			indices: map[string][]string{
				"shuffle_org_statistics-000001": {"shuffle_org_statistics"},
				"shuffle_org_statistics-000002": {"shuffle_org_statistics"},
			},
			wantAction:  actionMigrate,
			wantSources: []string{"shuffle_org_statistics-000001", "shuffle_org_statistics-000002"},
			wantDest:    "shuffle_org_statistics-000003",
		},
		{
			name: "fork live/archive split",
			spec: "workflowexecution",
			indices: map[string][]string{
				"shuffle_workflowexecution-000001":      {"shuffle_workflowexecution"},
				"shuffle_workflowexecution-000002":      {"shuffle_workflowexecution"},
				"shuffle_workflowexecution_live-000001": {"shuffle_workflowexecution_live"},
			},
			wantAction: actionMigrate,
			// live wins over the archive, newer archive generations over older
			wantSources: []string{"shuffle_workflowexecution-000001", "shuffle_workflowexecution-000002", "shuffle_workflowexecution_live-000001"},
			wantDest:    "shuffle_workflowexecution-000003",
		},
		{
			name:        "pre-alias concrete index",
			spec:        "workflow",
			indices:     map[string][]string{"shuffle_workflow": nil},
			wantAction:  actionMigrate,
			wantSources: []string{"shuffle_workflow"},
			wantDest:    "shuffle_workflow-000001",
		},
		{
			name: "double prefix leftover",
			spec: "environments",
			indices: map[string][]string{
				"shuffle_shuffle_environments-000001": {"shuffle_shuffle_environments"},
				"shuffle_environments-000001":         {"shuffle_environments"},
			},
			wantAction:  actionMigrate,
			wantSources: []string{"shuffle_environments-000001", "shuffle_shuffle_environments-000001"},
			wantDest:    "shuffle_environments-000002",
		},
		{
			name: "append-only generations are fine",
			spec: "shuffle_logs",
			indices: map[string][]string{
				"shuffle_shuffle_logs-000001": {"shuffle_shuffle_logs"},
				"shuffle_shuffle_logs-000002": {"shuffle_shuffle_logs"},
			},
			wantAction: actionInPlace,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := r.plan(specByName(tc.spec), state(tc.indices))
			if p.action != tc.wantAction {
				t.Fatalf("action = %v (%s), want %v", p.action, p.describe(), tc.wantAction)
			}
			if tc.wantAction == actionMigrate {
				if !reflect.DeepEqual(p.sources, tc.wantSources) || p.dest != tc.wantDest {
					t.Fatalf("got %v -> %s, want %v -> %s", p.sources, p.dest, tc.wantSources, tc.wantDest)
				}
			}
		})
	}
}

func TestPlanIgnoresBackupsButSkipsTheirGenerations(t *testing.T) {
	r := New(nil, Config{Prefix: "shuffle", Settings: Settings{Shards: 3}}, func(string, ...any) {})
	st := state(map[string][]string{
		"shuffle_workflow-000001": nil, // backup of an earlier migration
		"shuffle_workflow-000002": {"shuffle_workflow"},
		"shuffle_workflow-000003": {"shuffle_workflow"},
	})
	st.backups["shuffle_workflow-000001"] = true
	p := r.plan(specByName("workflow"), st)
	if p.action != actionMigrate || p.dest != "shuffle_workflow-000004" || len(p.sources) != 2 {
		t.Fatalf("got %s", p.describe())
	}
}

func TestLeftoversAreNoSources(t *testing.T) {
	r := New(nil, Config{Prefix: "shuffle", Settings: Settings{Shards: 3}}, func(string, ...any) {})
	st := state(map[string][]string{
		"shuffle_workflow-000001": {"shuffle_workflow"},
		"shuffle_workflow-000002": {"shuffle_workflow"},
		"shuffle_workflow-000003": nil, // destination of a failed migration
	})
	st.indices["shuffle_workflow-000003"].Mappings["_meta"].(map[string]any)[migrationKey] = "token"
	st.leftovers = map[string]bool{}
	for name, info := range st.indices {
		if isLeftover(info) {
			st.leftovers[name] = true
		}
	}
	if len(st.leftovers) != 1 || !st.leftovers["shuffle_workflow-000003"] {
		t.Fatalf("leftovers = %v", st.leftovers)
	}
	p := r.plan(specByName("workflow"), st)
	if p.action != actionMigrate || p.dest != "shuffle_workflow-000004" || strings.Join(p.sources, ",") != "shuffle_workflow-000001,shuffle_workflow-000002" {
		t.Fatalf("got %s", p.describe())
	}
	// A finished migration's destination carries the alias.
	if isLeftover(&indexInfo{Aliases: map[string]aliasInfo{"shuffle_workflow": {}}, Mappings: map[string]any{"_meta": map[string]any{migrationKey: "token"}}}) {
		t.Error("destination with alias taken for a leftover")
	}
}

func TestPlanReshardOnlyWhenEnabled(t *testing.T) {
	st := state(map[string][]string{"shuffle_workflow-000001": {"shuffle_workflow"}})
	off := New(nil, Config{Prefix: "shuffle", Settings: Settings{Shards: 5}}, func(string, ...any) {})
	if p := off.plan(specByName("workflow"), st); p.action != actionInPlace {
		t.Fatalf("without reshard: %s", p.describe())
	}
	on := New(nil, Config{Prefix: "shuffle", Settings: Settings{Shards: 5}, Reshard: true}, func(string, ...any) {})
	if p := on.plan(specByName("workflow"), st); p.action != actionMigrate {
		t.Fatalf("with reshard: %s", p.describe())
	}
}

func TestSameDocumentIgnoresKeyOrder(t *testing.T) {
	a := json.RawMessage(`{"id":"1","n":1.0}`)
	b := json.RawMessage(`{"n":1.0,"id":"1"}`)
	if !sameDocument(a, b) {
		t.Fatal("documents should be equal")
	}
	if sameDocument(a, json.RawMessage(`{"id":"1","n":2}`)) {
		t.Fatal("documents should differ")
	}
}

func TestPatternsStayWithinShuffle(t *testing.T) {
	for _, prefix := range []string{"", "acme"} {
		n := naming{prefix: prefix}
		for _, p := range n.patterns() {
			if p == "*" || p == "acme_*" || strings.HasPrefix(p, "*") {
				t.Errorf("prefix %q: pattern %q matches indices of other applications", prefix, p)
			}
		}
	}
	n := naming{prefix: "acme"}
	for _, name := range []string{"acme_workflow", "acme_workflow-000003", "acme_users", "acme_workflowqueue-x", "acme_shuffle_index_state", "acme_workflow-backup-20260101t000000", "acme_acme_workflow-000001"} {
		if !n.owns(name) {
			t.Errorf("%s not owned", name)
		}
	}
	for _, name := range []string{"acme_dev_users", "acme_dev_workflow-000001", "acme_other", "users", "acmeworkflow"} {
		if n.owns(name) {
			t.Errorf("%s of another application owned", name)
		}
	}
}

func TestRolloverConditions(t *testing.T) {
	r := New(nil, Config{Rollover: Rollover{MaxAge: "90d", MaxSize: "40gb", MaxDocs: 10}}, func(string, ...any) {})
	got := r.rolloverConditions()
	if got["max_age"] != "90d" || got["max_size"] != "40gb" || got["max_docs"] != int64(10) {
		t.Fatalf("conditions: %v", got)
	}
	if s := r.newIndexSettings(); s["plugins.index_state_management.auto_manage"] != false {
		t.Fatalf("new indices must not be managed by rollover policies of earlier versions: %v", s)
	}
}

func TestVersionBefore(t *testing.T) {
	for v, want := range map[string]bool{"3.2.0": true, "3.7.0": false, "3.10.1": false, "2.19.0": true, "4.0.0": false, "garbage": true} {
		if got := versionBefore(v, 3, 7); got != want {
			t.Errorf("versionBefore(%q) = %v", v, got)
		}
	}
}

func TestMainUsage(t *testing.T) {
	var out strings.Builder
	if code := MainWithIO([]string{"-user", "admin"}, env(nil), strings.NewReader(""), &out, &out); code != 2 || !strings.Contains(out.String(), "usage:") {
		t.Fatalf("code %d, output %q", code, out.String())
	}
}

func TestCleanupCommands(t *testing.T) {
	var out, errs strings.Builder
	code := MainWithIO([]string{"cleanup-commands"}, env(map[string]string{"SHUFFLE_OPENSEARCH_INDEX_PREFIX": "acme"}), strings.NewReader(""), &out, &errs)
	if code != 0 {
		t.Fatalf("code %d: %s", code, errs.String())
	}
	for _, want := range []string{
		"POST _plugins/_ism/remove/acme_workflowexecution*",
		"DELETE _plugins/_ism/policies/shuffle-rollover\n",
		"DELETE _plugins/_ism/policies/shuffle-rollover-acme_workflowexecution",
		"DELETE _index_template/shuffle-shuffle_logs-mapping",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
}

func TestPlanAdoptsIndicesOfEarlierVersionsInPlace(t *testing.T) {
	r := New(nil, Config{Prefix: "shuffle", Settings: Settings{Shards: 3}}, func(string, ...any) {})
	for _, name := range []string{"workflow", "shuffle_logs"} {
		alias := "shuffle_" + name
		st := state(map[string][]string{alias + "-000001": {alias}, alias + "-000002": {alias}})
		if name == "workflow" {
			st = state(map[string][]string{alias + "-000001": {alias}})
		}
		// Not created by osindex; ISM sets auto_manage=false on such indices
		// too, so that setting must not count as the mark.
		for _, info := range st.indices {
			info.Mappings = nil
			info.Settings.Plugins.ISM.RolloverAlias = alias
		}
		p := r.plan(specByName(name), st)
		if p.action != actionInPlace {
			t.Errorf("%s: %s", name, p.describe())
		}
	}
}

func TestConfigRequiresReplicas(t *testing.T) {
	if _, err := ConfigFromEnv(env(map[string]string{"SHUFFLE_OPENSEARCH_INDEX_PREFIX": "a", "SHUFFLE_OPENSEARCH_REPLICAS": "0"})); err == nil {
		t.Error("replicas=0 accepted without SHUFFLE_OPENSEARCH_ALLOW_SINGLE_COPY")
	}
	cfg, err := ConfigFromEnv(env(map[string]string{"SHUFFLE_OPENSEARCH_INDEX_PREFIX": "a", "SHUFFLE_OPENSEARCH_REPLICAS": "0", "SHUFFLE_OPENSEARCH_ALLOW_SINGLE_COPY": "true"}))
	if err != nil || cfg.Settings.Replicas != 0 {
		t.Errorf("single copy: %+v %v", cfg.Settings, err)
	}
	cfg, err = ConfigFromEnv(env(map[string]string{"OPENSEARCH_INDEX_CONFIG": `{"settings":{"number_of_replicas":0}}`, "SHUFFLE_OPENSEARCH_INDEX_PREFIX": "a"}))
	if err == nil {
		t.Errorf("upstream config with 0 replicas accepted: %+v", cfg.Settings)
	}
}

func TestLegacyRolloverKeepsLargeCounts(t *testing.T) {
	cfg := DefaultConfig()
	if err := applyLegacyRollover(&cfg, `{"conditions":{"max_docs":1000000000,"max_age":"30d","min_index_age":"1d"}}`); err != nil {
		t.Fatal(err)
	}
	if cfg.Rollover.MaxDocs != 1000000000 || cfg.Rollover.MaxAge != "30d" {
		t.Errorf("rollover %+v", cfg.Rollover)
	}
}

func TestRetryAfter(t *testing.T) {
	if retryAfter(1) != 15*time.Minute || retryAfter(2) != 30*time.Minute || retryAfter(20) != 24*time.Hour {
		t.Errorf("%s %s %s", retryAfter(1), retryAfter(2), retryAfter(20))
	}
}
