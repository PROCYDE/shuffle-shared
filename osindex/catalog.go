package osindex

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Kind describes how an index is written.
type Kind int

const (
	// Keyed indices hold documents that are read, updated and deleted by
	// id. They live in exactly one backing index behind an alias and never
	// roll over: rolling over a keyed index spreads one id across several
	// generations, after which reads by id and updates go wrong.
	Keyed Kind = iota
	// AppendOnly indices only receive new ids. They roll over by age, size
	// or document count and can expire whole generations.
	AppendOnly
)

func (k Kind) String() string {
	if k == AppendOnly {
		return "append-only"
	}
	return "keyed"
}

// Spec describes one index that Shuffle creates explicitly.
type Spec struct {
	// Name is the base name without prefix, e.g. "workflowexecution".
	Name string
	Kind Kind
	// MergeFrom lists other base names whose data is merged into this index
	// by a migration. Their copies win over copies in Name when the same id
	// exists in both. Used to fold the former live/archive split of
	// workflowexecution back into one index.
	MergeFrom []string
	// Fields are mapped explicitly. Shuffle sorts and filters on them, and a
	// sort on a field that has no mapping yet fails, e.g. on an empty index.
	// All of them hold unix seconds or counters.
	Fields []string
}

// timestamps are present in nearly every Shuffle document.
var timestamps = []string{"created", "edited"}

// Catalog is the set of explicitly managed indices. It covers the base
// indices of upstream Shuffle plus the indices of earlier PROCYDE layouts
// that have to be migrated.
var Catalog = []Spec{
	{Name: "workflowexecution", Kind: Keyed, MergeFrom: []string{"workflowexecution_live"},
		Fields: append([]string{"started_at", "completed_at", "priority"}, timestamps...)},
	{Name: "workflow", Kind: Keyed, Fields: timestamps},
	{Name: "workflowapp", Kind: Keyed, Fields: timestamps},
	{Name: "environments", Kind: Keyed, Fields: timestamps},
	{Name: "org_statistics", Kind: Keyed},
	{Name: "org_cache", Kind: Keyed, Fields: timestamps},
	{Name: "notifications", Kind: Keyed, Fields: append([]string{"created_at", "updated_at"}, timestamps...)},
	{Name: "datastore_ngram", Kind: Keyed},
	{Name: "datastore_category", Kind: Keyed},
	{Name: "oauth_clients", Kind: Keyed},
	{Name: "oauth_tokens", Kind: Keyed},
	{Name: "shuffle_logs", Kind: AppendOnly},
	{Name: "workflow_revisions", Kind: AppendOnly, Fields: timestamps},
	{Name: "org_cache_revisions", Kind: AppendOnly, Fields: timestamps},
}

// implicitNames are indices that Shuffle creates implicitly on first write
// (lower-cased nameKey values). A trailing "*" stands for any suffix.
var implicitNames = []string{
	"apikey", "app_execution_values*", "app_revisions", "app_stats", "auto_fix_app_labels_cache_*",
	"conversation_metadata", "conversations", "creator_stats", "device_webhook", "disabled_rules",
	"environment_stats", "files", "gmail_subscription", "hooks", "hybrid_devices",
	"live_execution_status", "oauth_codes", "oauth_token_rotations", "org_move_cache_*",
	"organizations", "partners", "pipelines", "platform_health", "reseller_deal",
	"schedules", "selected_rules", "sessions", "singul_stats", "suggestions", "synckey",
	"training", "trigger_auth", "usecases", "users", "vulnerabilities",
	"workflowappauth", "workflowappauthgroup", "workflowqueue-*",
}

// naming turns base names into concrete index names.
type naming struct {
	prefix string
}

// alias returns the alias (= the name Shuffle reads and writes) of a base.
func (n naming) alias(base string) string {
	if n.prefix == "" {
		return base
	}
	return strings.ToLower(n.prefix + "_" + base)
}

// generation returns the name of generation gen of base.
func (n naming) generation(base string, gen int) string {
	return fmt.Sprintf("%s-%06d", n.alias(base), gen)
}

// stateIndex is where locks, migration journals and backups are recorded.
func (n naming) stateIndex() string {
	return n.alias("shuffle_index_state")
}

// bases are all catalog base names, including the merged ones.
func bases() []string {
	var out []string
	for _, s := range Catalog {
		out = append(out, s.Name)
		out = append(out, s.MergeFrom...)
	}
	return out
}

// patterns are the index patterns that cover exactly Shuffle's indices: the
// aliases and generations of the catalog (also under the double prefix an
// old upstream bug produced), the indices Shuffle creates implicitly and the
// state index. They never contain "<prefix>_*": in a shared cluster another
// application may use a prefix that starts with ours (e.g. "acme" and
// "acme_dev").
func (n naming) patterns() []string {
	var out []string
	for _, b := range bases() {
		a := n.alias(b)
		out = append(out, a, a+"-*")
		if n.prefix != "" {
			d := strings.ToLower(n.prefix) + "_" + a
			out = append(out, d, d+"-*")
		}
	}
	for _, name := range implicitNames {
		out = append(out, n.alias(name))
	}
	return append(out, n.stateIndex())
}

// owns reports whether index is one of Shuffle's indices (see patterns).
func (n naming) owns(index string) bool {
	if index == n.stateIndex() {
		return true
	}
	for _, b := range bases() {
		if n.belongsTo(index, b) || strings.HasPrefix(index, n.alias(b)+"-backup-") {
			return true
		}
	}
	for _, name := range implicitNames {
		a := n.alias(name)
		if strings.HasSuffix(a, "*") {
			if strings.HasPrefix(index, strings.TrimSuffix(a, "*")) {
				return true
			}
		} else if index == a {
			return true
		}
	}
	return false
}

var generationSuffix = regexp.MustCompile(`-(\d{6,})$`)

// generationOf returns the numeric generation suffix of index, or 0.
func generationOf(index string) int {
	m := generationSuffix.FindStringSubmatch(index)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// belongsTo reports whether index is a physical index of alias: the alias
// name itself (pre-alias layouts), a generation "<alias>-NNNNNN", or the
// double-prefixed variants an old upstream bug produced.
func (n naming) belongsTo(index, base string) bool {
	alias := n.alias(base)
	candidates := []string{alias}
	if n.prefix != "" {
		candidates = append(candidates, strings.ToLower(n.prefix)+"_"+alias)
	}
	for _, c := range candidates {
		if index == c {
			return true
		}
		if strings.HasPrefix(index, c+"-") && generationOf(index) > 0 && len(index) == len(c)+1+len(generationSuffix.FindStringSubmatch(index)[1]) {
			return true
		}
	}
	return false
}

// sortByGeneration orders indices by generation, plain names first.
func sortByGeneration(indices []string) {
	sort.SliceStable(indices, func(i, j int) bool {
		gi, gj := generationOf(indices[i]), generationOf(indices[j])
		if gi != gj {
			return gi < gj
		}
		return indices[i] < indices[j]
	})
}
