// Package osindex manages Shuffle's OpenSearch indices: it creates them with
// consistent settings and mappings, repairs layouts left behind by earlier
// Shuffle versions (rolled-over keyed indices, duplicate generations, the
// former live/archive split of executions, pre-alias indices, double
// prefixes), keeps replicas and refresh interval in sync with the
// configuration, and applies optional retention.
//
// Migrations copy data while Shuffle keeps running, block writes only for a
// short catch-up, verify the result and switch the alias atomically. The
// previous indices are kept write-blocked as backups for a configurable time.
// A cluster wide lock in OpenSearch ensures only one process migrates at a
// time; a journal lets the next run roll back or finish an interrupted
// migration.
package osindex

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Reconciler applies the desired index layout to a cluster.
type Reconciler struct {
	c      *client
	cfg    Config
	naming naming
	logf   func(format string, args ...any)
	now    func() time.Time
	// hook is called between migration steps; tests use it to inject
	// failures and concurrent writes.
	hook func(step, alias string) error
	// migrated is called after an alias was switched to a new index.
	migrated func(alias string)
	// force ignores the back-off after failed migrations (command line).
	force bool
	// held is locked while this Reconciler holds the cluster lock. Its lock
	// document names the same owner, which acquireLock would otherwise take
	// over (e.g. maintenance during a migration of the same process).
	held sync.Mutex
}

// Force makes Migrate retry migrations that failed recently instead of
// waiting for their back-off (used by the command line).
func (r *Reconciler) Force() { r.force = true }

// OnMigrated registers fn to be called after an alias was switched to a
// migrated index, e.g. to drop caches filled from the old layout.
func (r *Reconciler) OnMigrated(fn func(alias string)) { r.migrated = fn }

// New returns a Reconciler. logf may be nil (log.Printf is used).
func New(doer Doer, cfg Config, logf func(format string, args ...any)) *Reconciler {
	if logf == nil {
		logf = log.Printf
	}
	if cfg.LockTTL <= 0 {
		cfg.LockTTL = DefaultConfig().LockTTL
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultConfig().PollInterval
	}
	if cfg.Owner == "" {
		cfg.Owner = DefaultConfig().Owner
	}
	return &Reconciler{
		c:      &client{doer: doer},
		cfg:    cfg,
		naming: naming{prefix: cfg.Prefix},
		logf:   logf,
		now:    time.Now,
		hook:   func(string, string) error { return nil },
	}
}

// Enabled reports whether index management is on (not ModeOff).
func (r *Reconciler) Enabled() bool { return r.cfg.Mode != ModeOff }

// Alias returns the name Shuffle uses for base (prefix applied).
func (r *Reconciler) Alias(base string) string { return r.naming.alias(base) }

// Prepare makes sure every managed index exists and that replicas and refresh
// interval of every Shuffle index match the configuration. It is
// idempotent, cheap, and safe to run from several processes at once, so it
// can run synchronously at startup before Shuffle writes anything.
func (r *Reconciler) Prepare(ctx context.Context) error {
	if r.cfg.Mode == ModeOff {
		return nil
	}
	dry := r.cfg.Mode == ModeDryRun

	if !dry {
		if err := r.ensureStateIndex(ctx); err != nil {
			return err
		}
	}

	st, err := r.inspect(ctx)
	if err != nil {
		return err
	}

	for _, spec := range Catalog {
		alias := r.naming.alias(spec.Name)
		if len(st.physical(r.naming, spec)) > 0 {
			continue
		}
		r.logf("[INFO] OpenSearch: creating %s (%s)", alias, spec.Kind)
		if dry {
			continue
		}
		body := r.newIndexBody(spec, map[string]any{alias: map[string]any{"is_write_index": true}})
		if err := r.c.createIndex(ctx, r.naming.generation(spec.Name, 1), body); err != nil && !isType(err, "resource_already_exists_exception") {
			return fmt.Errorf("create %s: %w", alias, err)
		}
	}

	if !dry {
		if err := r.reconcileDynamicSettings(ctx); err != nil {
			return err
		}
	}
	return nil
}

// reconcileDynamicSettings applies replicas and refresh interval to every
// Shuffle index, including the ones Shuffle created implicitly, the backups
// and the state index. It only touches indices that belong to Shuffle (see
// naming.owns) and never lowers the replicas of an existing index: fewer
// copies risk data on node-local storage, so that stays a manual decision.
func (r *Reconciler) reconcileDynamicSettings(ctx context.Context) error {
	indices, err := r.c.getReplicaSettings(ctx, strings.Join(r.naming.patterns(), ","))
	if err != nil {
		return err
	}
	want := r.cfg.Settings.Replicas
	names := make([]string, 0, len(indices))
	for name := range indices {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !r.naming.owns(name) {
			continue
		}
		cur := indices[name]
		have, _ := strconv.Atoi(cur.Replicas)
		settings := map[string]any{}
		switch {
		case have < want:
			settings["number_of_replicas"] = want
		case have > want:
			r.logf("[WARNING] OpenSearch: %s has %d replicas, configured are %d; lower them by hand if that is intended", name, have, want)
		}
		if cur.Blocks.Write != "true" && cur.RefreshInterval != r.cfg.Settings.RefreshInterval {
			settings["refresh_interval"] = r.cfg.Settings.RefreshInterval
		}
		if len(settings) == 0 {
			continue
		}
		if err := r.c.putSettings(ctx, name, settings); err != nil {
			// A closed or otherwise unusual index must not stop startup.
			r.logf("[WARNING] OpenSearch: updating replicas/refresh of %s: %s", name, err)
			continue
		}
		r.logf("[INFO] OpenSearch: %s: %v", name, settings)
	}
	return nil
}

// Plan describes what Migrate would change, without changing anything.
func (r *Reconciler) Plan(ctx context.Context) ([]string, error) {
	st, err := r.inspect(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, name := range sortedKeys(st.leftovers) {
		out = append(out, fmt.Sprintf("delete %s, left behind by a failed migration", name))
	}
	for _, spec := range Catalog {
		out = append(out, r.plan(spec, st).describe())
	}
	return out, nil
}

// Migrate repairs the index layout. It takes the cluster wide lock and
// returns ErrLocked if another process is migrating. Run it in the
// background: Shuffle keeps working while data is copied.
func (r *Reconciler) Migrate(ctx context.Context) error {
	if r.cfg.Mode == ModeOff {
		return nil
	}
	if r.cfg.Mode == ModeDryRun {
		lines, err := r.Plan(ctx)
		if err != nil {
			return err
		}
		for _, line := range lines {
			r.logf("[INFO] OpenSearch dry-run: %s", line)
		}
		return nil
	}

	l, err := r.acquireLock(ctx)
	if err != nil {
		return err
	}
	defer l.release()

	if err := r.resumeJournal(ctx, l); err != nil {
		return fmt.Errorf("resume interrupted migration: %w", err)
	}
	if err := r.removeLeftovers(ctx, l); err != nil {
		return err
	}
	r.cleanupBestEffort(ctx)

	errs := r.migrateWhereNeeded(ctx, l, func(Spec) bool { return true })
	if err := r.cleanupBackups(ctx); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return fmt.Errorf("osindex: %s", strings.Join(errs, "; "))
	}
	return nil
}

// migrateWhereNeeded plans every catalog index accepted by filter and
// applies the plan (in place or by migration) under the held lock.
func (r *Reconciler) migrateWhereNeeded(ctx context.Context, l *lease, filter func(Spec) bool) []string {
	st, err := r.inspect(ctx)
	if err != nil {
		return []string{err.Error()}
	}
	var errs []string
	probed := false
	for _, spec := range Catalog {
		if !filter(spec) {
			continue
		}
		if err := l.check(); err != nil {
			return append(errs, err.Error())
		}
		p := r.plan(spec, st)
		if p.action == actionMigrate {
			if wait, ok := r.backingOff(ctx, p.alias); ok {
				r.logf("[WARNING] OpenSearch: %s: not migrating, the last attempt failed; next attempt in %s (osindex migrate retries now)", p.alias, wait.Round(time.Minute))
				errs = append(errs, fmt.Sprintf("%s: waiting after a failed migration", p.alias))
				continue
			}
			if !probed {
				if err := r.preflight(ctx); err != nil {
					return append(errs, fmt.Sprintf("migration needed but not possible: %s", err))
				}
				probed = true
			}
			r.logf("[INFO] OpenSearch: %s", p.describe())
		}
		err := r.apply(ctx, l, spec, p)
		if p.action == actionMigrate {
			r.recordOutcome(ctx, p.alias, err)
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", r.naming.alias(spec.Name), err))
			r.logf("[ERROR] OpenSearch: %s: %s", r.naming.alias(spec.Name), err)
			if errors.Is(err, errLockLost) {
				return errs
			}
		}
	}
	return errs
}

// Run is the usual startup sequence: Prepare synchronously, then Migrate.
// If another process holds the lock, Run waits and retries so that every
// process eventually sees a migrated cluster.
func (r *Reconciler) Run(ctx context.Context) error {
	if err := r.Prepare(ctx); err != nil {
		return err
	}
	return r.MigrateWhenUnlocked(ctx)
}

// MigrateWhenUnlocked runs Migrate, waiting while another process holds the
// lock.
func (r *Reconciler) MigrateWhenUnlocked(ctx context.Context) error {
	for {
		err := r.Migrate(ctx)
		if err == nil || !isLocked(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.cfg.LockTTL / 2):
		}
	}
}

// Delays between the attempts of RunUntilDone.
const (
	firstRetryDelay = 30 * time.Second
	maxRetryDelay   = 5 * time.Minute
)

// RunUntilDone runs Prepare (unless prepared is set) and Migrate and repeats
// them until both succeed or ctx ends. At startup OpenSearch may reject
// requests for a while, e.g. because the Shuffle user does not exist yet.
func (r *Reconciler) RunUntilDone(ctx context.Context, prepared bool) error {
	return retry(ctx, firstRetryDelay, maxRetryDelay, r.logf, func() error {
		if !prepared {
			if err := r.Prepare(ctx); err != nil {
				return fmt.Errorf("prepare: %w", err)
			}
			prepared = true
		}
		return r.MigrateWhenUnlocked(ctx)
	})
}

func retry(ctx context.Context, delay, maxDelay time.Duration, logf func(string, ...any), attempt func() error) error {
	for {
		err := attempt()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		logf("[ERROR] OpenSearch index migration failed, next attempt in %s: %s", delay, err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(2*delay, maxDelay)
	}
}

func isLocked(err error) bool {
	return err != nil && strings.Contains(err.Error(), ErrLocked.Error())
}

// ---- inspection ------------------------------------------------------------

type clusterState struct {
	indices map[string]*indexInfo
	// aliases maps an alias to the indices it points to.
	aliases map[string][]string
	backups map[string]bool
	// leftovers are destinations of migrations that ended without switching
	// the alias and were not removed (see removeLeftovers).
	leftovers map[string]bool
}

func (r *Reconciler) inspect(ctx context.Context) (*clusterState, error) {
	all, err := r.c.getIndices(ctx, strings.Join(r.naming.patterns(), ","))
	if err != nil {
		return nil, fmt.Errorf("list indices: %w", err)
	}
	// Resolving an alias returns its indices under any name; everything else
	// must be one of Shuffle's names.
	indices := map[string]*indexInfo{}
	aliases := map[string]bool{}
	for _, b := range bases() {
		aliases[r.naming.alias(b)] = true
	}
	for name, info := range all {
		carriesAlias := false
		for a := range info.Aliases {
			if aliases[a] {
				carriesAlias = true
			}
		}
		if r.naming.owns(name) || carriesAlias {
			indices[name] = info
		}
	}
	st := &clusterState{indices: indices, aliases: map[string][]string{}, backups: map[string]bool{}, leftovers: map[string]bool{}}
	for name, info := range indices {
		for alias := range info.Aliases {
			st.aliases[alias] = append(st.aliases[alias], name)
		}
	}
	for _, list := range st.aliases {
		sort.Strings(list)
	}
	records, err := r.listState(ctx, "backup")
	if err != nil {
		return nil, err
	}
	for id := range records {
		st.backups[strings.TrimPrefix(id, "backup:")] = true
	}
	for name, info := range indices {
		if isLeftover(info) && !st.backups[name] {
			st.leftovers[name] = true
		}
	}
	return st, nil
}

// physical returns the indices holding data of spec, lowest priority first:
// generations of the main base name, then of every MergeFrom base. Indices
// recorded as backups and leftovers of failed migrations are ignored.
func (st *clusterState) physical(n naming, spec Spec) []string {
	var out []string
	seen := map[string]bool{}
	for _, base := range append([]string{spec.Name}, spec.MergeFrom...) {
		var group []string
		for name := range st.indices {
			if st.backups[name] || st.leftovers[name] || seen[name] {
				continue
			}
			if n.belongsTo(name, base) {
				group = append(group, name)
				seen[name] = true
			}
		}
		// Indices that carry the alias under an unexpected name.
		for _, name := range st.aliases[n.alias(base)] {
			if !st.backups[name] && !seen[name] {
				group = append(group, name)
				seen[name] = true
			}
		}
		sortByGeneration(group)
		out = append(out, group...)
	}
	return out
}

// ---- planning --------------------------------------------------------------

type action int

const (
	actionNone action = iota
	actionInPlace
	actionMigrate
)

type plan struct {
	alias   string
	kind    Kind
	action  action
	index   string   // in place: the index to fix
	sources []string // migrate: lowest priority first
	dest    string
	reasons []string
	infos   map[string]*indexInfo // state of the sources when planned
}

func (p plan) describe() string {
	switch p.action {
	case actionInPlace:
		return fmt.Sprintf("%s: adjust %s in place", p.alias, p.index)
	case actionMigrate:
		return fmt.Sprintf("%s: migrate %s -> %s (%s)", p.alias, strings.Join(p.sources, ", "), p.dest, strings.Join(p.reasons, "; "))
	}
	return fmt.Sprintf("%s: nothing to do", p.alias)
}

func (r *Reconciler) plan(spec Spec, st *clusterState) plan {
	alias := r.naming.alias(spec.Name)
	p := plan{alias: alias, kind: spec.Kind, infos: st.indices}
	sources := st.physical(r.naming, spec)
	if len(sources) == 0 {
		return p
	}

	maxGen := 0
	for _, s := range sources {
		if g := generationOf(s); g > maxGen {
			maxGen = g
		}
	}
	for name := range st.indices { // backups still occupy generation numbers
		if r.naming.belongsTo(name, spec.Name) && generationOf(name) > maxGen {
			maxGen = generationOf(name)
		}
	}

	// Indices of earlier versions are adopted in place (see fixInPlace); only
	// a layout that cannot work is copied, because a copy doubles the disk
	// space for the backup retention and loads a shared cluster.
	for _, s := range sources {
		if s == alias {
			p.reasons = append(p.reasons, s+" is a concrete index, not an alias")
		}
		if !r.naming.belongsTo(s, spec.Name) {
			p.reasons = append(p.reasons, s+" belongs to a merged or misnamed index")
		}
	}

	if spec.Kind == Keyed {
		if len(sources) > 1 {
			p.reasons = append(p.reasons, fmt.Sprintf("%d backing indices for a keyed index (an id deleted only from the newest one reappears from an older one)", len(sources)))
		}
		if r.cfg.Reshard && len(sources) == 1 {
			if info := st.indices[sources[0]]; info != nil && info.Settings.Shards != strconv.Itoa(r.cfg.Settings.Shards) {
				p.reasons = append(p.reasons, fmt.Sprintf("%s shards instead of %d", info.Settings.Shards, r.cfg.Settings.Shards))
			}
		}
		if len(p.reasons) > 0 {
			p.action, p.sources, p.dest = actionMigrate, sources, r.naming.generation(spec.Name, maxGen+1)
			return p
		}
		p.action, p.index = actionInPlace, sources[0]
		return p
	}

	// Append-only: every generation stays as it is; the newest one is the
	// write index.
	if len(p.reasons) > 0 {
		p.action, p.sources, p.dest = actionMigrate, sources, r.naming.generation(spec.Name, maxGen+1)
		return p
	}
	p.action, p.index, p.sources = actionInPlace, sources[len(sources)-1], sources
	return p
}

func (r *Reconciler) apply(ctx context.Context, l *lease, spec Spec, p plan) error {
	switch p.action {
	case actionInPlace:
		err := r.fixInPlace(ctx, spec, p)
		if err != nil && isType(err, "illegal_argument_exception") && spec.Kind == Keyed {
			// The mapping cannot be updated in place: copy into a new index.
			st, ierr := r.inspect(ctx)
			if ierr != nil {
				return ierr
			}
			mp := r.plan(spec, st)
			mp.action, mp.sources = actionMigrate, []string{p.index}
			mp.dest = r.naming.generation(spec.Name, generationOf(p.index)+1)
			mp.reasons = append(mp.reasons, "mapping cannot be updated in place: "+err.Error())
			r.logf("[INFO] OpenSearch: %s", mp.describe())
			return r.migrate(ctx, l, spec, mp)
		}
		return err
	case actionMigrate:
		return r.migrate(ctx, l, spec, p)
	}
	return nil
}

// fixInPlace aligns healthy backing indices with the configuration and
// adopts indices of earlier versions: they get the osindex mark and lose
// their rollover alias, so a rollover policy of an earlier version that is
// still attached cannot roll them over (it ends in a failed state, which is
// harmless; "osindex cleanup" removes such policies). Only what differs is
// sent: every request is a cluster state update.
func (r *Reconciler) fixInPlace(ctx context.Context, spec Spec, p plan) error {
	indices := p.sources
	if len(indices) == 0 {
		indices = []string{p.index}
	}
	rollNow := false
	for _, idx := range indices {
		info := p.infos[idx]
		if info == nil || info.Settings.Plugins.ISM.RolloverAlias != "" {
			settings := map[string]any{"plugins.index_state_management.rollover_alias": nil}
			if err := r.c.putSettings(ctx, idx, settings); err != nil {
				return fmt.Errorf("settings of %s: %w", idx, err)
			}
		}
		if info == nil || !createdByOsindex(info) || !mappingCovers(info.Mappings, spec) {
			m := dynamicMapping(spec)
			m["_meta"] = map[string]any{createdByKey: createdByValue}
			err := r.c.putMapping(ctx, idx, m)
			if err != nil && isType(err, "illegal_argument_exception") && spec.Kind == AppendOnly {
				// A field of an earlier version has another type. Generations
				// only need the mark; the write index is replaced by a new
				// generation with the right mapping.
				err = r.c.putMapping(ctx, idx, map[string]any{"_meta": m["_meta"]})
				if err == nil && idx == p.index {
					rollNow = true
				}
			}
			if err != nil {
				return err
			}
			if info != nil && !createdByOsindex(info) {
				r.logf("[INFO] OpenSearch: adopted %s of an earlier version in place", idx)
			}
		}
	}
	// Exactly one write index: older generations of an append-only index
	// stay readable through the alias but never receive writes.
	var actions []aliasAction
	for _, s := range indices {
		write := s == p.index
		if info := p.infos[s]; info != nil {
			if a, ok := info.Aliases[p.alias]; ok && (a.IsWriteIndex != nil && *a.IsWriteIndex) == write {
				continue
			}
		}
		actions = append(actions, addAlias(s, p.alias, write))
	}
	if err := r.c.updateAliases(ctx, actions); err != nil {
		return err
	}
	if rollNow {
		r.logf("[INFO] OpenSearch: %s: the mapping of %s cannot be updated, starting a new generation", p.alias, p.index)
		return r.rolloverNow(ctx, spec)
	}
	return nil
}

// mappingCovers reports whether mappings already have every explicitly
// mapped field of spec as long and the dynamic string template.
func mappingCovers(mappings map[string]any, spec Spec) bool {
	props, _ := mappings["properties"].(map[string]any)
	for _, f := range spec.Fields {
		fm, _ := props[f].(map[string]any)
		if fm == nil || fm["type"] != "long" {
			return false
		}
	}
	tmpls, _ := mappings["dynamic_templates"].([]any)
	for _, t := range tmpls {
		if m, ok := t.(map[string]any); ok {
			if _, ok := m["strings_as_keywords"]; ok {
				return mappings["date_detection"] == false
			}
		}
	}
	return false
}

// preflight checks, before a migration copies anything or blocks writes,
// that this user may run every request a migration needs on Shuffle's
// indices: create, write, reindex, scroll, mget, alias changes, delete.
func (r *Reconciler) preflight(ctx context.Context) error {
	a, b := r.naming.stateIndex()+"-probe-a", r.naming.stateIndex()+"-probe-b"
	alias := r.naming.stateIndex() + "-probe"
	_ = r.c.deleteIndex(ctx, a)
	_ = r.c.deleteIndex(ctx, b)
	defer func() {
		_ = r.c.deleteIndex(context.WithoutCancel(ctx), a)
		_ = r.c.deleteIndex(context.WithoutCancel(ctx), b)
	}()
	settings := map[string]any{"settings": map[string]any{"number_of_shards": 1, "number_of_replicas": r.cfg.Settings.Replicas}}
	steps := []struct {
		what string
		do   func() error
	}{
		{"create index", func() error { return r.c.createIndex(ctx, a, settings) }},
		{"create index", func() error { return r.c.createIndex(ctx, b, settings) }},
		{"index document", func() error {
			return r.c.do(ctx, http.MethodPut, "/"+a+"/_doc/probe", url.Values{"refresh": {"true"}}, map[string]any{"probe": true}, nil)
		}},
		{"reindex", func() error {
			_, err := r.c.reindex(ctx, map[string]any{"source": map[string]any{"index": a}, "dest": map[string]any{"index": b}}, r.cfg.PollInterval, 0)
			return err
		}},
		{"scroll", func() error { return r.c.scanIDs(ctx, b, 10, func([]string) error { return nil }) }},
		{"mget", func() error { _, err := r.c.existing(ctx, b, []string{"probe"}); return err }},
		{"shard statistics", func() error { _, err := r.c.checkpoints(ctx, a); return err }},
		{"update settings", func() error { return r.c.putSettings(ctx, a, map[string]any{"blocks.write": true}) }},
		{"change aliases", func() error {
			if err := r.c.updateAliases(ctx, []aliasAction{addAlias(b, alias, true)}); err != nil {
				return err
			}
			return r.c.updateAliases(ctx, []aliasAction{removeAlias(b, alias)})
		}},
		{"bulk delete", func() error { return r.c.deleteIDs(ctx, b, []string{"probe"}) }},
	}
	for _, st := range steps {
		if err := st.do(); err != nil {
			return fmt.Errorf("%s on %s* failed (missing permission?): %w", st.what, r.naming.stateIndex(), err)
		}
	}
	return nil
}

// backingOff reports whether a migration of alias failed recently and how
// long to wait before the next attempt.
func (r *Reconciler) backingOff(ctx context.Context, alias string) (time.Duration, bool) {
	if r.force {
		return 0, false
	}
	var f failureRecord
	_, found, err := r.getState(ctx, failureID(alias), &f)
	if err != nil || !found {
		return 0, false
	}
	next := time.UnixMilli(f.At).Add(retryAfter(f.Count))
	if wait := next.Sub(r.now()); wait > 0 {
		return wait, true
	}
	return 0, false
}

// recordOutcome remembers a failed migration (for the back-off) or forgets
// earlier failures after a success.
func (r *Reconciler) recordOutcome(ctx context.Context, alias string, err error) {
	if err == nil {
		_ = r.deleteState(ctx, failureID(alias))
		return
	}
	if errors.Is(err, errLockLost) {
		return
	}
	var f failureRecord
	_, _, _ = r.getState(ctx, failureID(alias), &f)
	f = failureRecord{Type: "failure", Alias: alias, At: r.now().UnixMilli(), Count: f.Count + 1, Reason: err.Error()}
	if _, perr := r.putState(ctx, failureID(alias), f, nil, false); perr != nil {
		r.logf("[WARNING] OpenSearch: recording failed migration of %s: %s", alias, perr)
	}
}
