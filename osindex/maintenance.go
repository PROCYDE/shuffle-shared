package osindex

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"
)

// Maintenance needs only index permissions on the Shuffle indices: append-only
// indices are rolled over with the rollover API (the new generation gets its
// settings and mappings in the same request), old generations are deleted
// when they exceed the retention, and replicas and refresh interval are
// applied to indices Shuffle created implicitly since the last run.

// MaintenanceInterval is how often RunMaintenance works.
const MaintenanceInterval = 15 * time.Minute

// Maintain runs one maintenance pass. It takes the cluster wide lock and
// returns ErrLocked if another process holds it.
func (r *Reconciler) Maintain(ctx context.Context) error {
	if r.cfg.Mode != ModeAuto {
		return nil
	}
	l, err := r.acquireLock(ctx)
	if err != nil {
		return err
	}
	defer l.release()

	var errs []error
	// A migration a crashed process left behind may hold writes blocked;
	// waiting for the next start of a backend is too long.
	if err := r.resumeJournal(ctx, l); err != nil {
		errs = append(errs, fmt.Errorf("resume interrupted migration: %w", err))
	} else if err := r.removeLeftovers(ctx, l); err != nil {
		errs = append(errs, err)
	}
	// A backend of an earlier version (e.g. after a rollback) may have
	// rolled a keyed index over; repair that now, not at the next start.
	for _, e := range r.migrateWhereNeeded(ctx, l, func(s Spec) bool { return s.Kind == Keyed }) {
		errs = append(errs, fmt.Errorf("%s", e))
	}
	for _, spec := range Catalog {
		if spec.Kind != AppendOnly {
			continue
		}
		if err := r.rollover(ctx, spec); err != nil {
			errs = append(errs, err)
		}
		if err := r.expireGenerations(ctx, spec); err != nil {
			errs = append(errs, err)
		}
	}
	if err := r.reconcileDynamicSettings(ctx); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return fmt.Errorf("osindex maintenance: %v", errs)
	}
	return nil
}

// RunMaintenance runs Maintain every MaintenanceInterval and the data
// retention once a day, until ctx ends. Processes that do not get the lock
// skip the pass.
func (r *Reconciler) RunMaintenance(ctx context.Context) {
	var lastRetention time.Time
	for {
		if err := r.Maintain(ctx); err != nil && !isLocked(err) {
			r.logf("[WARNING] %s", err)
		}
		if r.now().Sub(lastRetention) >= 24*time.Hour {
			if l, err := r.acquireLock(ctx); err == nil {
				if err := r.ApplyRetention(ctx); err != nil {
					r.logf("[WARNING] OpenSearch retention: %s", err)
				}
				l.release()
				lastRetention = r.now()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(MaintenanceInterval):
		}
	}
}

func (r *Reconciler) rolloverConditions() map[string]any {
	c := map[string]any{}
	if r.cfg.Rollover.MaxAge != "" {
		c["max_age"] = r.cfg.Rollover.MaxAge
	}
	if r.cfg.Rollover.MaxSize != "" {
		c["max_size"] = r.cfg.Rollover.MaxSize
	}
	if r.cfg.Rollover.MaxDocs > 0 {
		c["max_docs"] = r.cfg.Rollover.MaxDocs
	}
	return c
}

// rollover starts a new generation of an append-only index once one of the
// rollover conditions is met.
func (r *Reconciler) rollover(ctx context.Context, spec Spec) error {
	return r.rolloverWith(ctx, spec, r.rolloverConditions())
}

// rolloverNow starts a new generation unconditionally.
func (r *Reconciler) rolloverNow(ctx context.Context, spec Spec) error {
	return r.rolloverWith(ctx, spec, nil)
}

func (r *Reconciler) rolloverWith(ctx context.Context, spec Spec, conditions map[string]any) error {
	alias := r.naming.alias(spec.Name)
	body := r.newIndexBody(spec, nil)
	if conditions != nil {
		body["conditions"] = conditions
	}
	var res struct {
		RolledOver bool   `json:"rolled_over"`
		NewIndex   string `json:"new_index"`
	}
	if err := r.c.do(ctx, http.MethodPost, "/"+alias+"/_rollover", nil, body, &res); err != nil {
		if IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("rollover %s: %w", alias, err)
	}
	if res.RolledOver {
		r.logf("[INFO] OpenSearch: %s rolled over to %s", alias, res.NewIndex)
	}
	return nil
}

// expireGenerations deletes generations of an append-only index whose
// newest document is older than its retention. A generation receives writes
// until the next one is created, so that creation time is when it was last
// written. The write index is never deleted.
func (r *Reconciler) expireGenerations(ctx context.Context, spec Spec) error {
	retention := r.retentionFor(spec)
	if retention <= 0 {
		return nil
	}
	alias := r.naming.alias(spec.Name)
	indices, err := r.c.getIndices(ctx, alias+"-*")
	if err != nil {
		return err
	}
	type gen struct {
		name    string
		created time.Time
		write   bool
	}
	var gens []gen
	for name, info := range indices {
		a, ok := info.Aliases[alias]
		if !ok || !r.naming.belongsTo(name, spec.Name) {
			continue // not a generation of this alias (e.g. a backup)
		}
		ms, err := strconv.ParseInt(info.Settings.CreationDate, 10, 64)
		if err != nil {
			continue
		}
		gens = append(gens, gen{name, time.UnixMilli(ms), a.IsWriteIndex != nil && *a.IsWriteIndex})
	}
	sort.Slice(gens, func(i, j int) bool { return gens[i].created.Before(gens[j].created) })
	cutoff := r.now().Add(-retention)
	for i, g := range gens {
		if g.write || i+1 >= len(gens) {
			continue
		}
		lastWritten := gens[i+1].created
		if lastWritten.After(cutoff) {
			continue
		}
		if err := r.c.deleteIndex(ctx, g.name); err != nil {
			return fmt.Errorf("expire %s: %w", g.name, err)
		}
		r.logf("[INFO] OpenSearch retention: deleted %s (last written %s)", g.name, lastWritten.Format(time.DateOnly))
	}
	return nil
}
