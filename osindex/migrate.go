package osindex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// sampleSize is the number of documents per source whose content is compared
// between source and destination after a migration.
const sampleSize = 200

// catchUpSmall is the size of a catch-up delta small enough to be copied
// while writes are blocked.
const catchUpSmall = 1000

// migrationKey marks the mapping metadata of a migration destination with
// the token of its migration.
const migrationKey = "migration"

// errWriteBlockBudget means the final catch-up would block writes longer
// than Config.MaxWriteBlock.
var errWriteBlockBudget = errors.New("osindex: write block budget exceeded")

// migrate copies sources (lowest priority first) into dest and moves the
// alias:
//
//  1. Create dest with all its replicas (and wait until they are started),
//     so the data never exists in a single copy.
//  2. Remember the local checkpoint of every source shard, copy everything
//     (throttled) while Shuffle keeps writing.
//  3. Catch up repeatedly without blocking writes: copy what changed since
//     the last checkpoints, until the remaining delta is small. Record the
//     ids of every source, then remove documents deleted meanwhile.
//  4. Block writes, wait until every accepted write is processed, copy the
//     last delta, remove what was deleted since the ids were recorded,
//     verify. All of this has to fit into Config.MaxWriteBlock; otherwise
//     writes are unblocked and the migration is rolled back and retried
//     later.
//  5. Switch the alias atomically; keep the sources as write-blocked backups.
func (r *Reconciler) migrate(ctx context.Context, l *lease, spec Spec, p plan) (err error) {
	alias := p.alias
	rec := migrationRecord{Token: newToken(), Type: "migration", Alias: alias, Dest: p.dest, Sources: p.sources, Phase: "copy", StartedAt: r.now().UnixMilli(), Owner: r.cfg.Owner}
	if _, err := r.putState(ctx, migrationID(alias), rec, nil, true); err != nil {
		return fmt.Errorf("write migration journal: %w", err)
	}

	swapped := false
	defer func() {
		if err == nil || swapped {
			return
		}
		if errors.Is(err, errLockLost) || l.check() != nil {
			// Another process may own the migration now; it finds the
			// journal and decides. Never undo its work.
			r.logf("[WARNING] OpenSearch: migration of %s stopped (%s); the journal is left for the next lock holder", alias, err)
			return
		}
		r.logf("[WARNING] OpenSearch: migration of %s failed, rolling back: %s", alias, err)
		if rbErr := r.rollback(context.WithoutCancel(ctx), rec); rbErr != nil {
			err = errors.Join(err, fmt.Errorf("rollback: %w", rbErr))
		}
	}()

	step := func(name string) error {
		if err := l.check(); err != nil {
			return err
		}
		return r.hook(name, alias)
	}

	// 1. Destination with all copies, refresh off for the bulk copy. The
	// mark tells a copy left behind by a failed rollback (see leftovers).
	body := r.newIndexBody(spec, nil)
	body["settings"].(map[string]any)["refresh_interval"] = "-1"
	body["mappings"].(map[string]any)["_meta"].(map[string]any)[migrationKey] = rec.Token
	if err := r.c.createIndexWithCopies(ctx, p.dest, body); err != nil {
		return fmt.Errorf("create %s: %w", p.dest, err)
	}
	if err := r.c.waitForCopies(ctx, p.dest, r.cfg.Settings.Replicas, 5*time.Minute); err != nil {
		return err
	}
	if err := step("created"); err != nil {
		return err
	}

	// 2. Bulk copy. Everything up to the checkpoints is visible after the
	// refresh; later writes get higher sequence numbers on their shard.
	marks, err := r.sourceCheckpoints(ctx, p.sources)
	if err != nil {
		return err
	}
	seen, err := r.trackOverridden(ctx, p)
	if err != nil {
		return err
	}
	for _, s := range p.sources {
		res, err := r.c.reindex(ctx, map[string]any{
			"source": map[string]any{"index": s, "size": 500},
			"dest":   map[string]any{"index": p.dest, "op_type": "index"},
		}, r.cfg.PollInterval, r.cfg.CopyRate)
		if err != nil {
			return fmt.Errorf("copy %s: %w", s, err)
		}
		r.logf("[INFO] OpenSearch: copied %d documents %s -> %s", res.Total, s, p.dest)
	}
	if err := step("copied"); err != nil {
		return err
	}

	// 3. Catch up without blocking writes until the delta is small.
	for round := 0; round < 10; round++ {
		n, next, err := r.catchUp(ctx, p, marks, seen, r.cfg.CopyRate)
		if err != nil {
			return err
		}
		marks = next
		if n < catchUpSmall {
			break
		}
		r.logf("[INFO] OpenSearch: %s: %d documents changed during the copy, catching up", alias, n)
	}
	snap, err := r.snapshotIDs(ctx, p.sources)
	if err != nil {
		return err
	}
	if err := r.removeDeleted(ctx, p, seen); err != nil {
		return err
	}
	// Changes during the scans; less to copy while writes are blocked.
	if _, marks, err = r.catchUp(ctx, p, marks, seen, r.cfg.CopyRate); err != nil {
		return err
	}
	if err := step("caught-up"); err != nil {
		return err
	}

	// 4. Block writes and copy the last delta within the budget.
	for _, s := range p.sources {
		if err := r.c.putSettings(ctx, s, map[string]any{"blocks.write": true}); err != nil {
			return fmt.Errorf("block writes on %s: %w", s, err)
		}
	}
	blockedAt := r.now()
	deadline := time.Now().Add(r.cfg.MaxWriteBlock)
	r.logf("[INFO] OpenSearch: writes to %s are blocked for the final catch-up", alias)
	for _, s := range p.sources {
		if err := r.c.waitProcessed(ctx, s, deadline); err != nil {
			return fmt.Errorf("%w: %s", errWriteBlockBudget, err)
		}
	}
	if err := step("blocked"); err != nil {
		return err
	}
	n, _, err := r.catchUp(ctx, p, marks, seen, 0)
	if err != nil {
		return err
	}
	if n > 0 {
		r.logf("[INFO] OpenSearch: caught up %d documents changed during the copy of %s", n, alias)
	}
	if err := r.c.refresh(ctx, p.dest); err != nil {
		return err
	}
	if err := r.removeDeletedSince(ctx, p, snap, deadline); err != nil {
		return err
	}
	if err := r.verify(ctx, p); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	if time.Now().After(deadline) {
		return fmt.Errorf("%w (%s)", errWriteBlockBudget, r.cfg.MaxWriteBlock)
	}
	if err := step("verified"); err != nil {
		return err
	}
	// Only a destination that never got the alias keeps the mark.
	if err := r.c.putMapping(ctx, p.dest, map[string]any{"_meta": map[string]any{createdByKey: createdByValue}}); err != nil {
		return fmt.Errorf("mapping of %s: %w", p.dest, err)
	}

	// 5. Live settings and all copies before the switch.
	if err := r.c.putSettings(ctx, p.dest, r.dynamicSettings()); err != nil {
		return fmt.Errorf("settings of %s: %w", p.dest, err)
	}
	if err := r.c.waitForCopies(ctx, p.dest, r.cfg.Settings.Replicas, time.Until(deadline)+10*time.Second); err != nil {
		return err
	}

	// Switch the alias atomically. A source that carries the alias name
	// itself is cloned to a backup first and removed in the same request.
	stamp := r.now().UTC().Format("20060102t150405")
	var actions []aliasAction
	var backups []string
	for _, s := range p.sources {
		if r.isAliasName(s, spec) {
			backup := s + "-backup-" + stamp
			if err := r.c.clone(ctx, s, backup, r.cfg.Settings.Replicas); err != nil {
				return fmt.Errorf("back up %s: %w", s, err)
			}
			backups = append(backups, backup)
			actions = append(actions, removeIndex(s))
			continue
		}
		backups = append(backups, s)
		info, err := r.c.getIndices(ctx, s)
		if err != nil {
			return err
		}
		if i := info[s]; i != nil {
			for a := range i.Aliases {
				actions = append(actions, removeAlias(s, a))
			}
		}
	}
	actions = append(actions, addAlias(p.dest, alias, true))
	rec.Backups = backups
	if err := step("swap"); err != nil {
		return err
	}
	v, err := r.ownJournal(ctx, rec)
	if err != nil {
		return err
	}
	if _, err := r.putState(ctx, migrationID(alias), rec, &v, false); err != nil {
		return fmt.Errorf("write migration journal: %w", err)
	}
	if err := r.c.updateAliases(ctx, actions); err != nil {
		return fmt.Errorf("switch alias: %w", err)
	}
	swapped = true
	r.logf("[INFO] OpenSearch: %s now points to %s; writes were blocked for %s", alias, p.dest, r.now().Sub(blockedAt).Round(time.Millisecond))
	if r.migrated != nil {
		r.migrated(alias)
	}

	rec.Phase = "swapped"
	if v, err := r.ownJournal(ctx, rec); err == nil {
		if _, err := r.putState(ctx, migrationID(alias), rec, &v, false); err != nil {
			r.logf("[WARNING] OpenSearch: updating migration journal of %s: %s", alias, err)
		}
	}
	return r.finish(ctx, rec, backups)
}

// sourceCheckpoints returns the local checkpoints of every source shard and
// refreshes the sources, so every operation up to them is searchable.
func (r *Reconciler) sourceCheckpoints(ctx context.Context, sources []string) (map[string]map[string]int64, error) {
	marks := map[string]map[string]int64{}
	for _, s := range sources {
		m, err := r.c.checkpoints(ctx, s)
		if err != nil {
			return nil, fmt.Errorf("sequence numbers of %s: %w", s, err)
		}
		marks[s] = m
	}
	for _, s := range sources {
		if err := r.c.refresh(ctx, s); err != nil {
			return nil, err
		}
	}
	return marks, nil
}

// catchUp copies every document changed in any source since marks again
// from all sources in priority order, so the highest priority copy wins
// exactly as in the bulk copy. It returns the number of changed ids and the
// checkpoints to continue from.
func (r *Reconciler) catchUp(ctx context.Context, p plan, marks map[string]map[string]int64, seen overridden, rate float64) (int, map[string]map[string]int64, error) {
	next, err := r.sourceCheckpoints(ctx, p.sources)
	if err != nil {
		return 0, nil, err
	}
	changed := map[string]bool{}
	for _, s := range p.sources {
		ids, err := r.c.changedIDs(ctx, s, marks[s])
		if err != nil {
			return 0, nil, fmt.Errorf("changes in %s: %w", s, err)
		}
		for _, id := range ids {
			changed[id] = true
		}
		seen.add(s, ids)
	}
	if len(changed) == 0 {
		return 0, next, nil
	}
	ids := make([]string, 0, len(changed))
	for id := range changed {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, s := range p.sources {
		for start := 0; start < len(ids); start += 1000 {
			chunk := ids[start:min(start+1000, len(ids))]
			if _, err := r.c.reindex(ctx, map[string]any{
				"source": map[string]any{"index": s, "size": 500, "query": map[string]any{"ids": map[string]any{"values": chunk}}},
				"dest":   map[string]any{"index": p.dest, "op_type": "index"},
			}, r.cfg.PollInterval, rate); err != nil {
				return 0, nil, fmt.Errorf("catch-up %s: %w", s, err)
			}
		}
	}
	return len(ids), next, nil
}

// isAliasName reports whether s is a concrete index named like an alias of
// spec (pre-alias layouts), which has to disappear for the alias to exist.
func (r *Reconciler) isAliasName(s string, spec Spec) bool {
	for _, base := range append([]string{spec.Name}, spec.MergeFrom...) {
		alias := r.naming.alias(base)
		if s == alias || (r.naming.prefix != "" && s == strings.ToLower(r.naming.prefix)+"_"+alias) {
			return true
		}
	}
	return false
}

// finish records the backups (or deletes them) and closes the journal.
// Backups keep their replicas: with node-local storage, a backup without a
// replica turns red for good when its node fails.
func (r *Reconciler) finish(ctx context.Context, rec migrationRecord, backups []string) error {
	if err := r.c.putSettings(ctx, rec.Dest, r.dynamicSettings()); err != nil {
		return fmt.Errorf("settings of %s: %w", rec.Dest, err)
	}
	for _, b := range backups {
		_ = r.c.do(ctx, http.MethodPost, "/_plugins/_ism/remove/"+b, nil, nil, nil)
		if r.cfg.BackupRetention == 0 {
			if err := r.c.deleteIndex(ctx, b); err != nil {
				return fmt.Errorf("delete %s: %w", b, err)
			}
			continue
		}
		if err := r.c.putSettings(ctx, b, map[string]any{"number_of_replicas": r.cfg.Settings.Replicas}); err != nil && !IsNotFound(err) {
			r.logf("[WARNING] OpenSearch: replicas of backup %s: %s", b, err)
		}
		doc := backupRecord{Type: "backup", Index: b, Alias: rec.Alias, Since: r.now().UnixMilli()}
		if _, err := r.putState(ctx, backupID(b), doc, nil, false); err != nil {
			return fmt.Errorf("record backup %s: %w", b, err)
		}
		r.logf("[INFO] OpenSearch: kept %s as write-blocked backup for %s", b, r.cfg.BackupRetention)
	}
	return r.deleteJournal(ctx, rec)
}

func (r *Reconciler) deleteJournal(ctx context.Context, rec migrationRecord) error {
	v, err := r.ownJournal(ctx, rec)
	if err != nil {
		return err
	}
	q := url.Values{
		"refresh":         {"true"},
		"if_seq_no":       {strconv.FormatInt(v.SeqNo, 10)},
		"if_primary_term": {strconv.FormatInt(v.PrimaryTerm, 10)},
	}
	err = r.c.do(ctx, http.MethodDelete, r.stateDocPath(migrationID(rec.Alias)), q, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// rollback undoes a migration that has not switched the alias yet. It only
// acts while rec still owns the journal.
func (r *Reconciler) rollback(ctx context.Context, rec migrationRecord) error {
	if _, err := r.ownJournal(ctx, rec); err != nil {
		r.logf("[WARNING] OpenSearch: not rolling back %s: %s", rec.Alias, err)
		return nil
	}
	// The switch may have happened although its request failed.
	if idx, err := r.c.getIndices(ctx, rec.Dest); err != nil {
		return err
	} else if d := idx[rec.Dest]; d != nil {
		if _, ok := d.Aliases[rec.Alias]; ok {
			r.logf("[INFO] OpenSearch: %s points to %s already, finishing the migration", rec.Alias, rec.Dest)
			return r.finish(ctx, rec, rec.Backups)
		}
	}
	var errs []error
	for _, s := range rec.Sources {
		settings := map[string]any{"blocks.write": nil}
		if err := r.c.putSettings(ctx, s, settings); err != nil && !IsNotFound(err) {
			errs = append(errs, fmt.Errorf("unblock %s: %w", s, err))
		}
	}
	if err := r.c.deleteIndex(ctx, rec.Dest); err != nil {
		errs = append(errs, fmt.Errorf("delete %s: %w", rec.Dest, err))
	}
	if len(errs) == 0 {
		if err := r.deleteJournal(ctx, rec); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// isLeftover reports whether info is a migration destination that never got
// the alias: the mark is removed right before the switch.
func isLeftover(info *indexInfo) bool {
	meta, _ := info.Mappings["_meta"].(map[string]any)
	_, marked := meta[migrationKey]
	return marked && len(info.Aliases) == 0
}

// removeLeftovers deletes destinations of migrations that ended without
// switching the alias and without journal, e.g. because the rollback could
// not delete them. They hold an outdated part of the data; as a source of the
// next migration their documents would win over newer ones.
func (r *Reconciler) removeLeftovers(ctx context.Context, l *lease) error {
	st, err := r.inspect(ctx)
	if err != nil {
		return err
	}
	if len(st.leftovers) == 0 {
		return nil
	}
	journals, err := r.listState(ctx, "migration")
	if err != nil {
		return err
	}
	for _, raw := range journals {
		var rec migrationRecord
		if json.Unmarshal(raw, &rec) == nil {
			for _, name := range append(append([]string{rec.Dest}, rec.Sources...), rec.Backups...) {
				delete(st.leftovers, name)
			}
		}
	}
	for _, name := range sortedKeys(st.leftovers) {
		if err := l.check(); err != nil {
			return err
		}
		if err := r.c.deleteIndex(ctx, name); err != nil {
			return fmt.Errorf("delete %s, left behind by a failed migration: %w", name, err)
		}
		r.logf("[INFO] OpenSearch: deleted %s, left behind by a failed migration", name)
	}
	return nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// resumeJournal handles migrations a crashed process (or one that lost the
// lock) left behind. It first takes the journal over with its own token, so
// the previous owner can no longer act on it.
func (r *Reconciler) resumeJournal(ctx context.Context, l *lease) error {
	records, err := r.listState(ctx, "migration")
	if err != nil {
		return err
	}
	for id := range records {
		if err := l.check(); err != nil {
			return err
		}
		var rec migrationRecord
		v, found, err := r.getState(ctx, id, &rec)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		rec.Token, rec.Owner = newToken(), r.cfg.Owner
		if _, err := r.putState(ctx, id, rec, &v, false); err != nil {
			if isConflict(err) {
				continue // changed meanwhile; the next run looks again
			}
			return fmt.Errorf("take over journal %s: %w", id, err)
		}
		// Did the alias switch happen? Then only the bookkeeping is missing.
		idx, err := r.c.getIndices(ctx, rec.Dest)
		if err != nil {
			return err
		}
		if d := idx[rec.Dest]; d != nil {
			if _, ok := d.Aliases[rec.Alias]; ok {
				r.logf("[INFO] OpenSearch: finishing interrupted migration of %s", rec.Alias)
				if err := r.finish(ctx, rec, rec.Backups); err != nil {
					return err
				}
				continue
			}
		}
		r.logf("[WARNING] OpenSearch: rolling back interrupted migration of %s", rec.Alias)
		for _, b := range rec.Backups {
			if !contains(rec.Sources, b) {
				_ = r.c.deleteIndex(ctx, b) // clone made right before the switch
			}
		}
		if err := r.rollback(ctx, rec); err != nil {
			return err
		}
	}
	return nil
}

// removeDeleted deletes documents from dest that no source has anymore.
// With a single source the counts decide whether a scan is needed at all:
// every source document is guaranteed to be in dest, so equal counts mean
// equal sets.
func (r *Reconciler) removeDeleted(ctx context.Context, p plan, seen overridden) error {
	if err := r.c.refresh(ctx, p.dest); err != nil {
		return err
	}
	destCount, err := r.c.count(ctx, p.dest, nil)
	if err != nil {
		return err
	}
	if len(p.sources) == 1 {
		srcCount, err := r.c.count(ctx, p.sources[0], nil)
		if err != nil {
			return err
		}
		if srcCount == destCount {
			return nil
		}
	}

	removed, restored := 0, 0
	err = r.c.scanIDs(ctx, p.dest, 1000, func(ids []string) error {
		present := map[string]bool{}
		winner := map[string]string{} // highest priority source that has the id
		in := map[string]map[string]bool{}
		for _, s := range p.sources {
			found, err := r.c.existing(ctx, s, ids)
			if err != nil {
				return err
			}
			in[s] = found
			for id := range found {
				present[id] = true
				winner[id] = s
			}
		}
		var gone []string
		recopy := map[string][]string{}
		for _, id := range ids {
			if !present[id] {
				gone = append(gone, id)
				continue
			}
			for s, set := range seen {
				if set[id] && !in[s][id] {
					// Deleted from a source that won over the copy now winning.
					recopy[winner[id]] = append(recopy[winner[id]], id)
					delete(set, id)
				}
			}
		}
		for s, rids := range recopy {
			if _, err := r.c.reindex(ctx, map[string]any{
				"source": map[string]any{"index": s, "query": map[string]any{"ids": map[string]any{"values": rids}}},
				"dest":   map[string]any{"index": p.dest, "op_type": "index"},
			}, r.cfg.PollInterval, 0); err != nil {
				return fmt.Errorf("copy %s again: %w", s, err)
			}
			restored += len(rids)
		}
		removed += len(gone)
		return r.c.deleteIDs(ctx, p.dest, gone)
	})
	if err != nil {
		return fmt.Errorf("remove deleted documents: %w", err)
	}
	if removed > 0 {
		r.logf("[INFO] OpenSearch: removed %d documents from %s that were deleted during the copy", removed, p.dest)
	}
	if restored > 0 {
		r.logf("[INFO] OpenSearch: copied %d documents to %s again from an older source after they were deleted in a newer one", restored, p.dest)
	}
	return r.c.refresh(ctx, p.dest)
}

// idSnapshot holds the ids of every source as of its checkpoints: every
// document written up to marks is in ids, later ones may be.
type idSnapshot struct {
	marks map[string]map[string]int64
	ids   map[string]map[string]bool
}

func (r *Reconciler) snapshotIDs(ctx context.Context, sources []string) (idSnapshot, error) {
	marks, err := r.sourceCheckpoints(ctx, sources)
	if err != nil {
		return idSnapshot{}, err
	}
	snap := idSnapshot{marks: marks, ids: map[string]map[string]bool{}}
	for _, s := range sources {
		set := map[string]bool{}
		err := r.c.scanIDs(ctx, s, 5000, func(ids []string) error {
			for _, id := range ids {
				set[id] = true
			}
			return nil
		})
		if err != nil {
			return idSnapshot{}, err
		}
		snap.ids[s] = set
	}
	return snap, nil
}

// removeDeletedSince handles, while writes are blocked, the documents
// deleted since snap was taken; removeDeleted handled everything before.
// A source has the ids of snap plus those changed since its marks, minus the
// deleted ones, so its count tells whether anything was deleted. Only such a
// source is scanned, and only its deleted ids are checked: removed from dest
// if no source has them anymore, copied again from the source that wins now
// otherwise.
func (r *Reconciler) removeDeletedSince(ctx context.Context, p plan, snap idSnapshot, deadline time.Time) error {
	budget := func() error {
		if time.Now().After(deadline) {
			return fmt.Errorf("%w while removing deleted documents", errWriteBlockBudget)
		}
		return nil
	}
	deleted := map[string]bool{}
	for _, s := range p.sources {
		changed, err := r.c.changedIDs(ctx, s, snap.marks[s])
		if err != nil {
			return fmt.Errorf("changes in %s: %w", s, err)
		}
		known := map[string]bool{}
		for _, id := range changed {
			if !snap.ids[s][id] {
				known[id] = true
			}
		}
		n, err := r.c.count(ctx, s, nil)
		if err != nil {
			return err
		}
		if n == int64(len(snap.ids[s])+len(known)) {
			continue
		}
		if err := budget(); err != nil {
			return err
		}
		current := map[string]bool{}
		err = r.c.scanIDs(ctx, s, 5000, func(ids []string) error {
			for _, id := range ids {
				current[id] = true
			}
			return budget()
		})
		if err != nil {
			return fmt.Errorf("remove deleted documents: %w", err)
		}
		for id := range snap.ids[s] {
			if !current[id] {
				deleted[id] = true
			}
		}
		for id := range known {
			if !current[id] {
				deleted[id] = true
			}
		}
	}
	if len(deleted) == 0 {
		return nil
	}
	ids := make([]string, 0, len(deleted))
	for id := range deleted {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	removed, restored := 0, 0
	for start := 0; start < len(ids); start += 1000 {
		if err := budget(); err != nil {
			return err
		}
		chunk := ids[start:min(start+1000, len(ids))]
		winner := map[string]string{} // highest priority source that has the id
		for _, s := range p.sources {
			found, err := r.c.existing(ctx, s, chunk)
			if err != nil {
				return err
			}
			for id := range found {
				winner[id] = s
			}
		}
		var gone []string
		recopy := map[string][]string{}
		for _, id := range chunk {
			if s, ok := winner[id]; ok {
				recopy[s] = append(recopy[s], id)
			} else {
				gone = append(gone, id)
			}
		}
		for s, rids := range recopy {
			if _, err := r.c.reindex(ctx, map[string]any{
				"source": map[string]any{"index": s, "query": map[string]any{"ids": map[string]any{"values": rids}}},
				"dest":   map[string]any{"index": p.dest, "op_type": "index"},
			}, r.cfg.PollInterval, 0); err != nil {
				return fmt.Errorf("copy %s again: %w", s, err)
			}
			restored += len(rids)
		}
		if err := r.c.deleteIDs(ctx, p.dest, gone); err != nil {
			return fmt.Errorf("remove deleted documents: %w", err)
		}
		removed += len(gone)
	}
	r.logf("[INFO] OpenSearch: %d documents deleted from the sources of %s while writes were blocked: %d removed, %d copied again from an older source", len(ids), p.alias, removed, restored)
	return r.c.refresh(ctx, p.dest)
}

// overridden tracks, when several sources are merged, the ids that were in
// a higher priority source at some point of the migration (per source, the
// lowest priority source is left out). When such an id is deleted there but
// an older source still has it, the catch-up cannot see it (deleted
// documents cannot be searched) and the destination would keep the deleted
// copy instead of the older one that wins now; removeDeleted copies those
// ids again.
type overridden map[string]map[string]bool

func (r *Reconciler) trackOverridden(ctx context.Context, p plan) (overridden, error) {
	seen := overridden{}
	if len(p.sources) < 2 {
		return seen, nil
	}
	for _, s := range p.sources[1:] {
		set := map[string]bool{}
		err := r.c.scanIDs(ctx, s, 1000, func(ids []string) error {
			for _, id := range ids {
				set[id] = true
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		seen[s] = set
	}
	return seen, nil
}

func (o overridden) add(source string, ids []string) {
	if set, ok := o[source]; ok {
		for _, id := range ids {
			set[id] = true
		}
	}
}

// verify checks counts and compares a sample of documents.
func (r *Reconciler) verify(ctx context.Context, p plan) error {
	destCount, err := r.c.count(ctx, p.dest, nil)
	if err != nil {
		return err
	}
	var maxSrc int64
	for _, s := range p.sources {
		n, err := r.c.count(ctx, s, nil)
		if err != nil {
			return err
		}
		if n > maxSrc {
			maxSrc = n
		}
		if len(p.sources) == 1 && n != destCount {
			return fmt.Errorf("%s has %d documents, %s has %d", p.dest, destCount, s, n)
		}
	}
	if destCount < maxSrc {
		return fmt.Errorf("%s has %d documents, a source has %d", p.dest, destCount, maxSrc)
	}

	for i, s := range p.sources {
		ids, err := r.sampleIDs(ctx, s, sampleSize)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			continue
		}
		// The copy that wins is the one in the highest priority source.
		winner := map[string]string{}
		for _, id := range ids {
			winner[id] = s
		}
		for _, later := range p.sources[i+1:] {
			found, err := r.c.existing(ctx, later, ids)
			if err != nil {
				return err
			}
			for id := range found {
				winner[id] = later
			}
		}
		destDocs, err := r.c.sources(ctx, p.dest, ids)
		if err != nil {
			return err
		}
		byWinner := map[string][]string{}
		for id, w := range winner {
			byWinner[w] = append(byWinner[w], id)
		}
		for w, wids := range byWinner {
			srcDocs, err := r.c.sources(ctx, w, wids)
			if err != nil {
				return err
			}
			for _, id := range wids {
				src, ok := srcDocs[id]
				if !ok {
					continue // deleted meanwhile; removeDeleted handled dest
				}
				dst, ok := destDocs[id]
				if !ok {
					return fmt.Errorf("document %s from %s is missing in %s", id, w, p.dest)
				}
				if !sameDocument(src, dst) {
					return fmt.Errorf("document %s differs between %s and %s", id, w, p.dest)
				}
			}
		}
	}
	return nil
}

func (r *Reconciler) sampleIDs(ctx context.Context, index string, n int) ([]string, error) {
	var res struct {
		Hits struct {
			Hits []struct {
				ID string `json:"_id"`
			} `json:"hits"`
		} `json:"hits"`
	}
	body := map[string]any{
		"size":    n,
		"_source": false,
		"query": map[string]any{"function_score": map[string]any{
			"query":        map[string]any{"match_all": map[string]any{}},
			"random_score": map[string]any{"seed": r.now().UnixNano() % 1000003, "field": "_seq_no"},
		}},
	}
	if err := r.c.do(ctx, http.MethodPost, "/"+index+"/_search", nil, body, &res); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(res.Hits.Hits))
	for _, h := range res.Hits.Hits {
		ids = append(ids, h.ID)
	}
	return ids, nil
}

// sameDocument compares two _source documents independent of key order.
func sameDocument(a, b json.RawMessage) bool {
	norm := func(raw json.RawMessage) []byte {
		var v any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return raw
		}
		out, _ := json.Marshal(v)
		return out
	}
	return bytes.Equal(norm(a), norm(b))
}

// cleanupBackups deletes backups older than the backup retention.
func (r *Reconciler) cleanupBackups(ctx context.Context) error {
	records, err := r.listState(ctx, "backup")
	if err != nil {
		return err
	}
	for id, raw := range records {
		var b backupRecord
		if err := json.Unmarshal(raw, &b); err != nil {
			continue
		}
		if r.now().Sub(time.UnixMilli(b.Since)) < r.cfg.BackupRetention {
			continue
		}
		if err := r.c.deleteIndex(ctx, b.Index); err != nil {
			return fmt.Errorf("delete backup %s: %w", b.Index, err)
		}
		if err := r.deleteState(ctx, id); err != nil {
			return err
		}
		r.logf("[INFO] OpenSearch: deleted backup %s of %s", b.Index, b.Alias)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
