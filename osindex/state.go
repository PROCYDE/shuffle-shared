package osindex

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// The state index holds the migration lock, the journal of running
// migrations and the list of backup indices. It is tiny and has one shard.

const lockID = "lock"

// ErrLocked is returned when another process holds the migration lock.
var ErrLocked = errors.New("osindex: migration lock held by another process")

type lockDoc struct {
	Owner     string `json:"owner"`
	ExpiresAt int64  `json:"expires_at"` // unix milliseconds
}

type versioned struct {
	SeqNo       int64 `json:"_seq_no"`
	PrimaryTerm int64 `json:"_primary_term"`
}

func (r *Reconciler) ensureStateIndex(ctx context.Context) error {
	body := map[string]any{
		"settings": map[string]any{
			"number_of_shards":   1,
			"number_of_replicas": r.cfg.Settings.Replicas,
		},
		"mappings": map[string]any{
			"dynamic":    false,
			"properties": map[string]any{"type": map[string]any{"type": "keyword"}},
		},
	}
	err := r.c.createIndex(ctx, r.naming.stateIndex(), body)
	if err != nil && !isType(err, "resource_already_exists_exception") {
		return fmt.Errorf("create state index: %w", err)
	}
	return nil
}

func (r *Reconciler) stateDocPath(id string) string {
	return "/" + r.naming.stateIndex() + "/_doc/" + id
}

func (r *Reconciler) getState(ctx context.Context, id string, out any) (versioned, bool, error) {
	var res struct {
		versioned
		Found  bool            `json:"found"`
		Source json.RawMessage `json:"_source"`
	}
	err := r.c.do(ctx, http.MethodGet, r.stateDocPath(id), nil, nil, &res)
	if IsNotFound(err) {
		return versioned{}, false, nil
	}
	if err != nil {
		return versioned{}, false, err
	}
	if !res.Found {
		return versioned{}, false, nil
	}
	if out != nil {
		if err := json.Unmarshal(res.Source, out); err != nil {
			return versioned{}, false, err
		}
	}
	return res.versioned, true, nil
}

// putState writes a state document. With v != nil the write only succeeds
// if the document is still at that version (optimistic concurrency); with
// create it only succeeds if the document does not exist.
func (r *Reconciler) putState(ctx context.Context, id string, doc any, v *versioned, create bool) (versioned, error) {
	q := url.Values{}
	if id != lockID {
		// Journals, backups and failures are also listed by search. The
		// lock is only read by id, which is realtime: a refresh there would
		// only slow down the renewal.
		q.Set("refresh", "true")
	}
	if create {
		q.Set("op_type", "create")
	}
	if v != nil {
		q.Set("if_seq_no", strconv.FormatInt(v.SeqNo, 10))
		q.Set("if_primary_term", strconv.FormatInt(v.PrimaryTerm, 10))
	}
	var res versioned
	err := r.c.do(ctx, http.MethodPut, r.stateDocPath(id), q, doc, &res)
	return res, err
}

func (r *Reconciler) deleteState(ctx context.Context, id string) error {
	err := r.c.do(ctx, http.MethodDelete, r.stateDocPath(id), url.Values{"refresh": {"true"}}, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

func isConflict(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict
}

// lease is a held migration lock. It renews itself until released.
//
// A process must stop working well before another one may take the lock
// over. check() therefore also fails when the last successful renewal is
// older than two thirds of the lease time (the renewal may be failing for
// another reason than a conflict, e.g. a network partition), and a lock is
// only taken over once it has been expired for half a lease time more, which
// covers clocks of different machines that are not exactly in sync.
type lease struct {
	r       *Reconciler
	mu      sync.Mutex
	ver     versioned
	renewed time.Time // monotonic, last successful write of the lock
	lost    chan struct{}
	stop    chan struct{}
	done    chan struct{}
	closed  bool
}

// acquireLock takes the cluster wide migration lock. It returns ErrLocked
// if another live process holds it. An expired lock is taken over.
func (r *Reconciler) acquireLock(ctx context.Context) (l *lease, err error) {
	if !r.held.TryLock() {
		return nil, fmt.Errorf("%w (by this process)", ErrLocked)
	}
	defer func() {
		if err != nil {
			r.held.Unlock()
		}
	}()
	now := r.now()
	doc := lockDoc{Owner: r.cfg.Owner, ExpiresAt: now.Add(r.cfg.LockTTL).UnixMilli()}

	ver, err := r.putState(ctx, lockID, doc, nil, true)
	if isConflict(err) {
		var current lockDoc
		cur, found, gerr := r.getState(ctx, lockID, &current)
		if gerr != nil {
			return nil, gerr
		}
		skew := r.cfg.LockTTL / 2
		if found && time.UnixMilli(current.ExpiresAt).Add(skew).After(now) && current.Owner != r.cfg.Owner {
			return nil, fmt.Errorf("%w (%s, expires %s)", ErrLocked, current.Owner, time.UnixMilli(current.ExpiresAt).Format(time.RFC3339))
		}
		if !found {
			ver, err = r.putState(ctx, lockID, doc, nil, true)
		} else {
			ver, err = r.putState(ctx, lockID, doc, &cur, false)
		}
		if isConflict(err) {
			return nil, ErrLocked
		}
	}
	if err != nil {
		return nil, fmt.Errorf("acquire migration lock: %w", err)
	}

	l = &lease{r: r, ver: ver, renewed: time.Now(), lost: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{})}
	go l.renew()
	return l, nil
}

func (l *lease) renew() {
	defer close(l.done)
	t := time.NewTicker(l.r.cfg.LockTTL / 3)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-t.C:
		}
		l.mu.Lock()
		attempt := time.Now()
		doc := lockDoc{Owner: l.r.cfg.Owner, ExpiresAt: l.r.now().Add(l.r.cfg.LockTTL).UnixMilli()}
		ctx, cancel := context.WithTimeout(context.Background(), l.r.cfg.LockTTL/3)
		ver, err := l.r.putState(ctx, lockID, doc, &l.ver, false)
		cancel()
		if err == nil {
			l.ver = ver
			l.renewed = attempt
		}
		l.mu.Unlock()
		if isConflict(err) {
			l.r.logf("[ERROR] OpenSearch migration lock was taken over by another process")
			close(l.lost)
			return
		}
		if err != nil {
			l.r.logf("[WARNING] Renewing OpenSearch migration lock failed: %s", err)
		}
	}
}

// Lost is closed when the lease was taken over by another process.
func (l *lease) Lost() <-chan struct{} { return l.lost }

// errLockLost means this process may no longer act as the lock holder.
var errLockLost = errors.New("osindex: migration lock lost")

// check fails if the lease was lost or may have expired; call it before
// every destructive step.
func (l *lease) check() error {
	select {
	case <-l.lost:
		return errLockLost
	default:
	}
	l.mu.Lock()
	age := time.Since(l.renewed)
	l.mu.Unlock()
	if age > l.r.cfg.LockTTL*2/3 {
		return fmt.Errorf("%w (not renewed for %s)", errLockLost, age.Round(time.Second))
	}
	return nil
}

func (l *lease) release() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	l.mu.Unlock()
	close(l.stop)
	<-l.done
	defer l.r.held.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	q := url.Values{
		"refresh":         {"true"},
		"if_seq_no":       {strconv.FormatInt(l.ver.SeqNo, 10)},
		"if_primary_term": {strconv.FormatInt(l.ver.PrimaryTerm, 10)},
	}
	_ = l.r.c.do(context.Background(), http.MethodDelete, l.r.stateDocPath(lockID), q, nil, nil)
}

// ---- journal and backups -------------------------------------------------

// migrationRecord is written before a migration touches anything, so an
// interrupted migration can be rolled back or finished by the next run.
//
// Token identifies the process working on the record. Before anything
// destructive (rollback, deleting or unblocking indices, removing the
// record) the record is read again and the action only happens while the
// token is still ours; a process that took the migration over writes its own
// token first. So a process that lost the lock without noticing can never
// undo the work of the new holder.
type migrationRecord struct {
	Token   string   `json:"token"`
	Type    string   `json:"type"` // "migration"
	Alias   string   `json:"alias"`
	Dest    string   `json:"dest"`
	Sources []string `json:"sources"`
	// Phase is "copy" until the alias swap and "swapped" afterwards.
	Phase string `json:"phase"`
	// Backups are the indices kept after the alias switch.
	Backups   []string `json:"backups,omitempty"`
	StartedAt int64    `json:"started_at"`
	Owner     string   `json:"owner"`
}

type backupRecord struct {
	Type  string `json:"type"` // "backup"
	Index string `json:"index"`
	Alias string `json:"alias"`
	Since int64  `json:"since"` // unix milliseconds
}

func migrationID(alias string) string { return "migration:" + alias }
func failureID(alias string) string   { return "failure:" + alias }

func newToken() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ownJournal returns the current version of the journal of rec if rec.Token
// still owns it.
func (r *Reconciler) ownJournal(ctx context.Context, rec migrationRecord) (versioned, error) {
	var cur migrationRecord
	v, found, err := r.getState(ctx, migrationID(rec.Alias), &cur)
	if err != nil {
		return versioned{}, err
	}
	if !found || cur.Token != rec.Token {
		return versioned{}, fmt.Errorf("%w: the migration of %s is handled by another process", errLockLost, rec.Alias)
	}
	return v, nil
}

// failureRecord remembers a failed migration, so it is not retried on every
// start of every replica (each attempt copies data and blocks writes).
type failureRecord struct {
	Type   string `json:"type"` // "failure"
	Alias  string `json:"alias"`
	At     int64  `json:"at"` // unix milliseconds
	Count  int    `json:"count"`
	Reason string `json:"reason"`
}

// retryAfter is the back-off after count failures: 15 minutes, doubling up
// to a day.
func retryAfter(count int) time.Duration {
	d := 15 * time.Minute
	for i := 1; i < count && d < 24*time.Hour; i++ {
		d *= 2
	}
	return min(d, 24*time.Hour)
}
func backupID(index string) string    { return "backup:" + index }

func (r *Reconciler) listState(ctx context.Context, typ string) (map[string]json.RawMessage, error) {
	var res struct {
		Hits struct {
			Hits []struct {
				ID     string          `json:"_id"`
				Source json.RawMessage `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	body := map[string]any{"size": 10000, "query": map[string]any{"term": map[string]any{"type": typ}}}
	err := r.c.do(ctx, http.MethodPost, "/"+r.naming.stateIndex()+"/_search", nil, body, &res)
	if IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]json.RawMessage{}
	for _, h := range res.Hits.Hits {
		out[h.ID] = h.Source
	}
	return out, nil
}
