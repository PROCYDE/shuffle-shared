package osindex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Doer sends a request to the OpenSearch cluster. The opensearch-go client
// (*opensearch.Client) satisfies it; its transport fills in scheme and host,
// so requests only carry a path and query.
type Doer interface {
	Perform(*http.Request) (*http.Response, error)
}

// APIError is an error response from OpenSearch.
type APIError struct {
	Status int
	Type   string
	Reason string
}

func (e *APIError) Error() string {
	if e.Type == "" {
		return fmt.Sprintf("opensearch: status %d: %s", e.Status, e.Reason)
	}
	return fmt.Sprintf("opensearch: status %d: %s: %s", e.Status, e.Type, e.Reason)
}

// IsNotFound reports whether err is a 404 from OpenSearch.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}

func isForbidden(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && (apiErr.Status == http.StatusForbidden || apiErr.Type == "security_exception")
}

func isType(err error, typ string) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Type == typ
}

// isEmptyISMResult reports the error the ISM plugin returns instead of an
// empty result (no policies yet, or a pattern matching no index).
func isEmptyISMResult(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && (apiErr.Status == http.StatusNotFound ||
		(apiErr.Type == "action_request_validation_exception" && strings.Contains(apiErr.Reason, "no documents to get")) ||
		apiErr.Type == "index_not_found_exception")
}

type client struct {
	doer Doer
}

// do sends a JSON request and decodes a JSON response into out (if not nil).
func (c *client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var payload []byte
	if body != nil {
		switch b := body.(type) {
		case []byte:
			payload = b
		case string:
			payload = []byte(b)
		default:
			data, err := json.Marshal(body)
			if err != nil {
				return fmt.Errorf("encode %s %s: %w", method, path, err)
			}
			payload = data
		}
	}
	newBody := func() io.Reader {
		if body == nil {
			return nil
		}
		return bytes.NewReader(payload)
	}

	// Index names never contain characters that need escaping except the
	// wildcard, which url.URL escapes and OpenSearch decodes again.
	u := &url.URL{Path: path}
	if query != nil {
		u.RawQuery = query.Encode()
	}
	newRequest := func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, u.String(), newBody())
		if err != nil {
			return nil, err
		}
		if body != nil {
			ct := "application/json"
			if strings.HasSuffix(path, "/_bulk") {
				ct = "application/x-ndjson"
			}
			req.Header.Set("Content-Type", ct)
		}
		return req, nil
	}
	req, err := newRequest()
	if err != nil {
		return err
	}

	resp, err := c.doer.Perform(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	// A freshly created index answers 503 until its primary shard started.
	// Health checks would need a cluster permission, so retry reads (and
	// searches, which are reads sent as POST) briefly, with the same body.
	retryable := method == http.MethodGet || strings.HasSuffix(path, "/_search") || strings.HasSuffix(path, "/_count")
	for attempt := 0; resp.StatusCode == http.StatusServiceUnavailable && retryable && attempt < 20; attempt++ {
		resp.Body.Close()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
		if req, err = newRequest(); err != nil {
			return err
		}
		if resp, err = c.doer.Perform(req); err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("%s %s: read response: %w", method, path, err)
	}

	if resp.StatusCode >= 300 {
		return decodeAPIError(resp.StatusCode, data)
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s %s: decode response: %w", method, path, err)
	}
	return nil
}

func decodeAPIError(status int, data []byte) error {
	var envelope struct {
		Error json.RawMessage `json:"error"`
	}
	apiErr := &APIError{Status: status, Reason: strings.TrimSpace(string(data))}
	if json.Unmarshal(data, &envelope) != nil || len(envelope.Error) == 0 {
		return apiErr
	}
	var detail struct {
		Type      string `json:"type"`
		Reason    string `json:"reason"`
		RootCause []struct {
			Type   string `json:"type"`
			Reason string `json:"reason"`
		} `json:"root_cause"`
	}
	if json.Unmarshal(envelope.Error, &detail) == nil && detail.Type != "" {
		apiErr.Type, apiErr.Reason = detail.Type, detail.Reason
		if len(detail.RootCause) > 0 && detail.RootCause[0].Reason != detail.Reason {
			apiErr.Reason += " (" + detail.RootCause[0].Type + ": " + detail.RootCause[0].Reason + ")"
		}
		return apiErr
	}
	var reason string
	if json.Unmarshal(envelope.Error, &reason) == nil {
		apiErr.Reason = reason
	}
	return apiErr
}

// ---- cluster state -------------------------------------------------------

type indexInfo struct {
	Name     string
	Aliases  map[string]aliasInfo
	Settings indexSettings
	Mappings map[string]any
}

type aliasInfo struct {
	IsWriteIndex *bool `json:"is_write_index,omitempty"`
}

type indexSettings struct {
	Shards          string `json:"number_of_shards"`
	Replicas        string `json:"number_of_replicas"`
	RefreshInterval string `json:"refresh_interval"`
	DefaultPipeline string `json:"default_pipeline"`
	Blocks          struct {
		Write string `json:"write"`
	} `json:"blocks"`
	Plugins struct {
		ISM struct {
			RolloverAlias string `json:"rollover_alias"`
		} `json:"index_state_management"`
	} `json:"plugins"`
	CreationDate string `json:"creation_date"`
}

// getIndices returns all indices matching pattern (comma separated patterns
// allowed) with their aliases, settings and mappings. Missing patterns yield
// an empty result.
func (c *client) getIndices(ctx context.Context, pattern string) (map[string]*indexInfo, error) {
	var raw map[string]struct {
		Aliases  map[string]aliasInfo `json:"aliases"`
		Mappings map[string]any       `json:"mappings"`
		Settings struct {
			Index indexSettings `json:"index"`
		} `json:"settings"`
	}
	q := url.Values{"expand_wildcards": {"open,closed"}, "ignore_unavailable": {"true"}, "allow_no_indices": {"true"}}
	if err := c.do(ctx, http.MethodGet, "/"+pattern, q, nil, &raw); err != nil {
		if IsNotFound(err) {
			return map[string]*indexInfo{}, nil
		}
		return nil, err
	}
	out := make(map[string]*indexInfo, len(raw))
	for name, v := range raw {
		out[name] = &indexInfo{Name: name, Aliases: v.Aliases, Settings: v.Settings.Index, Mappings: v.Mappings}
	}
	return out, nil
}

func (c *client) createIndex(ctx context.Context, name string, body any) error {
	return c.do(ctx, http.MethodPut, "/"+name, nil, body, nil)
}

// createIndexWithCopies creates an index and waits until all its shard
// copies (primaries and replicas) are active.
func (c *client) createIndexWithCopies(ctx context.Context, name string, body any) error {
	q := url.Values{"wait_for_active_shards": {"all"}, "timeout": {"2m"}}
	return c.do(ctx, http.MethodPut, "/"+name, q, body, nil)
}

// deleteIndex deletes one concrete index. Empty names, wildcards and lists
// are refused: a bug must never turn into "DELETE /" or "DELETE /*".
func (c *client) deleteIndex(ctx context.Context, name string) error {
	if name == "" || strings.ContainsAny(name, "*?,/ ") || name == "_all" {
		return fmt.Errorf("refusing to delete index %q", name)
	}
	err := c.do(ctx, http.MethodDelete, "/"+name, nil, nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// getReplicaSettings returns replicas and refresh interval of every index
// matching pattern, without mappings (cheap on large clusters).
func (c *client) getReplicaSettings(ctx context.Context, pattern string) (map[string]indexSettings, error) {
	var raw map[string]struct {
		Settings struct {
			Index indexSettings `json:"index"`
		} `json:"settings"`
	}
	q := url.Values{
		"expand_wildcards":   {"open"},
		"ignore_unavailable": {"true"},
		"allow_no_indices":   {"true"},
		"filter_path":        {"*.settings.index.number_of_replicas,*.settings.index.refresh_interval,*.settings.index.blocks"},
	}
	if err := c.do(ctx, http.MethodGet, "/"+pattern+"/_settings", q, nil, &raw); err != nil {
		if IsNotFound(err) {
			return map[string]indexSettings{}, nil
		}
		return nil, err
	}
	out := make(map[string]indexSettings, len(raw))
	for name, v := range raw {
		out[name] = v.Settings.Index
	}
	return out, nil
}

func (c *client) putSettings(ctx context.Context, index string, settings map[string]any) error {
	return c.do(ctx, http.MethodPut, "/"+index+"/_settings", nil, map[string]any{"index": settings}, nil)
}

func (c *client) putMapping(ctx context.Context, index string, mapping map[string]any) error {
	return c.do(ctx, http.MethodPut, "/"+index+"/_mapping", nil, mapping, nil)
}

func (c *client) refresh(ctx context.Context, index string) error {
	return c.do(ctx, http.MethodPost, "/"+index+"/_refresh", nil, nil, nil)
}

func (c *client) count(ctx context.Context, index string, query map[string]any) (int64, error) {
	var out struct {
		Count int64 `json:"count"`
	}
	var body any
	if query != nil {
		body = map[string]any{"query": query}
	}
	err := c.do(ctx, http.MethodPost, "/"+index+"/_count", nil, body, &out)
	return out.Count, err
}

// aliasAction is one entry of a POST /_aliases request.
type aliasAction map[string]map[string]any

func addAlias(index, alias string, write bool) aliasAction {
	return aliasAction{"add": {"index": index, "alias": alias, "is_write_index": write}}
}

func removeAlias(index, alias string) aliasAction {
	return aliasAction{"remove": {"index": index, "alias": alias}}
}

func removeIndex(index string) aliasAction {
	return aliasAction{"remove_index": {"index": index}}
}

// updateAliases applies all actions atomically in one cluster state update.
func (c *client) updateAliases(ctx context.Context, actions []aliasAction) error {
	if len(actions) == 0 {
		return nil
	}
	return c.do(ctx, http.MethodPost, "/_aliases", nil, map[string]any{"actions": actions}, nil)
}

// clone copies a write-blocked index into a new index (hard links on disk)
// with replicas, and waits until all its copies are active.
func (c *client) clone(ctx context.Context, source, target string, replicas int) error {
	q := url.Values{"wait_for_active_shards": {"all"}, "timeout": {"2m"}}
	body := map[string]any{"settings": map[string]any{"index.blocks.write": true, "index.number_of_replicas": replicas}}
	return c.do(ctx, http.MethodPost, "/"+source+"/_clone/"+target, q, body, nil)
}

// shardCopy is one copy of a shard as reported by _stats?level=shards.
type shardCopy struct {
	Routing struct {
		State   string `json:"state"`
		Primary bool   `json:"primary"`
	} `json:"routing"`
	SeqNo struct {
		MaxSeqNo         int64 `json:"max_seq_no"`
		LocalCheckpoint  int64 `json:"local_checkpoint"`
		GlobalCheckpoint int64 `json:"global_checkpoint"`
	} `json:"seq_no"`
}

// shardStats returns the copies of every shard of index. Only index
// permissions are needed (indices:monitor/stats); unassigned copies are not
// listed.
func (c *client) shardStats(ctx context.Context, index string) (map[string][]shardCopy, error) {
	var res struct {
		Indices map[string]struct {
			Shards map[string][]shardCopy `json:"shards"`
		} `json:"indices"`
	}
	q := url.Values{"level": {"shards"}}
	if err := c.do(ctx, http.MethodGet, "/"+index+"/_stats/docs", q, nil, &res); err != nil {
		return nil, err
	}
	stats, ok := res.Indices[index]
	if !ok {
		return nil, fmt.Errorf("no shard statistics for %s", index)
	}
	return stats.Shards, nil
}

// checkpoints returns the local checkpoint of every primary shard of index:
// every operation up to it is processed and becomes visible with a
// refresh. Operations above it may still be in flight, so a catch-up that
// looks for _seq_no > checkpoint finds all of them.
func (c *client) checkpoints(ctx context.Context, index string) (map[string]int64, error) {
	shards, err := c.shardStats(ctx, index)
	if err != nil {
		return nil, err
	}
	marks := map[string]int64{}
	for shard, copies := range shards {
		for _, s := range copies {
			// Operations up to the global checkpoint are processed on every
			// copy, so searches served by a replica see them, too.
			if s.Routing.Primary {
				marks[shard] = s.SeqNo.GlobalCheckpoint
			}
		}
	}
	if len(marks) != len(shards) {
		return nil, fmt.Errorf("primary shard statistics of %s incomplete", index)
	}
	return marks, nil
}

// waitProcessed waits until every operation a primary shard of index has
// accepted is processed (local checkpoint = max sequence number), e.g. the
// writes that passed the write block check just before it was set.
func (c *client) waitProcessed(ctx context.Context, index string, deadline time.Time) error {
	for {
		shards, err := c.shardStats(ctx, index)
		if err != nil {
			return err
		}
		pending := false
		for _, copies := range shards {
			for _, s := range copies {
				if s.Routing.Primary && s.SeqNo.GlobalCheckpoint < s.SeqNo.MaxSeqNo {
					pending = true
				}
			}
		}
		if !pending {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("writes to %s still in flight", index)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// waitForCopies waits until every shard of index has 1+replicas started
// copies whose checkpoints match the primary's, i.e. the index survives the
// loss of any node holding one copy.
func (c *client) waitForCopies(ctx context.Context, index string, replicas int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		shards, err := c.shardStats(ctx, index)
		if err != nil {
			return err
		}
		ready := len(shards) > 0
		for _, copies := range shards {
			started := 0
			var primary int64 = -2
			for _, s := range copies {
				if s.Routing.State == "STARTED" && s.Routing.Primary {
					primary = s.SeqNo.GlobalCheckpoint
				}
			}
			for _, s := range copies {
				if s.Routing.State == "STARTED" && (s.Routing.Primary || s.SeqNo.LocalCheckpoint >= primary) {
					started++
				}
			}
			if started < 1+replicas {
				ready = false
			}
		}
		if ready {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: not every shard has %d started copies after %s (not enough nodes or disk space?)", index, 1+replicas, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// changedIDs returns the ids of documents written to index after marks
// (per shard max_seq_no). Sequence numbers are per shard, so each shard is
// searched on its own.
func (c *client) changedIDs(ctx context.Context, index string, marks map[string]int64) ([]string, error) {
	var ids []string
	for shard, mark := range marks {
		var after []any
		for {
			body := map[string]any{
				"size":    1000,
				"_source": false,
				"query":   map[string]any{"range": map[string]any{"_seq_no": map[string]any{"gt": mark}}},
				"sort":    []any{map[string]any{"_seq_no": map[string]any{"order": "asc", "unmapped_type": "long"}}},
			}
			if after != nil {
				body["search_after"] = after
			}
			var res struct {
				Hits struct {
					Hits []struct {
						ID   string `json:"_id"`
						Sort []any  `json:"sort"`
					} `json:"hits"`
				} `json:"hits"`
			}
			q := url.Values{"preference": {"_shards:" + shard}}
			if err := c.do(ctx, http.MethodPost, "/"+index+"/_search", q, body, &res); err != nil {
				return nil, err
			}
			if len(res.Hits.Hits) == 0 {
				break
			}
			for _, h := range res.Hits.Hits {
				ids = append(ids, h.ID)
			}
			after = res.Hits.Hits[len(res.Hits.Hits)-1].Sort
		}
	}
	return ids, nil
}

// ---- reindex -------------------------------------------------------------

// reindexResult summarises a finished reindex task.
type reindexResult struct {
	Total, Created, Updated, Noops, VersionConflicts int64
}

// reindex copies documents and waits for the task to finish. Any per document
// failure fails the whole call: a partial copy must never be trusted.
//
// rate limits the copy to that many documents per second (0: unthrottled);
// a throttled copy runs as a single slice so the limit applies to the
// whole task.
func (c *client) reindex(ctx context.Context, body map[string]any, poll time.Duration, rate float64) (reindexResult, error) {
	var started struct {
		Task string `json:"task"`
	}
	q := url.Values{"wait_for_completion": {"false"}, "refresh": {"true"}, "slices": {"auto"}}
	if rate > 0 {
		q.Set("slices", "1")
		q.Set("requests_per_second", fmt.Sprint(rate))
	}
	if err := c.do(ctx, http.MethodPost, "/_reindex", q, body, &started); err != nil {
		return reindexResult{}, err
	}
	if started.Task == "" {
		return reindexResult{}, errors.New("reindex: no task id returned")
	}

	// Poll quickly at first: the catch-up while writes are blocked usually
	// finishes within milliseconds and every poll interval adds to the block.
	wait := 50 * time.Millisecond
	for {
		var task struct {
			Completed bool `json:"completed"`
			Error     *struct {
				Type   string `json:"type"`
				Reason string `json:"reason"`
			} `json:"error"`
			Response *struct {
				Total            int64             `json:"total"`
				Created          int64             `json:"created"`
				Updated          int64             `json:"updated"`
				Noops            int64             `json:"noops"`
				VersionConflicts int64             `json:"version_conflicts"`
				Failures         []json.RawMessage `json:"failures"`
			} `json:"response"`
		}
		if err := c.do(ctx, http.MethodGet, "/_tasks/"+started.Task, nil, nil, &task); err != nil {
			return reindexResult{}, fmt.Errorf("reindex task %s: %w", started.Task, err)
		}
		if task.Completed {
			if task.Error != nil {
				return reindexResult{}, fmt.Errorf("reindex task %s: %s: %s", started.Task, task.Error.Type, task.Error.Reason)
			}
			if task.Response == nil {
				return reindexResult{}, fmt.Errorf("reindex task %s: missing response", started.Task)
			}
			if n := len(task.Response.Failures); n > 0 {
				return reindexResult{}, fmt.Errorf("reindex task %s: %d document failures, first: %s", started.Task, n, task.Response.Failures[0])
			}
			r := task.Response
			return reindexResult{Total: r.Total, Created: r.Created, Updated: r.Updated, Noops: r.Noops, VersionConflicts: r.VersionConflicts}, nil
		}
		select {
		case <-ctx.Done():
			// Leave the task running server-side; it is idempotent and a
			// later run starts over from a fresh destination.
			return reindexResult{}, ctx.Err()
		case <-time.After(wait):
		}
		if wait *= 2; wait > poll {
			wait = poll
		}
	}
}

// ---- id scans ------------------------------------------------------------

// scanIDs calls fn with batches of document ids of index. It uses the
// scroll API, which every OpenSearch version supports.
func (c *client) scanIDs(ctx context.Context, index string, batch int, fn func(ids []string) error) error {
	type page struct {
		ScrollID string `json:"_scroll_id"`
		Hits     struct {
			Hits []struct {
				ID string `json:"_id"`
			} `json:"hits"`
		} `json:"hits"`
	}
	var res page
	body := map[string]any{"size": batch, "_source": false, "sort": []string{"_doc"}}
	if err := c.do(ctx, http.MethodPost, "/"+index+"/_search", url.Values{"scroll": {"5m"}}, body, &res); err != nil {
		return fmt.Errorf("scan %s: %w", index, err)
	}
	defer func() {
		if res.ScrollID != "" {
			_ = c.do(context.WithoutCancel(ctx), http.MethodDelete, "/_search/scroll", nil, map[string]any{"scroll_id": res.ScrollID}, nil)
		}
	}()
	for len(res.Hits.Hits) > 0 {
		ids := make([]string, len(res.Hits.Hits))
		for i, h := range res.Hits.Hits {
			ids[i] = h.ID
		}
		if err := fn(ids); err != nil {
			return err
		}
		scrollID := res.ScrollID
		res = page{}
		if err := c.do(ctx, http.MethodPost, "/_search/scroll", nil, map[string]any{"scroll": "5m", "scroll_id": scrollID}, &res); err != nil {
			return fmt.Errorf("scan %s: %w", index, err)
		}
	}
	return nil
}

// existing returns the subset of ids that exist in index.
func (c *client) existing(ctx context.Context, index string, ids []string) (map[string]bool, error) {
	var res struct {
		Docs []struct {
			ID    string `json:"_id"`
			Found bool   `json:"found"`
		} `json:"docs"`
	}
	q := url.Values{"_source": {"false"}, "realtime": {"true"}}
	if err := c.do(ctx, http.MethodPost, "/"+index+"/_mget", q, map[string]any{"ids": ids}, &res); err != nil {
		return nil, err
	}
	found := make(map[string]bool, len(ids))
	for _, d := range res.Docs {
		if d.Found {
			found[d.ID] = true
		}
	}
	return found, nil
}

// sources returns the _source of ids in index (missing ids are absent).
func (c *client) sources(ctx context.Context, index string, ids []string) (map[string]json.RawMessage, error) {
	var res struct {
		Docs []struct {
			ID     string          `json:"_id"`
			Found  bool            `json:"found"`
			Source json.RawMessage `json:"_source"`
		} `json:"docs"`
	}
	if err := c.do(ctx, http.MethodPost, "/"+index+"/_mget", nil, map[string]any{"ids": ids}, &res); err != nil {
		return nil, err
	}
	out := make(map[string]json.RawMessage, len(ids))
	for _, d := range res.Docs {
		if d.Found {
			out[d.ID] = d.Source
		}
	}
	return out, nil
}

// deleteIDs removes ids from index with a bulk request.
func (c *client) deleteIDs(ctx context.Context, index string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, id := range ids {
		line, _ := json.Marshal(map[string]any{"delete": map[string]any{"_index": index, "_id": id}})
		buf.Write(line)
		buf.WriteByte('\n')
	}
	var res struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Status int             `json:"status"`
			Error  json.RawMessage `json:"error"`
		} `json:"items"`
	}
	q := url.Values{"refresh": {"true"}}
	if err := c.do(ctx, http.MethodPost, "/_bulk", q, buf.Bytes(), &res); err != nil {
		return err
	}
	if res.Errors {
		for _, item := range res.Items {
			for _, r := range item {
				if r.Status >= 300 && r.Status != http.StatusNotFound {
					return fmt.Errorf("bulk delete in %s failed: %s", index, r.Error)
				}
			}
		}
	}
	return nil
}
