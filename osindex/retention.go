package osindex

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// terminalStatuses are execution states that never change again.
var terminalStatuses = []string{"FINISHED", "ABORTED", "FAILURE"}

// executionRetentionQuery matches finished executions completed before cutoff.
// completed_at holds unix seconds.
func executionRetentionQuery(cutoff time.Time) map[string]any {
	return map[string]any{"bool": map[string]any{
		"filter": []any{
			map[string]any{"terms": map[string]any{"status": terminalStatuses}},
			map[string]any{"range": map[string]any{"completed_at": map[string]any{"gt": 0, "lt": cutoff.Unix()}}},
		},
	}}
}

// notificationRetentionQuery matches notifications created before cutoff.
// created_at holds unix seconds.
func notificationRetentionQuery(cutoff time.Time) map[string]any {
	return map[string]any{"range": map[string]any{"created_at": map[string]any{"gt": 0, "lt": cutoff.Unix()}}}
}

// ApplyRetention deletes executions and notifications older than the
// configured retention. Log generations expire in Maintain.
// Nothing happens when no retention is configured.
func (r *Reconciler) ApplyRetention(ctx context.Context) error {
	if r.cfg.Mode != ModeAuto {
		return nil
	}
	jobs := []struct {
		base      string
		retention time.Duration
		query     func(time.Time) map[string]any
	}{
		{"workflowexecution", r.cfg.Retention.Executions, executionRetentionQuery},
		{"notifications", r.cfg.Retention.Notifications, notificationRetentionQuery},
	}
	for _, job := range jobs {
		if job.retention <= 0 {
			continue
		}
		alias := r.naming.alias(job.base)
		cutoff := r.now().Add(-job.retention)
		deleted, err := r.deleteByQuery(ctx, alias, job.query(cutoff))
		if err != nil {
			return fmt.Errorf("retention %s: %w", alias, err)
		}
		if deleted > 0 {
			r.logf("[INFO] OpenSearch retention: deleted %d documents older than %s from %s", deleted, cutoff.Format(time.DateOnly), alias)
		}
	}
	return nil
}

func (r *Reconciler) deleteByQuery(ctx context.Context, index string, query map[string]any) (int64, error) {
	var started struct {
		Task string `json:"task"`
	}
	q := url.Values{"wait_for_completion": {"false"}, "conflicts": {"proceed"}, "slices": {"auto"}, "refresh": {"true"}}
	if err := r.c.do(ctx, http.MethodPost, "/"+index+"/_delete_by_query", q, map[string]any{"query": query}, &started); err != nil {
		return 0, err
	}
	for {
		var task struct {
			Completed bool `json:"completed"`
			Error     *struct {
				Reason string `json:"reason"`
			} `json:"error"`
			Response *struct {
				Deleted  int64 `json:"deleted"`
				Failures []any `json:"failures"`
			} `json:"response"`
		}
		if err := r.c.do(ctx, http.MethodGet, "/_tasks/"+started.Task, nil, nil, &task); err != nil {
			return 0, err
		}
		if task.Completed {
			if task.Error != nil {
				return 0, fmt.Errorf("%s", task.Error.Reason)
			}
			if task.Response == nil {
				return 0, nil
			}
			if len(task.Response.Failures) > 0 {
				return task.Response.Deleted, fmt.Errorf("%d failures", len(task.Response.Failures))
			}
			return task.Response.Deleted, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(r.cfg.PollInterval):
		}
	}
}
