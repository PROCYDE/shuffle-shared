package osindex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Rollover policies and index templates of earlier layouts.
//
// osindex itself uses neither ISM policies nor index templates: both need
// cluster-wide permissions that OpenSearch cannot restrict to the Shuffle
// indices, so a Shuffle user holding them could change the lifecycle and
// mappings of any other index in the cluster. Upstream Shuffle and earlier
// fork versions created such policies and templates; Cleanup removes them.
// It needs an OpenSearch user with these cluster permissions:
//
//	cluster:admin/opendistro/ism/policy/*, cluster:admin/opendistro/ism/managedindex/*,
//	indices:admin/index_template/get, indices:admin/index_template/delete
//
// Without Cleanup, the leftovers are harmless: managed indices are created
// with ISM auto management off and without a rollover alias, so a leftover
// rollover policy can neither attach to them nor roll them over.

// ErrNeedsAdmin is returned by Cleanup when the user lacks the permissions.
var ErrNeedsAdmin = errors.New("osindex: removing rollover policies and index templates of earlier versions needs an OpenSearch user with ISM and index template permissions")

type ismPolicy struct {
	ID     string `json:"_id"`
	Policy struct {
		ISMTemplate []struct {
			IndexPatterns []string `json:"index_patterns"`
		} `json:"ism_template"`
	} `json:"policy"`
}

// Cleanup removes rollover policies and index templates that only target
// Shuffle indices. Run it once with an administrative user after the
// migration, e.g. "shuffle-osindex cleanup".
func (r *Reconciler) Cleanup(ctx context.Context) error {
	if err := r.removePolicies(ctx); err != nil {
		return err
	}
	return r.removeTemplates(ctx)
}

// cleanupBestEffort runs Cleanup if the user may, and says what to do if not.
func (r *Reconciler) cleanupBestEffort(ctx context.Context) {
	err := r.Cleanup(ctx)
	switch {
	case err == nil:
	case errors.Is(err, ErrNeedsAdmin):
		if r.ignoresAutoManage(ctx) {
			r.logf("[ERROR] OpenSearch: before 3.7, OpenSearch attaches rollover policies of earlier Shuffle versions to every new index (they then fail, which is harmless but noisy), and this user may not remove them. Have an administrator run 'osindex cleanup' or the requests of 'osindex cleanup-commands'")
			return
		}
		r.logf("[INFO] OpenSearch: rollover policies and index templates of earlier versions were not checked (no permission); an administrator can remove them with 'osindex cleanup'")
	default:
		r.logf("[WARNING] OpenSearch: removing rollover policies and index templates of earlier versions: %s", err)
	}
}

func (r *Reconciler) removePolicies(ctx context.Context) error {
	var res struct {
		Policies []ismPolicy `json:"policies"`
	}
	err := r.c.do(ctx, http.MethodGet, "/_plugins/_ism/policies", map[string][]string{"size": {"1000"}}, nil, &res)
	if isEmptyISMResult(err) {
		return nil
	}
	if isForbidden(err) {
		return ErrNeedsAdmin
	}
	if err != nil {
		return err
	}

	stale := map[string]bool{}
	for _, p := range res.Policies {
		if r.onlyShufflePatterns(p.Policy.ISMTemplate) {
			stale[p.ID] = true
		}
	}
	if len(stale) == 0 {
		return nil
	}

	for _, pattern := range r.naming.patterns() {
		attached, err := r.explain(ctx, pattern)
		if isForbidden(err) {
			return ErrNeedsAdmin
		}
		if err != nil {
			return err
		}
		for index, policy := range attached {
			if !stale[policy] || !r.naming.owns(index) {
				continue
			}
			if err := r.c.do(ctx, http.MethodPost, "/_plugins/_ism/remove/"+index, nil, nil, nil); err != nil {
				return fmt.Errorf("detach %s from %s: %w", policy, index, err)
			}
		}
	}
	ids := make([]string, 0, len(stale))
	for id := range stale {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if err := r.c.do(ctx, http.MethodDelete, "/_plugins/_ism/policies/"+id, nil, nil, nil); err != nil && !IsNotFound(err) {
			return fmt.Errorf("delete policy %s: %w", id, err)
		}
		r.logf("[INFO] OpenSearch: removed rollover policy %s of an earlier version", id)
	}
	return nil
}

func (r *Reconciler) onlyShufflePatterns(templates []struct {
	IndexPatterns []string `json:"index_patterns"`
}) bool {
	if len(templates) == 0 {
		return false
	}
	for _, t := range templates {
		for _, p := range t.IndexPatterns {
			if !r.isShufflePattern(p) {
				return false
			}
		}
	}
	return true
}

// explain returns the ISM policy attached to each index matching pattern
// ("" if none).
func (r *Reconciler) explain(ctx context.Context, pattern string) (map[string]string, error) {
	var raw map[string]json.RawMessage
	err := r.c.do(ctx, http.MethodGet, "/_plugins/_ism/explain/"+pattern, nil, nil, &raw)
	if isEmptyISMResult(err) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for index, v := range raw {
		if index == "total_managed_indices" {
			continue
		}
		var e struct {
			PolicyID string `json:"index.plugins.index_state_management.policy_id"`
			Policy   string `json:"policy_id"`
		}
		if json.Unmarshal(v, &e) != nil {
			continue
		}
		if e.PolicyID == "" {
			e.PolicyID = e.Policy
		}
		out[index] = e.PolicyID
	}
	return out, nil
}

// removeTemplates deletes index templates that only target Shuffle indices.
func (r *Reconciler) removeTemplates(ctx context.Context) error {
	var res struct {
		IndexTemplates []struct {
			Name          string `json:"name"`
			IndexTemplate struct {
				IndexPatterns []string `json:"index_patterns"`
			} `json:"index_template"`
		} `json:"index_templates"`
	}
	err := r.c.do(ctx, http.MethodGet, "/_index_template", nil, nil, &res)
	if isForbidden(err) {
		return ErrNeedsAdmin
	}
	if err != nil && !IsNotFound(err) {
		return err
	}
	for _, t := range res.IndexTemplates {
		only := len(t.IndexTemplate.IndexPatterns) > 0
		for _, p := range t.IndexTemplate.IndexPatterns {
			if !r.isShufflePattern(p) {
				only = false
			}
		}
		if !only {
			continue
		}
		err := r.c.do(ctx, http.MethodDelete, "/_index_template/"+t.Name, nil, nil, nil)
		if isForbidden(err) {
			return ErrNeedsAdmin
		}
		if err != nil && !IsNotFound(err) {
			return fmt.Errorf("delete template %s: %w", t.Name, err)
		}
		r.logf("[INFO] OpenSearch: removed index template %s of an earlier version", t.Name)
	}
	return nil
}

// isShufflePattern reports whether an index pattern is one that Shuffle
// versions are known to put into rollover policies and index templates:
// an alias, "<alias>*" or "<alias>-*" of a catalog index, or exactly
// "<prefix>_*". A pattern that merely starts with the prefix may belong to
// another application (prefix "acme" vs "acme_dev").
func (r *Reconciler) isShufflePattern(pattern string) bool {
	if r.naming.prefix != "" && pattern == strings.ToLower(r.naming.prefix)+"_*" {
		return true
	}
	for _, base := range bases() {
		a := r.naming.alias(base)
		if pattern == a || pattern == a+"*" || pattern == a+"-*" {
			return true
		}
	}
	return false
}

// ignoresAutoManage reports whether the cluster is older than OpenSearch 3.7,
// which is the oldest version tested to honour
// plugins.index_state_management.auto_manage=false (3.2 does not).
func (r *Reconciler) ignoresAutoManage(ctx context.Context) bool {
	var info struct {
		Version struct {
			Number string `json:"number"`
		} `json:"version"`
	}
	if err := r.c.do(ctx, http.MethodGet, "/", nil, nil, &info); err != nil {
		return true
	}
	return versionBefore(info.Version.Number, 3, 7)
}

func versionBefore(v string, major, minor int) bool {
	var ma, mi int
	if _, err := fmt.Sscanf(v, "%d.%d", &ma, &mi); err != nil {
		return true
	}
	return ma < major || (ma == major && mi < minor)
}

// CleanupCommands returns the requests that remove the rollover policies
// and index templates earlier Shuffle versions are known to create, ready
// to paste into the Dev Tools console of OpenSearch Dashboards. It is the
// alternative to Cleanup for administrators who can only sign in to
// Dashboards (e.g. with single sign-on and MFA). Requests for objects that
// do not exist fail with 404, which is fine.
func (r *Reconciler) CleanupCommands() string {
	var b strings.Builder
	b.WriteString("# Detach rollover policies from the Shuffle indices\n")
	for _, base := range bases() {
		fmt.Fprintf(&b, "POST _plugins/_ism/remove/%s*\n", r.naming.alias(base))
	}
	b.WriteString("\n# Rollover policy of upstream Shuffle. Its name is the same for every Shuffle\n# installation in the cluster: check its ism_template index_patterns first and\n# skip it if they name indices of another installation.\n")
	b.WriteString("GET _plugins/_ism/policies/shuffle-rollover\n")
	b.WriteString("DELETE _plugins/_ism/policies/shuffle-rollover\n")
	b.WriteString("\n# Rollover policies and index templates of earlier builds. The template names\n# carry no prefix: check that their index_patterns only name this installation's\n# indices before deleting them.\n")
	for _, spec := range Catalog {
		if spec.Kind != AppendOnly && spec.Name != "workflowexecution" {
			continue
		}
		fmt.Fprintf(&b, "DELETE _plugins/_ism/policies/shuffle-rollover-%s\n", r.naming.alias(spec.Name))
		fmt.Fprintf(&b, "GET _index_template/shuffle-%s-mapping\n", spec.Name)
		fmt.Fprintf(&b, "DELETE _index_template/shuffle-%s-mapping\n", spec.Name)
	}
	return b.String()
}
