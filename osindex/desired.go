package osindex

import "time"

// ignoreAbove keeps very long strings out of the inverted index. 8191
// characters is the largest value that always fits into Lucene's term limit
// of 32766 bytes, so no document is rejected for an overlong string, and
// every string Shuffle filters on stays searchable.
const ignoreAbove = 8191

// dynamicMapping is the mapping part that can be updated in place: adding
// field mappings is allowed, changing the type of an existing field is not.
func dynamicMapping(spec Spec) map[string]any {
	m := map[string]any{
		// date and numeric detection would type a field by the first value
		// that happens to look like a date or number, after which every
		// other value for that field is rejected.
		"date_detection":    false,
		"numeric_detection": false,
		"dynamic_templates": []any{
			map[string]any{"strings_as_keywords": map[string]any{
				"match_mapping_type": "string",
				"mapping":            map[string]any{"type": "keyword", "ignore_above": ignoreAbove},
			}},
		},
	}
	if len(spec.Fields) > 0 {
		props := map[string]any{}
		for _, f := range spec.Fields {
			props[f] = map[string]any{"type": "long"}
		}
		m["properties"] = props
	}
	return m
}

// newIndexMapping is the full mapping for indices created by this package.
func newIndexMapping(spec Spec) map[string]any {
	m := dynamicMapping(spec)
	m["_meta"] = map[string]any{createdByKey: createdByValue}
	return m
}

// Every index osindex creates or adopts is marked in its mapping metadata.
// Indices without the mark were created by Shuffle itself or by an earlier
// version and may have a rollover policy attached; they are adopted in place
// (see fixInPlace). Index settings cannot serve as the mark: the ISM plugin
// sets plugins.index_state_management.auto_manage=false on every index it
// attached a policy to.
const (
	createdByKey   = "created_by"
	createdByValue = "osindex"
)

func createdByOsindex(info *indexInfo) bool {
	meta, _ := info.Mappings["_meta"].(map[string]any)
	return meta != nil && meta[createdByKey] == createdByValue
}

// dynamicSettings are reconciled on every existing Shuffle index.
func (r *Reconciler) dynamicSettings() map[string]any {
	return map[string]any{
		"number_of_replicas": r.cfg.Settings.Replicas,
		"refresh_interval":   r.cfg.Settings.RefreshInterval,
	}
}

func (r *Reconciler) newIndexSettings() map[string]any {
	s := r.dynamicSettings()
	s["number_of_shards"] = r.cfg.Settings.Shards
	// Keep rollover policies of earlier versions from attaching themselves
	// through their ISM templates (see legacy.go).
	s["plugins.index_state_management.auto_manage"] = false
	return s
}

// newIndexBody is the create body for a backing index of spec.
func (r *Reconciler) newIndexBody(spec Spec, aliases map[string]any) map[string]any {
	body := map[string]any{"settings": r.newIndexSettings(), "mappings": newIndexMapping(spec)}
	if aliases != nil {
		body["aliases"] = aliases
	}
	return body
}

// retentionFor is how long generations of an append-only index are kept.
func (r *Reconciler) retentionFor(spec Spec) time.Duration {
	if spec.Name == "shuffle_logs" {
		return r.cfg.Retention.Logs
	}
	return 0
}
