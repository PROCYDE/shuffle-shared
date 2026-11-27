package osindex

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Mode controls what Reconcile is allowed to change.
type Mode string

const (
	// ModeAuto creates, repairs and migrates indices.
	ModeAuto Mode = "auto"
	// ModeDryRun only logs the plan.
	ModeDryRun Mode = "dry-run"
	// ModeOff disables index management completely.
	ModeOff Mode = "off"
)

// Settings are index settings applied to every Shuffle index.
type Settings struct {
	// Shards is static in OpenSearch: it applies to newly created indices
	// and to migrations. Existing indices keep their shard count unless
	// Config.Reshard is set.
	Shards int
	// Replicas and RefreshInterval are dynamic and reconciled on every
	// existing Shuffle index on each run.
	Replicas        int
	RefreshInterval string
}

// Rollover holds the rollover conditions for append-only indices.
type Rollover struct {
	MaxAge  string
	MaxSize string
	MaxDocs int64
}

// Retention holds how long data is kept. Zero keeps data forever.
type Retention struct {
	Executions    time.Duration
	Notifications time.Duration
	Logs          time.Duration
}

// Config configures index management.
type Config struct {
	Mode Mode
	// Prefix is SHUFFLE_OPENSEARCH_INDEX_PREFIX. With a prefix, every index
	// named "<prefix>_*" is treated as a Shuffle index.
	Prefix   string
	Settings Settings
	Rollover Rollover
	// Retention of old data, see Retention. Off by default.
	Retention Retention
	// BackupRetention is how long the source indices of a migration are kept
	// (write-blocked, without alias) before they are deleted. Zero deletes
	// them right after a verified migration.
	BackupRetention time.Duration
	// Reshard allows migrations whose only reason is a different shard count.
	Reshard bool
	// AllowSingleCopy allows Replicas = 0. Without it every Shuffle index keeps
	// at least one replica, so the loss of a node never loses data (clusters
	// with node-local storage depend on that).
	AllowSingleCopy bool
	// CopyRate limits migrations to this many documents per second
	// (reindex requests_per_second); 0 copies unthrottled.
	CopyRate float64
	// MaxWriteBlock is the longest time a migration may block writes to the
	// indices it migrates. A migration that cannot finish its final catch-up
	// within it unblocks, rolls back and is retried later.
	MaxWriteBlock time.Duration
	// Owner identifies this process in the migration lock.
	Owner string
	// LockTTL is the lease time of the migration lock; it is renewed while
	// the lock is held.
	LockTTL time.Duration
	// PollInterval is how often long running tasks are polled.
	PollInterval time.Duration
}

// DefaultConfig returns the defaults used when nothing is configured.
func DefaultConfig() Config {
	host, _ := os.Hostname()
	return Config{
		Mode:            ModeAuto,
		Settings:        Settings{Shards: 3, Replicas: 1, RefreshInterval: "30s"},
		CopyRate:        1000,
		MaxWriteBlock:   30 * time.Second,
		Rollover:        Rollover{MaxAge: "90d", MaxSize: "40gb", MaxDocs: 1_000_000},
		BackupRetention: 7 * 24 * time.Hour,
		Owner:           fmt.Sprintf("%s/%d", host, os.Getpid()),
		LockTTL:         2 * time.Minute,
		PollInterval:    2 * time.Second,
	}
}

// ConfigFromEnv reads the configuration from environment variables via
// getenv (usually os.Getenv). Unset variables keep their defaults.
//
//	SHUFFLE_OPENSEARCH_INDEX_PREFIX          index prefix
//	SHUFFLE_OPENSEARCH_INDEX_MANAGEMENT      auto, dry-run, off; default auto with a prefix,
//	                                         off without (see below)
//	SHUFFLE_OPENSEARCH_SHARDS                default 3
//	SHUFFLE_OPENSEARCH_REPLICAS              default 1, at least 1 unless
//	SHUFFLE_OPENSEARCH_ALLOW_SINGLE_COPY     is true
//	SHUFFLE_OPENSEARCH_COPY_RATE             documents per second during migrations, default 1000, 0 = unthrottled
//	SHUFFLE_OPENSEARCH_MAX_WRITE_BLOCK       longest write block of a migration, default 30s
//	SHUFFLE_OPENSEARCH_REFRESH_INTERVAL      default 30s
//	SHUFFLE_OPENSEARCH_RESHARD               true to migrate indices to a new shard count
//	SHUFFLE_OPENSEARCH_BACKUP_RETENTION      default 7d, 0 deletes immediately
//	SHUFFLE_OPENSEARCH_RETENTION_EXECUTIONS  e.g. 365d, default: keep forever
//	SHUFFLE_OPENSEARCH_RETENTION_NOTIFICATIONS
//	SHUFFLE_OPENSEARCH_RETENTION_LOGS
//	SHUFFLE_OPENSEARCH_ROLLOVER_MAX_AGE / _MAX_SIZE / _MAX_DOCS
//
// For compatibility with upstream Shuffle, the settings block of
// OPENSEARCH_INDEX_CONFIG and the conditions of OPENSEARCH_INDEX_ROLLOVER are
// honoured as well; the dedicated variables above take precedence.
//
// Without a prefix, Shuffle's indices have generic names ("users",
// "workflow-000001") that other applications in a shared cluster may use as
// well, so index management is off unless SHUFFLE_OPENSEARCH_INDEX_MANAGEMENT
// asks for it explicitly.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	cfg := DefaultConfig()
	cfg.Prefix = strings.TrimSpace(getenv("SHUFFLE_OPENSEARCH_INDEX_PREFIX"))
	if cfg.Prefix == "" {
		cfg.Mode = ModeOff
	}

	if v := strings.TrimSpace(getenv("OPENSEARCH_INDEX_CONFIG")); v != "" {
		if err := applyLegacyIndexConfig(&cfg, v); err != nil {
			return cfg, fmt.Errorf("OPENSEARCH_INDEX_CONFIG: %w", err)
		}
	}
	if v := strings.TrimSpace(getenv("OPENSEARCH_INDEX_ROLLOVER")); v != "" {
		if err := applyLegacyRollover(&cfg, v); err != nil {
			return cfg, fmt.Errorf("OPENSEARCH_INDEX_ROLLOVER: %w", err)
		}
	}

	var errs []string
	set := func(name string, apply func(string) error) {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			return
		}
		if err := apply(v); err != nil {
			errs = append(errs, fmt.Sprintf("%s=%q: %s", name, v, err))
		}
	}

	set("SHUFFLE_OPENSEARCH_INDEX_MANAGEMENT", func(v string) error {
		switch m := Mode(strings.ToLower(v)); m {
		case ModeAuto, ModeDryRun, ModeOff:
			cfg.Mode = m
			return nil
		}
		return fmt.Errorf("want auto, dry-run or off")
	})
	set("SHUFFLE_OPENSEARCH_SHARDS", positiveInt(&cfg.Settings.Shards, 1))
	set("SHUFFLE_OPENSEARCH_REPLICAS", positiveInt(&cfg.Settings.Replicas, 0))
	set("SHUFFLE_OPENSEARCH_ALLOW_SINGLE_COPY", func(v string) (err error) {
		cfg.AllowSingleCopy, err = strconv.ParseBool(v)
		return err
	})
	set("SHUFFLE_OPENSEARCH_COPY_RATE", func(v string) error {
		n, err := strconv.ParseFloat(v, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("want a number >= 0")
		}
		cfg.CopyRate = n
		return nil
	})
	set("SHUFFLE_OPENSEARCH_MAX_WRITE_BLOCK", func(v string) error {
		d, err := ParseDuration(v)
		if err != nil || d <= 0 {
			return fmt.Errorf("want a positive duration")
		}
		cfg.MaxWriteBlock = d
		return nil
	})
	set("SHUFFLE_OPENSEARCH_REFRESH_INTERVAL", func(v string) error {
		if _, err := ParseDuration(v); err != nil && v != "-1" {
			return err
		}
		cfg.Settings.RefreshInterval = v
		return nil
	})
	set("SHUFFLE_OPENSEARCH_RESHARD", func(v string) (err error) {
		cfg.Reshard, err = strconv.ParseBool(v)
		return err
	})
	set("SHUFFLE_OPENSEARCH_BACKUP_RETENTION", duration(&cfg.BackupRetention))
	set("SHUFFLE_OPENSEARCH_RETENTION_EXECUTIONS", duration(&cfg.Retention.Executions))
	set("SHUFFLE_OPENSEARCH_RETENTION_NOTIFICATIONS", duration(&cfg.Retention.Notifications))
	set("SHUFFLE_OPENSEARCH_RETENTION_LOGS", duration(&cfg.Retention.Logs))
	set("SHUFFLE_OPENSEARCH_ROLLOVER_MAX_AGE", func(v string) error { cfg.Rollover.MaxAge = v; return nil })
	set("SHUFFLE_OPENSEARCH_ROLLOVER_MAX_SIZE", func(v string) error { cfg.Rollover.MaxSize = v; return nil })
	set("SHUFFLE_OPENSEARCH_ROLLOVER_MAX_DOCS", func(v string) (err error) {
		cfg.Rollover.MaxDocs, err = strconv.ParseInt(v, 10, 64)
		return err
	})

	if cfg.Settings.Replicas < 1 && !cfg.AllowSingleCopy {
		errs = append(errs, "replicas must be >= 1 (every index needs a second copy to survive the loss of a node); set SHUFFLE_OPENSEARCH_ALLOW_SINGLE_COPY=true for single-node clusters")
	}
	if len(errs) > 0 {
		return cfg, fmt.Errorf("invalid OpenSearch index configuration: %s", strings.Join(errs, "; "))
	}
	return cfg, nil
}

func positiveInt(dst *int, minimum int) func(string) error {
	return func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil {
			return err
		}
		if n < minimum {
			return fmt.Errorf("must be >= %d", minimum)
		}
		*dst = n
		return nil
	}
}

func duration(dst *time.Duration) func(string) error {
	return func(v string) (err error) {
		*dst, err = ParseDuration(v)
		return err
	}
}

// ParseDuration parses Go durations and additionally the day suffix "d"
// (e.g. "365d"). "0" disables.
func ParseDuration(v string) (time.Duration, error) {
	v = strings.TrimSpace(v)
	if v == "0" {
		return 0, nil
	}
	if strings.HasSuffix(v, "d") {
		days, err := strconv.ParseFloat(strings.TrimSuffix(v, "d"), 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", v)
		}
		if days < 0 {
			return 0, fmt.Errorf("negative duration %q", v)
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, err
	}
	if d < 0 {
		return 0, fmt.Errorf("negative duration %q", v)
	}
	return d, nil
}

// applyLegacyIndexConfig takes shards, replicas and refresh interval from an
// upstream OPENSEARCH_INDEX_CONFIG body. Mappings in it are ignored: Shuffle
// owns its mappings.
func applyLegacyIndexConfig(cfg *Config, raw string) error {
	var body struct {
		Settings map[string]any `json:"settings"`
	}
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		return err
	}
	flat := flattenSettings(body.Settings)
	if v, ok := flat["number_of_shards"]; ok {
		if n, err := strconv.Atoi(fmt.Sprint(v)); err == nil && n > 0 {
			cfg.Settings.Shards = n
		}
	}
	if v, ok := flat["number_of_replicas"]; ok {
		if n, err := strconv.Atoi(fmt.Sprint(v)); err == nil && n >= 0 {
			cfg.Settings.Replicas = n
		}
	}
	if v, ok := flat["refresh_interval"]; ok {
		cfg.Settings.RefreshInterval = fmt.Sprint(v)
	}
	return nil
}

func applyLegacyRollover(cfg *Config, raw string) error {
	var body struct {
		// UseNumber keeps large counts exact (a float64 would print 1e+06).
		Conditions map[string]any `json:"conditions"`
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&body); err != nil {
		return err
	}
	for k, v := range body.Conditions {
		// Only max_* conditions start a new generation; min_* ones only delay
		// it and have no equivalent here.
		if !strings.HasPrefix(k, "max_") {
			continue
		}
		switch strings.TrimPrefix(k, "max_") {
		case "age", "index_age":
			cfg.Rollover.MaxAge = fmt.Sprint(v)
		case "size", "primary_shard_size":
			cfg.Rollover.MaxSize = fmt.Sprint(v)
		case "docs", "doc_count":
			n, err := strconv.ParseInt(fmt.Sprint(v), 10, 64)
			if err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
			cfg.Rollover.MaxDocs = n
		}
	}
	return nil
}

// flattenSettings turns {"index":{"number_of_shards":3}} and
// {"index.number_of_shards":3} into {"number_of_shards":3}.
func flattenSettings(in map[string]any) map[string]any {
	out := map[string]any{}
	var walk func(prefix string, m map[string]any)
	walk = func(prefix string, m map[string]any) {
		for k, v := range m {
			key := strings.TrimPrefix(prefix+"."+k, ".")
			if sub, ok := v.(map[string]any); ok {
				walk(key, sub)
				continue
			}
			out[strings.TrimPrefix(key, "index.")] = v
		}
	}
	walk("", in)
	return out
}
