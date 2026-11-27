package shuffle

import (
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"sync"

	"github.com/shuffle/shuffle-shared/osindex"
)

// Index management is implemented in package osindex. The upstream entry
// points InitOpensearchIndexes and FixOpensearchIndexPrefix delegate here.

var (
	indexManagerOnce sync.Once
	indexManager     *osindex.Reconciler
	indexManagerErr  error
)

func opensearchIndexManager() (*osindex.Reconciler, error) {
	indexManagerOnce.Do(func() {
		cfg, err := osindex.ConfigFromEnv(os.Getenv)
		if err != nil {
			indexManagerErr = err
			return
		}
		if pod := os.Getenv("MY_POD_NAME"); pod != "" {
			cfg.Owner = pod
		}
		indexManager = osindex.New(project.Es.Client, cfg, log.Printf)
		// Documents cached before a migration may come from an outdated
		// copy (e.g. an older generation of a rolled-over index).
		indexManager.OnMigrated(func(alias string) {
			requestCache.Flush()
			if len(memcached) > 0 {
				log.Printf("[WARNING] OpenSearch index %s was migrated; entries in memcached expire on their own", alias)
			}
		})
	})
	return indexManager, indexManagerErr
}

// manageOpensearchIndexes prepares all indices synchronously, so nothing is
// written before they exist with the right settings, and repairs the layout,
// rolls logs over and applies retention in the background.
func manageOpensearchIndexes() {
	r, err := opensearchIndexManager()
	if err != nil {
		log.Printf("[ERROR] OpenSearch index management disabled: %s", err)
		return
	}
	if !r.Enabled() {
		log.Printf("[INFO] OpenSearch index management is off (no SHUFFLE_OPENSEARCH_INDEX_PREFIX). Set a prefix, or SHUFFLE_OPENSEARCH_INDEX_MANAGEMENT=auto to manage unprefixed indices")
		return
	}
	ctx := context.Background()
	if err := r.Prepare(ctx); err != nil {
		log.Printf("[ERROR] Preparing OpenSearch indices failed: %s", err)
	}
	go func() {
		if err := r.MigrateWhenUnlocked(ctx); err != nil {
			log.Printf("[ERROR] OpenSearch index migration failed: %s", err)
			return
		}
		log.Printf("[INFO] OpenSearch indices are up to date")
	}()
	go r.RunMaintenance(ctx)
}

var repairRunning sync.Mutex

// repairOpensearchIndexes serves the admin repair endpoint. It reports the
// plan and starts a reconcile in the background: a migration copies data
// and blocks writes for a moment, so it must not depend on an HTTP request
// (a cancelled request would roll it back) and runs at most once at a time.
// planOpensearchIndexes reports what a repair would do without changing
// anything.
func planOpensearchIndexes(ctx context.Context) (OpensearchPrefixFixResult, error) {
	r, err := opensearchIndexManager()
	if err != nil {
		return OpensearchPrefixFixResult{Reason: err.Error()}, err
	}
	if !r.Enabled() {
		return OpensearchPrefixFixResult{Reason: "OpenSearch index management is off"}, errors.New("index management is off")
	}
	plan, err := r.Plan(ctx)
	if err != nil {
		return OpensearchPrefixFixResult{Reason: err.Error()}, err
	}
	if len(plan) == 0 {
		return OpensearchPrefixFixResult{Success: true, Reason: "nothing to repair"}, nil
	}
	return OpensearchPrefixFixResult{Success: true, Reason: "a support user or 'osindex migrate' would: " + strings.Join(plan, "; ")}, nil
}

func repairOpensearchIndexes(ctx context.Context) (OpensearchPrefixFixResult, error) {
	r, err := opensearchIndexManager()
	if err != nil {
		return OpensearchPrefixFixResult{Reason: err.Error()}, err
	}
	if !r.Enabled() {
		return OpensearchPrefixFixResult{Reason: "OpenSearch index management is off"}, errors.New("index management is off")
	}
	plan, err := r.Plan(ctx)
	if err != nil {
		return OpensearchPrefixFixResult{Reason: err.Error()}, err
	}
	if !repairRunning.TryLock() {
		return OpensearchPrefixFixResult{Reason: "a repair is already running"}, osindex.ErrLocked
	}
	go func() {
		defer repairRunning.Unlock()
		if err := r.Run(context.Background()); err != nil {
			log.Printf("[ERROR] OpenSearch index repair: %s", err)
			return
		}
		log.Printf("[INFO] OpenSearch index repair finished")
	}()
	return OpensearchPrefixFixResult{Success: true, Reason: "repair started in the background; plan: " + strings.Join(plan, "; ")}, nil
}
