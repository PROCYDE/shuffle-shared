package osindex

// SetHook installs a function that is called between migration steps
// ("created", "copied", "blocked", "verified") with the alias being
// migrated. Returning an error aborts the migration. Intended for tests.
func SetHook(r *Reconciler, hook func(step, alias string) error) {
	if hook == nil {
		hook = func(string, string) error { return nil }
	}
	r.hook = hook
}
