package osindex

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRetryUntilSuccess(t *testing.T) {
	attempts, logged := 0, 0
	err := retry(context.Background(), time.Millisecond, 2*time.Millisecond,
		func(string, ...any) { logged++ },
		func() error {
			attempts++
			if attempts < 4 {
				return errors.New("status 401")
			}
			return nil
		})
	if err != nil || attempts != 4 || logged != 3 {
		t.Fatalf("err=%v attempts=%d logged=%d, want nil, 4, 3", err, attempts, logged)
	}
}

func TestRetryStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	attempts := 0
	err := retry(ctx, time.Hour, time.Hour, func(string, ...any) { cancel() }, func() error {
		attempts++
		return errors.New("status 401")
	})
	if !errors.Is(err, context.Canceled) || attempts != 1 {
		t.Fatalf("err=%v attempts=%d, want context canceled after 1", err, attempts)
	}
}
