package suite

import (
	"context"
	"fmt"

	"github.com/arndt-s/spiffe-conformance-test-suite/internal/result"
)

// SDKInfo starts the harness once in a default environment and asks its
// optional GET /v1/info which SDK, version and language it was built with.
// It returns nil, nil when the harness does not implement /v1/info; an error
// means the harness could not be queried, which the caller should report but
// not treat as a failed run.
func SDKInfo(ctx context.Context, cfg RunnerConfig) (*result.SDK, error) {
	env, err := newTestEnv(ctx, cfg, EnvOptions{})
	if err != nil {
		return nil, err
	}
	defer env.close()
	if env.control == nil {
		return nil, nil
	}
	info, err := env.control.Info()
	if err != nil {
		return nil, fmt.Errorf("query harness info: %w", err)
	}
	if info == nil {
		return nil, nil
	}
	return &result.SDK{Name: info.SDK, Version: info.SDKVersion, Language: info.Language}, nil
}
