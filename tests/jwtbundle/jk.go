package jwtbundle

import (
	"context"
	"fmt"

	"github.com/arndt-s/spiffe-conformance-test-suite/internal/ca"
	"github.com/arndt-s/spiffe-conformance-test-suite/suite"
)

// The JK cases (catalogue §6.4) run once per key type in ca.KeyTypes(), so
// that results for ML-DSA can be compared with ECDSA and RSA. Every key type
// signs with an `alg` that JWT-SVID §2.1 allows, so the cases are MUST.
func init() {
	for _, kt := range ca.KeyTypes() {
		kt := kt
		for _, c := range []struct {
			id, desc, ref string
			feature       suite.Feature
			run           func(context.Context, *suite.TestEnv, ca.KeyType) error
		}{
			{"JK-1", "Keeps using the JWT bundle when it contains a key of this key type", "TB §4.1.3, §4.2.1", suite.JWTValidate, runJK1},
			{"JK-2", "Accepts a token signed by a bundle key of this key type", "JS §2.1", suite.JWTValidate, runJK2},
			{"JK-3", "Returns a JWT-SVID signed by a key of this key type from FetchJWTSVID", "WA §6.2.1, JS §2.1", suite.JWTFetch, runJK3},
		} {
			run := c.run
			suite.Register(suite.TestCase{
				ID:          c.id + "/" + kt.Name,
				Description: c.desc,
				Level:       suite.MUST,
				Feature:     c.feature,
				Ref:         c.ref,
				Run:         func(ctx context.Context, env *suite.TestEnv) error { return run(ctx, env, kt) },
			})
		}
	}
}

func jkSub(test string, kt ca.KeyType) string {
	return suite.TrustDomain + "/" + test + "-" + kt.Name
}

func addKeyOfType(env *suite.TestEnv, kt ca.KeyType) (*ca.JWTKey, error) {
	k, err := env.CA().AddJWTKeyOfType(kt)
	if err != nil {
		return nil, suite.ExecErrorf("generate %s JWT key: %w", kt.Name, err)
	}
	return k, nil
}

// runJK1 serves the initial key, a kt key and a fresh ES256 key, in that
// order, and expects a token signed by the ES256 key to be accepted. An SDK
// that cannot use the kt key must ignore it (TB §4.2.1), not discard the
// bundle or stop parsing at it.
func runJK1(ctx context.Context, env *suite.TestEnv, kt ca.KeyType) error {
	sub := jkSub("jk-1", kt)
	k0, err := initialControl(ctx, env, sub)
	if err != nil {
		return err
	}
	kKT, err := addKeyOfType(env, kt)
	if err != nil {
		return err
	}
	kNew, err := newKey(env)
	if err != nil {
		return err
	}
	b, err := jwks([]*ca.JWTKey{k0, kKT, kNew})
	if err != nil {
		return err
	}
	if err := pushBundles(env, bundleSet{suite.TrustDomain: b}); err != nil {
		return err
	}
	tok, err := token(env.CA(), sub, kNew)
	if err != nil {
		return err
	}
	return waitAccepted(ctx, env, tok,
		fmt.Sprintf("token signed by an ES256 key published after a %s key in the same bundle", kt.Name))
}

// runJK2 publishes a kt key and expects a token it signed to be accepted with
// the right SPIFFE ID.
func runJK2(ctx context.Context, env *suite.TestEnv, kt ca.KeyType) error {
	sub := jkSub("jk-2", kt)
	k0, err := initialControl(ctx, env, sub)
	if err != nil {
		return err
	}
	kKT, err := addKeyOfType(env, kt)
	if err != nil {
		return err
	}
	b, err := jwks([]*ca.JWTKey{k0, kKT})
	if err != nil {
		return err
	}
	if err := pushBundles(env, bundleSet{suite.TrustDomain: b}); err != nil {
		return err
	}
	tok, err := token(env.CA(), sub, kKT)
	if err != nil {
		return err
	}
	if err := waitAccepted(ctx, env, tok, fmt.Sprintf("%s token signed by a %s bundle key", kt.JWTAlg, kt.Name)); err != nil {
		return err
	}
	v, err := env.ValidateJWT(tok, suite.Audience)
	if err != nil {
		return err
	}
	if v.SPIFFEID != sub {
		return fmt.Errorf("SDK accepted the %s token but reported SPIFFE ID %q, want %q", kt.Name, v.SPIFFEID, sub)
	}
	return nil
}

// runJK3 serves a JWT-SVID signed by a kt key (published in the bundle) and
// expects the SDK to fetch and return it unchanged.
func runJK3(_ context.Context, env *suite.TestEnv, kt ca.KeyType) error {
	kKT, err := addKeyOfType(env, kt)
	if err != nil {
		return err
	}
	svid, err := env.IssueJWT(suite.DefaultSVIDID,
		ca.WithJWTKey(kKT), ca.WithJWTAudience(suite.Audience), ca.WithJWTTTL(tokenTTL))
	if err != nil {
		return suite.ExecErrorf("issue %s JWT-SVID: %w", kt.Name, err)
	}
	if err := serveJWTSVIDs(env, svid); err != nil {
		return err
	}
	res, reqs, err := fetch(env, []string{suite.Audience}, "")
	if err != nil {
		return err
	}
	if err := requireOK(res); err != nil {
		return fmt.Errorf("%s JWT-SVID: %w", kt.Name, err)
	}
	if err := checkAudience(reqs, []string{suite.Audience}); err != nil {
		return err
	}
	if !hasToken(res, svid.Token) {
		return fmt.Errorf("SDK did not return the %s JWT-SVID served by FetchJWTSVID (got %d SVIDs)", kt.Name, len(res.SVIDs))
	}
	return nil
}
