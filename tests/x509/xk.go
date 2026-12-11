package x509

import (
	"context"
	"fmt"
	"time"

	"github.com/arndt-s/spiffe-conformance-test-suite/internal/ca"
	"github.com/arndt-s/spiffe-conformance-test-suite/suite"
)

// The XK cases (catalogue §5.4) run once per key type in ca.KeyTypes(), so
// that results for ML-DSA can be compared with ECDSA and RSA. X509-SVID names
// no signature algorithm, so none of them is required: the cases are OPT.
func init() {
	for _, kt := range ca.KeyTypes() {
		kt := kt
		suite.Register(suite.TestCase{
			ID:          "XK-1/" + kt.Name,
			Description: "Keeps using the X.509 bundle when it contains a CA certificate of this key type",
			Level:       suite.OPT,
			Feature:     suite.X509Server,
			Ref:         "WA §5.1 (bundle)",
			Run:         func(ctx context.Context, env *suite.TestEnv) error { return runXK1(ctx, env, kt) },
		})
		roleCases := []struct {
			id, desc, ref string
			run           func(context.Context, *suite.TestEnv, role, ca.KeyType) error
		}{
			{"XK-2", "Accepts a peer SVID whose leaf key is of this key type", "XS §5.1", runXK2},
			{"XK-3", "Accepts a peer SVID issued by a CA whose key is of this key type", "XS §5.1", runXK3},
			{"XK-4", "Uses its own X.509-SVID when its key is of this key type", "WA §5.2.1", runXK4},
		}
		for _, c := range roleCases {
			for _, r := range roles {
				run := c.run
				suite.Register(suite.TestCase{
					ID:          c.id + "/" + kt.Name + "/" + r.name,
					Description: c.desc,
					Level:       suite.OPT,
					Feature:     r.feature,
					Ref:         c.ref,
					Run: runInRole(r, func(ctx context.Context, env *suite.TestEnv, r role) error {
						return run(ctx, env, r, kt)
					}),
				})
			}
		}
	}
}

// xkID returns a per-test SPIFFE ID such as spiffe://test.example.org/xk-2-ml-dsa-65.
func xkID(test string, kt ca.KeyType) string {
	return suite.TrustDomain + "/" + test + "-" + kt.Name
}

// pushBundleWithCA serves a bundle of the suite CA plus a second CA for the
// same trust domain whose key is of type kt, and waits until the SDK applied
// it. The kt CA comes first, so an SDK that stops at the first certificate it
// cannot parse loses the suite CA as well.
func pushBundleWithCA(ctx context.Context, env *suite.TestEnv, kt ca.KeyType) (*ca.CA, error) {
	other, err := ca.NewWithKeyType(suite.TrustDomain, kt)
	if err != nil {
		return nil, suite.ExecErrorf("create %s CA: %w", kt.Name, err)
	}
	if _, err := env.PushX509AndWait(ctx, suite.X509Update{
		TrustBundle: [][]byte{other.CACertDER(), env.CA().CACertDER()},
	}); err != nil {
		return nil, err
	}
	return other, nil
}

// runXK1 serves a bundle that also holds a kt CA and checks that the SDK
// still applies the update and still trusts the suite CA.
func runXK1(ctx context.Context, env *suite.TestEnv, kt ca.KeyType) error {
	if _, err := pushBundleWithCA(ctx, env, kt); err != nil {
		return err
	}
	return serverRole.positiveControl(env, xkID("xk-1", kt))
}

// runXK2 presents a peer whose leaf key is of type kt, issued by the suite's
// P-256 CA: the handshake signature is made with the kt key.
func runXK2(_ context.Context, env *suite.TestEnv, r role, kt ca.KeyType) error {
	peer, err := env.IssueX509SVID(xkID("xk-2", kt), ca.WithX509KeyType(kt))
	if err != nil {
		return suite.ExecErrorf("issue %s peer: %w", kt.Name, err)
	}
	return r.expectAccepted(env, peer, "a peer whose leaf key is "+kt.Name)
}

// runXK3 presents a P-256 leaf issued by a kt CA that is in the bundle: the
// certificate signature is made with the kt key.
func runXK3(ctx context.Context, env *suite.TestEnv, r role, kt ca.KeyType) error {
	other, err := pushBundleWithCA(ctx, env, kt)
	if err != nil {
		return err
	}
	peer, err := other.IssueX509SVID(xkID("xk-3", kt))
	if err != nil {
		return suite.ExecErrorf("issue peer from %s CA: %w", kt.Name, err)
	}
	return r.expectAccepted(env, peer, "a peer issued by a "+kt.Name+" CA in the bundle")
}

// runXK4 serves the SDK an SVID whose key is of type kt and checks that the
// SDK uses it: as TLS server it presents it, as TLS client it authenticates
// with it.
func runXK4(ctx context.Context, env *suite.TestEnv, r role, kt ca.KeyType) error {
	id := xkID("xk-4", kt) + "-" + r.name
	svid, err := env.IssueX509SVID(id, ca.WithX509KeyType(kt))
	if err != nil {
		return suite.ExecErrorf("issue %s SVID: %w", kt.Name, err)
	}
	env.ServeX509(svid)

	if r.name == "server" {
		res, err := env.WaitForSVID(ctx, id, suite.UpdateTimeout)
		if err != nil {
			return err
		}
		if got := ca.DescribePublicKey(res.PeerCerts[0].PublicKey); got != kt.Name {
			return fmt.Errorf("SDK presented %s with a %s key, want %s", id, got, kt.Name)
		}
		return nil
	}

	// Client role: dial until the SDK authenticates with the new SVID.
	peer, err := env.IssueX509SVID(suite.TrustDomain + "/xk-4-server")
	if err != nil {
		return suite.ExecErrorf("issue server SVID: %w", err)
	}
	deadline := time.Now().Add(suite.UpdateTimeout)
	for {
		v, err := env.DialFromSDK(peer)
		if err != nil {
			return err
		}
		if v.ClientID == id {
			if !v.Accepted {
				return fmt.Errorf("SDK authenticated with its %s SVID but then rejected the server%s", kt.Name, withDetail(v.Message))
			}
			return nil
		}
		if time.Now().After(deadline) {
			if v.ClientID == "" {
				return fmt.Errorf("SDK did not complete a handshake with its %s SVID within %s%s", kt.Name, suite.UpdateTimeout, withDetail(v.Message))
			}
			return fmt.Errorf("SDK authenticated as %s, not with its %s SVID %s, within %s", v.ClientID, kt.Name, id, suite.UpdateTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
