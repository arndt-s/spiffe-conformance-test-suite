package ca

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// TestKeyTypesIssueVerifiableSVIDs issues a leaf of every key type from a CA
// of every key type and checks the chain, the leaf key and its PKCS#8 form.
func TestKeyTypesIssueVerifiableSVIDs(t *testing.T) {
	for _, caKT := range []KeyType{ECDSAP256, RSA2048, MLDSA44, MLDSA87} {
		c, err := NewWithKeyType(td, caKT)
		if err != nil {
			t.Fatalf("CA %s: %v", caKT.Name, err)
		}
		if got := DescribePublicKey(c.root.PublicKey); got != caKT.Name {
			t.Fatalf("CA key is %s, want %s", got, caKT.Name)
		}
		for _, kt := range KeyTypes() {
			if testing.Short() && kt.Name == RSA4096.Name {
				continue
			}
			t.Run(caKT.Name+"/"+kt.Name, func(t *testing.T) {
				m, err := c.IssueX509SVID(td+"/w", WithX509KeyType(kt))
				if err != nil {
					t.Fatal(err)
				}
				if got := DescribePublicKey(m.Cert.PublicKey); got != kt.Name {
					t.Errorf("leaf key is %s, want %s", got, kt.Name)
				}
				if _, err := m.Cert.Verify(x509.VerifyOptions{
					Roots:     c.CACertPool(),
					KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
				}); err != nil {
					t.Errorf("verify: %v", err)
				}
				if kt.Name[:2] != "ec" && m.Cert.KeyUsage&x509.KeyUsageKeyAgreement != 0 {
					t.Errorf("%s leaf carries keyAgreement", kt.Name)
				}
				der, err := m.KeyDER()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := x509.ParsePKCS8PrivateKey(der); err != nil {
					t.Errorf("parse PKCS#8: %v", err)
				}
			})
		}
	}
}

// TestMLDSAJWT signs a JWT with each ML-DSA key and checks the signature and
// the AKP JWK published for the key.
func TestMLDSAJWT(t *testing.T) {
	for _, kt := range []KeyType{MLDSA44, MLDSA65, MLDSA87} {
		t.Run(kt.Name, func(t *testing.T) {
			c, err := New(td)
			if err != nil {
				t.Fatal(err)
			}
			k, err := c.AddJWTKeyOfType(kt)
			if err != nil {
				t.Fatal(err)
			}
			m, err := c.IssueJWT(td+"/w", WithJWTKey(k))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := BuildJWKS([]*JWTKey{k})
			if err != nil {
				t.Fatal(err)
			}
			var set struct {
				Keys []map[string]string `json:"keys"`
			}
			if err := json.Unmarshal(raw, &set); err != nil {
				t.Fatal(err)
			}
			jwk := set.Keys[0]
			if jwk["kty"] != "AKP" || jwk["alg"] != kt.JWTAlg || jwk["kid"] != k.ID || jwk["use"] != JWTUse {
				t.Fatalf("unexpected JWK %v", jwk)
			}
			pubBytes, err := base64.RawURLEncoding.DecodeString(jwk["pub"])
			if err != nil {
				t.Fatal(err)
			}
			pub, err := mldsa.NewPublicKey(k.Signer.Public().(*mldsa.PublicKey).Parameters(), pubBytes)
			if err != nil {
				t.Fatal(err)
			}
			parts := strings.Split(m.Token, ".")
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(pub, []byte(parts[0]+"."+parts[1]), sig, nil); err != nil {
				t.Fatalf("signature does not verify with the published key: %v", err)
			}
			tok, err := jwt.Parse(m.Token, func(*jwt.Token) (any, error) { return pub, nil })
			if err != nil || tok.Header["alg"] != kt.JWTAlg {
				t.Fatalf("parse: %v (alg %v)", err, tok.Header["alg"])
			}
		})
	}
}
