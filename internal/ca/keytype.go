package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// KeyType is a signature key type and size the suite can issue SVIDs and JWT
// signing keys with. Tests are parameterised over KeyTypes() so that results
// for post-quantum keys can be compared with the classical ones.
type KeyType struct {
	// Name is the sub-result suffix, e.g. "ml-dsa-65" or "rsa-3072".
	Name string
	// JWTAlg is the JWS "alg" used when the key signs a JWT-SVID.
	JWTAlg string
	// newKey generates a fresh private key of this type.
	newKey func() (crypto.Signer, error)
}

// GenerateKey returns a fresh private key of this type.
func (k KeyType) GenerateKey() (crypto.Signer, error) {
	s, err := k.newKey()
	if err != nil {
		return nil, fmt.Errorf("generate %s key: %w", k.Name, err)
	}
	return s, nil
}

func ecdsaKey(c elliptic.Curve) func() (crypto.Signer, error) {
	return func() (crypto.Signer, error) { return ecdsa.GenerateKey(c, rand.Reader) }
}

func rsaKey(bits int) func() (crypto.Signer, error) {
	return func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, bits) }
}

func mldsaKey(p mldsa.Parameters) func() (crypto.Signer, error) {
	return func() (crypto.Signer, error) { return mldsa.GenerateKey(p) }
}

// The key types the suite exercises. ECDSA keys sign JWTs with the algorithm
// that matches their curve; RSA keys all use RS256, so that only the key size
// varies (JV-2 covers the other RSA algorithms).
var (
	ECDSAP256 = KeyType{Name: "ecdsa-p256", JWTAlg: "ES256", newKey: ecdsaKey(elliptic.P256())}
	ECDSAP384 = KeyType{Name: "ecdsa-p384", JWTAlg: "ES384", newKey: ecdsaKey(elliptic.P384())}
	ECDSAP521 = KeyType{Name: "ecdsa-p521", JWTAlg: "ES512", newKey: ecdsaKey(elliptic.P521())}
	RSA2048   = KeyType{Name: "rsa-2048", JWTAlg: "RS256", newKey: rsaKey(2048)}
	RSA3072   = KeyType{Name: "rsa-3072", JWTAlg: "RS256", newKey: rsaKey(3072)}
	RSA4096   = KeyType{Name: "rsa-4096", JWTAlg: "RS256", newKey: rsaKey(4096)}
	MLDSA44   = KeyType{Name: "ml-dsa-44", JWTAlg: "ML-DSA-44", newKey: mldsaKey(mldsa.MLDSA44())}
	MLDSA65   = KeyType{Name: "ml-dsa-65", JWTAlg: "ML-DSA-65", newKey: mldsaKey(mldsa.MLDSA65())}
	MLDSA87   = KeyType{Name: "ml-dsa-87", JWTAlg: "ML-DSA-87", newKey: mldsaKey(mldsa.MLDSA87())}
)

// KeyTypes returns every key type, classical ones first.
func KeyTypes() []KeyType {
	return []KeyType{ECDSAP256, ECDSAP384, ECDSAP521, RSA2048, RSA3072, RSA4096, MLDSA44, MLDSA65, MLDSA87}
}

// DescribePublicKey names the type and size of pub in KeyType.Name form, e.g.
// "ml-dsa-65", for comparisons and failure messages.
func DescribePublicKey(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return ECDSAP256.Name
		case elliptic.P384():
			return ECDSAP384.Name
		case elliptic.P521():
			return ECDSAP521.Name
		}
		return "ecdsa-" + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("rsa-%d", k.N.BitLen())
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return MLDSA44.Name
		case mldsa.MLDSA65():
			return MLDSA65.Name
		case mldsa.MLDSA87():
			return MLDSA87.Name
		}
		return "ml-dsa-" + k.Parameters().String()
	}
	return fmt.Sprintf("%T", pub)
}

// defaultLeafKeyUsage is the key usage of a leaf SVID for a key of this kind.
// keyAgreement only makes sense for EC keys; RFC 9881 §5 forbids it for
// ML-DSA, and RSA keys cannot agree keys.
func defaultLeafKeyUsage(key crypto.Signer) x509.KeyUsage {
	if _, ok := key.Public().(*ecdsa.PublicKey); ok {
		return x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement
	}
	return x509.KeyUsageDigitalSignature
}

// signingMethodMLDSA is the JWS algorithm family of RFC 9964 §5: pure ML-DSA
// over the JWS signing input with an empty context string. golang-jwt does not
// ship it, so the suite registers it.
type signingMethodMLDSA struct {
	alg    string
	params mldsa.Parameters
}

func (m *signingMethodMLDSA) Alg() string { return m.alg }

func (m *signingMethodMLDSA) Sign(signingString string, key any) ([]byte, error) {
	sk, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: key is %T, want *mldsa.PrivateKey", m.alg, key)
	}
	if sk.PublicKey().Parameters() != m.params {
		return nil, fmt.Errorf("%s: key is %s", m.alg, sk.PublicKey().Parameters())
	}
	return sk.Sign(nil, []byte(signingString), nil)
}

func (m *signingMethodMLDSA) Verify(signingString string, sig []byte, key any) error {
	pk, ok := key.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("%s: key is %T, want *mldsa.PublicKey", m.alg, key)
	}
	if pk.Parameters() != m.params {
		return errors.New(m.alg + ": parameter set mismatch")
	}
	return mldsa.Verify(pk, []byte(signingString), sig, nil)
}

func init() {
	for _, m := range []*signingMethodMLDSA{
		{alg: "ML-DSA-44", params: mldsa.MLDSA44()},
		{alg: "ML-DSA-65", params: mldsa.MLDSA65()},
		{alg: "ML-DSA-87", params: mldsa.MLDSA87()},
	} {
		jwt.RegisterSigningMethod(m.alg, func() jwt.SigningMethod { return m })
	}
}

// akpJWK returns the RFC 9964 §3 JWK of an ML-DSA public key ("kty": "AKP").
// go-jose does not know this key type, so the JSON is built by hand; "alg"
// is mandatory for AKP keys (TB §4.2.3).
func akpJWK(pub *mldsa.PublicKey, alg, kid string) ([]byte, error) {
	return json.Marshal(map[string]string{
		"kty": "AKP",
		"alg": alg,
		"pub": base64.RawURLEncoding.EncodeToString(pub.Bytes()),
		"kid": kid,
	})
}
