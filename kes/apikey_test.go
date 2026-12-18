// Copyright 2023 - MinIO, Inc. All rights reserved.
// Use of this source code is governed by the AGPLv3
// license that can be found in the LICENSE file.

package kes_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strings"
	"testing"
	"time"

	"aead.dev/mtls"
	"github.com/minio/kms-go/kes"
)

func ExampleParseAPIKey() {
	key, err := kes.ParseAPIKey("kes:v1:AGaV6VXHasF0FnaB60WdCOeTZ8eTIDikL4zlN16c8NAs")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(key)
	// Output:
	// kes:v1:AGaV6VXHasF0FnaB60WdCOeTZ8eTIDikL4zlN16c8NAs
}

func ExampleGenerateCertificate() {
	key, err := kes.GenerateAPIKey(nil)
	if err != nil {
		log.Fatal(err)
	}
	certificate, err := kes.GenerateCertificate(key)
	if err != nil {
		log.Fatal(err)
	}

	_ = &tls.Config{
		Certificates: []tls.Certificate{certificate},
	}
	// Output:
}

func ExampleAPIKey_Identity() {
	key, err := kes.ParseAPIKey("kes:v1:AGaV6VXHasF0FnaB60WdCOeTZ8eTIDikL4zlN16c8NAs")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(key.Identity())
	// Output:
	// ea9826089311fe44d7590408ede9150f7c637b6cab0a91ee6fe1aa5d9fb366f6
}

func TestParseAPIKey(t *testing.T) {
	for i, test := range parseAPIKeyTests {
		key, err := kes.ParseAPIKey(test.String)
		if err == nil && test.ShouldFail {
			t.Fatalf("Test %d: parsing APIKey should have failed", i)
		}
		if err != nil && !test.ShouldFail {
			t.Fatalf("Test %d: failed to parse APIKey: %v", i, err)
		}
		if err == nil {
			if s := key.String(); s != test.String {
				t.Fatalf("Test %d: got '%s' - want '%s'", i, s, test.String)
			}
		}
	}
}

func TestAPIKey_Identity(t *testing.T) {
	for i, test := range apiKeyIdentityTests {
		key, err := kes.ParseAPIKey(test.Key)
		if err != nil {
			t.Fatalf("Test %d: failed to parse APIKey: %v", i, err)
		}
		if id := key.Identity().String(); id != test.Identiy {
			t.Fatalf("Test %d: got '%s' - want '%s'", i, id, test.Identiy)
		}
	}
}

var parseAPIKeyTests = []struct {
	String     string
	ShouldFail bool
}{
	{String: "kes:v1:AGaV6VXHasF0FnaB60WdCOeTZ8eTIDikL4zlN16c8NAs"},
	{String: "kes:v1:AM0F5TP43FYEShMzA42f2drFYGnBOiNx7UH4DK0nm08E"},
	{String: "k2:8qE1eLytkYa9RhofTd5H0l8_fXSA8m65p4toJ65ZWnQ"}, // ECDSA P-256

	{String: "v1:AM0F5TP43FYEShMzA42f2drFYGnBOiNx7UH4DK0nm08E", ShouldFail: true},
	{String: "kes:AM0F5TP43FYEShMzA42f2drFYGnBOiNx7UH4DK0nm08E", ShouldFail: true},
	{String: "kes:v1:sbDvZFqUPFFwxRS4EkuoEb2nyyInkdKSUEYHXFHeTouW", ShouldFail: true},

	// Strings with a ':' that are not a legacy key are parsed as
	// mtls.PrivateKey. All of them must fail without a panic.
	{String: "", ShouldFail: true},
	{String: "k1:", ShouldFail: true},
	{String: "k1:ZpXpVcdqwXQWdoHrRZ0I55Nnx5MgOKQvjOU3Xpzw0C", ShouldFail: true},   // truncated
	{String: "k1:ZpXpVcdqwXQWdoHrRZ0I55Nnx5MgOKQvjOU3Xpzw0CwA", ShouldFail: true}, // too long
	{String: "k2:", ShouldFail: true},
	{String: "k2:8qE1eLytkYa9RhofTd5H0l8_fXSA8m65p4toJ65Z", ShouldFail: true},        // wrong length
	{String: "k2:8qE1eLytkYa9RhofTd5H0l8_fXSA8m65p4toJ65ZWnQAAAA", ShouldFail: true}, // wrong length
	{String: "k3:", ShouldFail: true},
	{String: "k5:ZpXpVcdqwXQWdoHrRZ0I55Nnx5MgOKQvjOU3Xpzw0Cw", ShouldFail: true}, // unknown type
	{String: "kes:v2:AGaV6VXHasF0FnaB60WdCOeTZ8eTIDikL4zlN16c8NAs", ShouldFail: true},
	{String: "kes:v1:k1:ZpXpVcdqwXQWdoHrRZ0I55Nnx5MgOKQvjOU3Xpzw0Cw", ShouldFail: true},
}

var apiKeyIdentityTests = []struct {
	Key     string
	Identiy string
}{
	{Key: "kes:v1:ACQpoGqx3rHHjT938Hfu5hVVQJHZWSqVI2Xp1KlYxFVw", Identiy: "0426fa9a04bc2756b92fbe8a97e1a1e07b53ecf04ed33da22c33e5c9faeb8cbb"},
	{Key: "kes:v1:AMxvd2uV1l5dDSRwuKZxSjuM5BDemlr+685+JAHA1TuJ", Identiy: "ab785e3b95d80d72cc9c27cb9fde886a0bf9068a69d40e3bd08a54e68c3f2bf7"},
}

// An Ed25519 key in the legacy format and in the mtls format is the
// same key. Both can be parsed, but the APIKey only produces the
// legacy format.
func TestParseAPIKey_mtls(t *testing.T) {
	const (
		Legacy = "kes:v1:AGaV6VXHasF0FnaB60WdCOeTZ8eTIDikL4zlN16c8NAs"
		K1     = "k1:ZpXpVcdqwXQWdoHrRZ0I55Nnx5MgOKQvjOU3Xpzw0Cw"
		Bare   = "AGaV6VXHasF0FnaB60WdCOeTZ8eTIDikL4zlN16c8NAs" // legacy without header
	)
	for _, s := range []string{Legacy, K1, Bare} {
		key, err := kes.ParseAPIKey(s)
		if err != nil {
			t.Fatalf("failed to parse '%s': %v", s, err)
		}
		if got := key.String(); got != Legacy {
			t.Fatalf("parsed '%s': got '%s' - want '%s'", s, got, Legacy)
		}
		if got := key.PrivateKey.String(); got != K1 {
			t.Fatalf("parsed '%s': got mtls key '%s' - want '%s'", s, got, K1)
		}
	}
}

// Only Ed25519 keys use the legacy format. All other keys use the
// mtls format and must survive a string / JSON round trip.
func TestAPIKey_Format(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed25519Key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		Key    crypto.PrivateKey
		Prefix string
	}{
		{Key: ed25519Key, Prefix: "kes:v1:"},
		{Key: ecdsaKey, Prefix: "k2:"},
	} {
		priv, err := mtls.NewPrivateKey(test.Key)
		if err != nil {
			t.Fatal(err)
		}
		key := kes.APIKey{PrivateKey: *priv}
		if s := key.String(); !strings.HasPrefix(s, test.Prefix) {
			t.Fatalf("%T: got '%s' - want prefix '%s'", test.Key, s, test.Prefix)
		}

		b, err := json.Marshal(&key)
		if err != nil {
			t.Fatalf("%T: %v", test.Key, err)
		}
		var parsed kes.APIKey
		if err = json.Unmarshal(b, &parsed); err != nil {
			t.Fatalf("%T: failed to parse '%s': %v", test.Key, b, err)
		}
		if parsed.String() != key.String() || parsed.Identity() != key.Identity() {
			t.Fatalf("%T: round trip failed: got '%s' - want '%s'", test.Key, parsed, key)
		}
		spki, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			t.Fatalf("%T: %v", test.Key, err)
		}
		h := sha256.Sum256(spki)
		if id := key.Identity(); id != kes.Identity(hex.EncodeToString(h[:])) {
			t.Fatalf("%T: got identity '%s' - want '%x'", test.Key, id, h)
		}
	}

	key, err := kes.GenerateAPIKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := key.String(); !strings.HasPrefix(s, "kes:v1:") {
		t.Fatalf("generated key '%s' does not use the legacy format", s)
	}
}

// The zero value is not a valid APIKey. It must not panic when it is
// printed, encoded or used to create a certificate - for example, when
// a configuration does not set the key.
func TestAPIKey_ZeroValue(t *testing.T) {
	var key kes.APIKey

	if id := key.Identity(); id != kes.IdentityUnknown {
		t.Fatalf("got identity '%s' - want '%s'", id, kes.IdentityUnknown)
	}
	if s := key.String(); s != "" {
		t.Fatalf("got string '%s' - want empty string", s)
	}
	if b, err := key.MarshalText(); err == nil {
		t.Fatalf("marshaling the zero value should have failed: got '%s'", b)
	}
	if b, err := json.Marshal(struct{ Key kes.APIKey }{}); err == nil {
		t.Fatalf("encoding the zero value should have failed: got '%s'", b)
	}
	if k := key.Private(); k != nil {
		t.Fatalf("got private key %T - want nil", k)
	}
}

func TestGenerateCertificate_Invalid(t *testing.T) {
	for name, key := range map[string]crypto.Signer{
		"nil":                 nil,
		"zero APIKey":         &kes.APIKey{},
		"nil *APIKey":         (*kes.APIKey)(nil),
		"zero mtls.Private":   &mtls.PrivateKey{},
		"nil *mtls.Private":   (*mtls.PrivateKey)(nil),
		"nil *rsa.Private":    (*rsa.PrivateKey)(nil),
		"nil *ecdsa.Private":  (*ecdsa.PrivateKey)(nil),
		"zero APIKey+options": &kes.APIKey{},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic: %v", r)
				}
			}()

			cert, err := kes.GenerateCertificate(key, func(c *x509.Certificate) { c.DNSNames = []string{"kes.example.com"} })
			if err == nil {
				t.Fatalf("GenerateCertificate should have failed: got %d certificates", len(cert.Certificate))
			}
			if _, err = kes.NewClient("https://127.0.0.1:7373", key); err == nil {
				t.Fatal("NewClient should have failed")
			}
		})
	}
}

// GenerateCertificate accepts any crypto.Signer - not only an APIKey.
// The certificate must be a valid, self-signed client certificate for
// the signer's public key.
func TestGenerateCertificate(t *testing.T) {
	_, ed25519Key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	apiKey, err := kes.GenerateAPIKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mtlsKey, err := mtls.NewPrivateKey(ed25519Key)
	if err != nil {
		t.Fatal(err)
	}

	signers := map[string]crypto.Signer{
		"ed25519":      ed25519Key, // a raw private key
		"ecdsa":        ecdsaKey,
		"rsa":          rsaKey,
		"kes.APIKey":   apiKey,
		"mtls.Private": mtlsKey,
	}
	for name, key := range signers {
		t.Run(name, func(t *testing.T) {
			cert, err := kes.GenerateCertificate(key)
			if err != nil {
				t.Fatalf("failed to generate certificate: %v", err)
			}
			checkCertificate(t, key, cert)

			// By default, a certificate is valid for 90 days.
			if d := cert.Leaf.NotAfter.Sub(cert.Leaf.NotBefore); d < 90*24*time.Hour-2*time.Second || d > 90*24*time.Hour+2*time.Second {
				t.Fatalf("got validity %v - want 90 days", d)
			}
		})
	}
}

func TestGenerateCertificate_Options(t *testing.T) {
	apiKey, err := kes.GenerateAPIKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, ed25519Key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	for name, key := range map[string]crypto.Signer{"kes.APIKey": apiKey, "ed25519": ed25519Key} {
		t.Run(name, func(t *testing.T) {
			// Options modify the certificate template in the order
			// they are passed. They may override the defaults.
			cert, err := kes.GenerateCertificate(key,
				func(c *x509.Certificate) { c.DNSNames = []string{"a.example.com"} },
				func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "b.example.com") },
				func(c *x509.Certificate) { c.NotAfter = time.Now().Add(time.Hour) },
			)
			if err != nil {
				t.Fatalf("failed to generate certificate: %v", err)
			}
			checkCertificate(t, key, cert)

			if want := []string{"a.example.com", "b.example.com"}; !slices.Equal(cert.Leaf.DNSNames, want) {
				t.Fatalf("got DNS names %v - want %v", cert.Leaf.DNSNames, want)
			}
			if d := time.Until(cert.Leaf.NotAfter); d < 59*time.Minute || d > time.Hour {
				t.Fatalf("got validity %v - want about 1 hour", d)
			}
		})
	}
}

// checkCertificate checks that cert is a self-signed client certificate
// for key's public key and that the KES identity of the certificate's
// public key is its common name.
func checkCertificate(t *testing.T, key crypto.Signer, cert tls.Certificate) {
	t.Helper()

	if len(cert.Certificate) != 1 || cert.Leaf == nil || !bytes.Equal(cert.Certificate[0], cert.Leaf.Raw) {
		t.Fatalf("invalid certificate: %d certificates, leaf: %v", len(cert.Certificate), cert.Leaf != nil)
	}
	if signer, ok := cert.PrivateKey.(crypto.Signer); !ok {
		t.Fatalf("got private key %T - want a crypto.Signer", cert.PrivateKey)
	} else if pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(key.Public()) {
		t.Fatal("the certificate's private key does not match the signer's public key")
	}
	if pub, ok := cert.Leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(key.Public()) {
		t.Fatal("the certificate's public key does not match the signer's public key")
	}
	if err := cert.Leaf.CheckSignature(cert.Leaf.SignatureAlgorithm, cert.Leaf.RawTBSCertificate, cert.Leaf.Signature); err != nil {
		t.Fatalf("certificate is not self-signed: %v", err)
	}
	if want := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}; !slices.Equal(cert.Leaf.ExtKeyUsage, want) {
		t.Fatalf("got extended key usage %v - want %v", cert.Leaf.ExtKeyUsage, want)
	}
	if cert.Leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("got key usage %v - want %v", cert.Leaf.KeyUsage, x509.KeyUsageDigitalSignature)
	}

	h := sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo)
	if cn := cert.Leaf.Subject.CommonName; cn != hex.EncodeToString(h[:]) {
		t.Fatalf("got common name '%s' - want '%x'", cn, h)
	}
	if apiKey, ok := key.(*kes.APIKey); ok && apiKey.Identity() != kes.Identity(cert.Leaf.Subject.CommonName) {
		t.Fatalf("got identity '%s' - want common name '%s'", apiKey.Identity(), cert.Leaf.Subject.CommonName)
	}
}
