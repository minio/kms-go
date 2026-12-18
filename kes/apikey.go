// Copyright 2023 - MinIO, Inc. All rights reserved.
// Use of this source code is governed by the AGPLv3
// license that can be found in the LICENSE file.

package kes

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"time"

	"aead.dev/mtls"
)

// APIKey is a private key that can be used to authenticate to a
// KES server via mTLS. Its public key identifies the API key.
//
// An APIKey wraps an [mtls.PrivateKey] and represents Ed25519 keys
// in the format KES has always used:
//
//	kes:v1:AGaV6VXHasF0FnaB60WdCOeTZ8eTIDikL4zlN16c8NAs
//
// Any other type of key uses the textual representation of an
// mtls.PrivateKey - for example "k2:..." for ECDSA keys. When
// parsing, an APIKey accepts both formats. An Ed25519 key in the
// legacy format and in the "k1:..." format of an mtls.PrivateKey
// is the same key and has the same Identity.
//
// The zero value is not a valid APIKey. Use [ParseAPIKey] or
// [GenerateAPIKey], or wrap an existing [mtls.PrivateKey]:
//
//	key := kes.APIKey{PrivateKey: *mtlsKey}
//
// [GenerateCertificate] and [NewClient] return an error for the zero
// value. Its Identity is [IdentityUnknown], its String method returns
// the empty string and its MarshalText method returns an error. Calling
// Public or Sign on it panics.
//
// An APIKey is a secret. Its String and MarshalText methods return the
// private key in plaintext, so anything that encodes or prints an APIKey
// - for example [encoding/json], [encoding/xml] or the fmt package -
// writes the private key. Do not put an APIKey into a value that gets
// logged or sent to a third party.
type APIKey struct {
	mtls.PrivateKey
}

// GenerateAPIKey generates a new Ed25519 API key. If rand
// is nil, crypto/rand.Reader is used.
func GenerateAPIKey(rand io.Reader) (*APIKey, error) {
	_, priv, err := ed25519.GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	key, err := mtls.NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return &APIKey{PrivateKey: *key}, nil
}

// ParseAPIKey parses s as APIKey and returns the value it represents.
// It accepts the legacy KES format - "kes:v1:..." - and the textual
// representation of an [mtls.PrivateKey].
func ParseAPIKey(s string) (*APIKey, error) {
	var key APIKey
	if err := key.UnmarshalText([]byte(s)); err != nil {
		return nil, err
	}
	return &key, nil
}

// Identity returns the Identity of the API key's public key.
//
// The identity is the hex-encoded SHA-256 hash of the raw DER-encoded
// public key as present in a corresponding X.509 certificate - for any
// type of key.
//
// In contrast to the embedded [mtls.PrivateKey], it returns a KES
// [Identity] and not an [mtls.Identity]. An APIKey is therefore not
// an [mtls.Signer], but its embedded PrivateKey is.
func (k APIKey) Identity() Identity {
	id := k.PrivateKey.Identity()
	if id.IsZero() {
		return IdentityUnknown
	}

	// An mtls.Identity is the SHA-256 hash of the public key, just like
	// a KES Identity. Only the textual representation is different.
	b, _ := id.MarshalBinary() // never fails: "h1:" followed by the hash
	return Identity(hex.EncodeToString(b[len("h1:"):]))
}

// String returns the API key's textual representation. It contains
// the private key in plaintext. It returns the empty string for the
// zero value and if the key's type is not supported.
func (k APIKey) String() string {
	b, err := k.MarshalText()
	if err != nil {
		return ""
	}
	return string(b)
}

// MarshalText returns the API key's textual representation:
// the legacy KES format for Ed25519 keys and the format of an
// [mtls.PrivateKey] for any other key. It contains the private
// key in plaintext. It returns an error for the zero value.
func (k APIKey) MarshalText() ([]byte, error) {
	switch priv := k.Private().(type) {
	case nil:
		return nil, errZeroAPIKey
	case ed25519.PrivateKey:
		var b [len(legacyAPIKeyHeader) + 44]byte
		text := append(b[:0], legacyAPIKeyHeader...)
		text = base64.StdEncoding.AppendEncode(text, append([]byte{legacyEd25519Type}, priv.Seed()...))
		return text, nil
	}
	return k.PrivateKey.MarshalText()
}

// UnmarshalText parses text as APIKey. See [ParseAPIKey]
// for the accepted formats.
func (k *APIKey) UnmarshalText(text []byte) error {
	// The legacy format has a header, but KES also accepted legacy keys
	// without it. Such a key is plain base64 and never contains a ':'.
	// A mtls.PrivateKey always has a "k<N>:" prefix.
	if !bytes.HasPrefix(text, []byte(legacyAPIKeyHeader)) && bytes.IndexByte(text, ':') >= 0 {
		var key mtls.PrivateKey
		if err := key.UnmarshalText(text); err != nil {
			return err
		}
		k.PrivateKey = key
		return nil
	}

	text = bytes.TrimPrefix(text, []byte(legacyAPIKeyHeader))
	b, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil {
		return err
	}
	if len(b) != 1+ed25519.SeedSize {
		return errors.New("kes: invalid API key: invalid length")
	}
	if b[0] != legacyEd25519Type {
		return errors.New("kes: invalid API key: unsupported type")
	}
	key, err := mtls.NewPrivateKey(ed25519.NewKeyFromSeed(b[1:]))
	if err != nil {
		return err
	}
	k.PrivateKey = *key
	return nil
}

const (
	legacyAPIKeyHeader = "kes:v1:"
	legacyEd25519Type  = 0
)

var (
	errNoPrivateKey = errors.New("kes: no private key")
	errZeroAPIKey   = errors.New("kes: invalid API key: zero value")
)

// checkSigner returns an error if key is nil, a nil *rsa.PrivateKey or
// *ecdsa.PrivateKey, or the zero value of an APIKey or mtls.PrivateKey.
// Using such a key would panic.
func checkSigner(key crypto.Signer) error {
	switch k := key.(type) {
	case nil:
		return errNoPrivateKey
	case *rsa.PrivateKey:
		if k == nil {
			return errNoPrivateKey
		}
	case *ecdsa.PrivateKey:
		if k == nil {
			return errNoPrivateKey
		}
	case *mldsa.PrivateKey:
		if k == nil {
			return errNoPrivateKey
		}
	case *APIKey:
		if k == nil || k.Private() == nil {
			return errZeroAPIKey
		}
	case *mtls.PrivateKey:
		if k == nil || k.Private() == nil {
			return errZeroAPIKey
		}
	}
	return nil
}

// CertificateOption is a function modifying the passed *x509.Certificate.
type CertificateOption func(*x509.Certificate)

// GenerateCertificate generates a new self-signed tls.Certificate
// from the signer's public key and uses the signer to sign it.
// The certificate can be customized by specifying one or multiple
// CertificateOptions.
//
// By default, the returned certificate is valid for 90 days.
//
// It returns an error if key is nil, a nil [rsa.PrivateKey] or
// [ecdsa.PrivateKey] pointer, or the zero value of an [APIKey]
// or [mtls.PrivateKey].
func GenerateCertificate(key crypto.Signer, options ...CertificateOption) (tls.Certificate, error) {
	if err := checkSigner(key); err != nil {
		return tls.Certificate{}, err
	}
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	publicKey, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return tls.Certificate{}, err
	}
	identity := sha256.Sum256(publicKey)

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: hex.EncodeToString(identity[:]),
		},
		NotBefore: time.Now().UTC(),
		NotAfter:  time.Now().UTC().Add(90 * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
		},
		BasicConstraintsValid: true,
	}
	for _, option := range options {
		option(&template)
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}
