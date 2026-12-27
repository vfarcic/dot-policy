/*
Copyright The dot-policy Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package webhook

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/go-logr/logr"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/vfarcic/dot-policy/internal/metrics"
)

// dot-policy makes a certificate that signs itself and keeps it in a Secret. The API
// server trusts the certificates in the webhook configuration. A new certificate is
// added there next to the old one, and replicas serve it only after they have seen it
// there. No request finds a certificate that the API server doesn't trust.

const (
	certificateLifetime = 90 * 24 * time.Hour
	// maxTrusted limits the certificates in the webhook configuration.
	maxTrusted = 3

	commonName      = "dot-policy webhook"
	certificateType = "CERTIFICATE"
	keyType         = "PRIVATE KEY"
)

// newCertificate returns a certificate and its key as PEM.
func newCertificate(hosts []string, now time.Time, lifetime time.Duration) (certificate, key []byte, err error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-time.Hour), // clocks differ
		NotAfter:     now.Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// It signs itself and nothing else.
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
	}
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, host)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: certificateType, Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: keyType, Bytes: keyDER}), nil
}

// parsePair reads the certificate in a Secret.
func parsePair(secret *corev1.Secret) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
	if err != nil {
		return nil, errors.New("the Secret has no valid certificate") // the reason could quote it
	}
	return &pair, nil
}

// needsRenewal reports whether a third of the certificate's lifetime or less is left,
// or it isn't valid for the host.
func needsRenewal(certificate *x509.Certificate, host string, now time.Time) bool {
	left, lifetime := certificate.NotAfter.Sub(now), certificate.NotAfter.Sub(certificate.NotBefore)
	return left <= lifetime/3 || now.Before(certificate.NotBefore) || certificate.VerifyHostname(host) != nil
}

// parseBundle returns the certificates in PEM text and ignores everything else.
func parseBundle(bundle []byte) []*x509.Certificate {
	var certificates []*x509.Certificate
	for {
		var block *pem.Block
		if block, bundle = pem.Decode(bundle); block == nil {
			return certificates
		}
		if certificate, err := x509.ParseCertificate(block.Bytes); err == nil && block.Type == certificateType {
			certificates = append(certificates, certificate)
		}
	}
}

// trustedBundle returns the certificates the API server has to trust: the current one,
// and what replicas may still serve.
func trustedBundle(current *x509.Certificate, webhooks []admissionregistrationv1.ValidatingWebhook, now time.Time) []byte {
	var others []*x509.Certificate
	for _, w := range webhooks {
		for _, c := range parseBundle(w.ClientConfig.CABundle) {
			known := func(other *x509.Certificate) bool { return other.Equal(c) }
			if c.Subject.CommonName == commonName && now.Before(c.NotAfter) && !c.Equal(current) && !slices.ContainsFunc(others, known) {
				others = append(others, c)
			}
		}
	}
	slices.SortStableFunc(others, func(a, b *x509.Certificate) int { return b.NotBefore.Compare(a.NotBefore) })
	var bundle bytes.Buffer
	for _, c := range append([]*x509.Certificate{current}, others[:min(len(others), maxTrusted-1)]...) {
		_ = pem.Encode(&bundle, &pem.Block{Type: certificateType, Bytes: c.Raw}) // a Buffer has no errors
	}
	return bundle.Bytes()
}

// ensureCertificate returns the current certificate and makes a new one if necessary.
// If several replicas try, the first one wins and the others get a conflict.
func ensureCertificate(ctx context.Context, c client.Client, key client.ObjectKey, host string, extraHosts []string,
	now time.Time) (*x509.Certificate, bool, error) {
	secret := &corev1.Secret{}
	if err := c.Get(ctx, key, secret); err != nil {
		return nil, false, fmt.Errorf("reading the Secret for the certificate: %w", err)
	}
	if pair, err := parsePair(secret); err == nil && !needsRenewal(pair.Leaf, host, now) {
		return pair.Leaf, false, nil
	}
	certificate, private, err := newCertificate(append([]string{host}, extraHosts...), now, certificateLifetime)
	if err != nil {
		return nil, false, err
	}
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey] = certificate, private
	if err := c.Update(ctx, secret); err != nil {
		return nil, false, fmt.Errorf("storing a new certificate: %w", err)
	}
	pair, err := parsePair(secret)
	if err != nil {
		return nil, false, err
	}
	return pair.Leaf, true, nil
}

// Certificate is what the webhook serves. Every replica reads it from the Secret, so
// that a new one is used without a restart.
type Certificate struct {
	client        client.Client
	secret        client.ObjectKey
	configuration string
	interval      time.Duration
	now           func() time.Time
	log           logr.Logger

	mu      sync.RWMutex
	current *tls.Certificate
	// seen is a new certificate that the API server was told to trust when the Secret
	// was last read. It may take the API servers a moment to notice.
	seen *tls.Certificate
}

// GetCertificate is for tls.Config.
func (c *Certificate) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.current == nil {
		return nil, errors.New("there is no certificate yet")
	}
	return c.current, nil
}

// NeedLeaderElection is false: every replica serves the webhook.
func (c *Certificate) NeedLeaderElection() bool { return false }

// firstInterval is the pause while there is no certificate.
const firstInterval = time.Second

// Start reads the certificate until ctx ends.
func (c *Certificate) Start(ctx context.Context) error {
	for {
		pause := c.interval
		if err := c.refresh(ctx); err != nil && ctx.Err() == nil {
			c.log.Info("Could not read the webhook's certificate", "error", err.Error())
		}
		if _, err := c.GetCertificate(nil); err != nil {
			pause = min(pause, firstInterval)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pause):
		}
	}
}

func (c *Certificate) refresh(ctx context.Context) error {
	secret := &corev1.Secret{}
	if err := c.client.Get(ctx, c.secret, secret); err != nil {
		return err
	}
	next, err := parsePair(secret)
	if err != nil {
		return err
	}
	c.mu.RLock()
	current, seen := c.current, c.seen
	c.mu.RUnlock()
	if current != nil && next.Leaf.Equal(current.Leaf) {
		return nil
	}
	if current != nil && c.now().Before(current.Leaf.NotAfter) {
		trusted, err := c.isTrusted(ctx, next.Leaf)
		if err != nil || !trusted {
			return err
		}
		if seen == nil || !seen.Leaf.Equal(next.Leaf) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.seen = next
			return nil
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current, c.seen = next, nil
	metrics.CertificateExpiry(next.Leaf.NotAfter)
	c.log.Info("Serving a new certificate", "expires", next.Leaf.NotAfter)
	return nil
}

// isTrusted reports whether every entry of the webhook configuration has the
// certificate.
func (c *Certificate) isTrusted(ctx context.Context, certificate *x509.Certificate) (bool, error) {
	configuration := &admissionregistrationv1.ValidatingWebhookConfiguration{}
	if err := c.client.Get(ctx, client.ObjectKey{Name: c.configuration}, configuration); err != nil {
		return false, err
	}
	for _, w := range configuration.Webhooks {
		if !slices.ContainsFunc(parseBundle(w.ClientConfig.CABundle), certificate.Equal) {
			return false, nil
		}
	}
	return true, nil
}
