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

// Package webhook judges manifests at admission. It rejects those that violate rules
// in Enforce mode, and it keeps the webhook configuration and the certificate up to
// date.
//
// It has to be impossible to lock a cluster with it: see "How it can't lock the
// cluster" in the README before changing what is blocked.
package webhook

import (
	"context"
	"errors"
	"flag"
	"net/http"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	policyv1alpha1 "github.com/vfarcic/dot-policy/api/v1alpha1"
	"github.com/vfarcic/dot-policy/internal/judge"
)

var crdVersion = apiextensionsv1.SchemeGroupVersion

const (
	// checkInterval is how often the configuration and the certificate are checked
	// without a reason.
	checkInterval = time.Minute
	// certificateInterval is how often a replica looks for a new certificate.
	certificateInterval = 30 * time.Second
	// signalInterval limits how often a rule's status says that something was admitted
	// unjudged. Audit follows a minute after it, so it has to be shorter than that.
	signalInterval = 30 * time.Second
	signalTimeout  = 10 * time.Second
)

// Config is what users can set.
type Config struct {
	// ConfigurationName is the ValidatingWebhookConfiguration to update. Without it
	// there is no webhook.
	ConfigurationName string
	ServiceName       string
	// SecretName is the Secret in dot-policy's namespace for the certificate. Audit keeps
	// its state there too, so other entries have to stay.
	SecretName string
	// CertDir has a certificate that somebody else renews, such as cert-manager.
	// SecretName isn't used then.
	CertDir string

	// The share of the judges that one user gets.
	UserConcurrency int
	UserRate        float64
	UserBurst       int
}

// Register adds the flags, except for CertDir.
func (c *Config) Register(flags *flag.FlagSet) {
	flags.StringVar(&c.ConfigurationName, "webhook-configuration", "",
		"name of the ValidatingWebhookConfiguration to keep up to date; without it nothing is enforced at admission")
	flags.StringVar(&c.ServiceName, "webhook-service", "dot-policy-webhook", "Service of the webhook, in the manager's namespace")
	flags.StringVar(&c.SecretName, "webhook-secret", "dot-policy-webhook-certificate",
		"existing Secret in the manager's namespace for the webhook's certificate, unless -webhook-cert-path is set, "+
			"and for audit's key and count of judgments")
	flags.IntVar(&c.UserConcurrency, "admission-concurrency-per-user", 4,
		"manifests of one user, or of the service accounts of one namespace, that are judged at the same time; others wait")
	flags.Float64Var(&c.UserRate, "admission-rate-per-user", 2,
		"judgments per second for one user, or for the service accounts of one namespace, once the burst is used up")
	flags.IntVar(&c.UserBurst, "admission-burst-per-user", 500,
		"judgments that one user, or the service accounts of one namespace, can cause at once")
}

// Validate checks the values.
func (c *Config) Validate() error {
	switch {
	case c.ServiceName == "" || c.SecretName == "" && c.CertDir == "":
		return errors.New("-webhook-service and -webhook-secret must not be empty")
	case c.UserConcurrency < 1:
		return errors.New("-admission-concurrency-per-user must be at least 1")
	case !(c.UserRate > 0): // also true for NaN
		return errors.New("-admission-rate-per-user must be above 0")
	case c.UserBurst < 1:
		return errors.New("-admission-burst-per-user must be at least 1")
	}
	return nil
}

// Options are what the webhook needs.
type Options struct {
	Config
	// Namespace is dot-policy's own.
	Namespace string
	// ExcludedNamespaces may contain wildcards. dot-policy's own is always excluded.
	ExcludedNamespaces []string
	// Client must not have a cache: it would need access to all Secrets.
	Client    client.Client
	Discovery discovery.DiscoveryInterface
	// Engine is nil if there are no judges. NoEngine then says why.
	Engine   *judge.Engine
	NoEngine string
	// Certificate is the one the webhook server uses. It is nil with CertDir.
	Certificate *Certificate

	// For tests, where the API server can't reach a Service.
	url                 string
	extraHosts          []string
	certificateInterval time.Duration
	now                 func() time.Time
}

// SetupWithManager serves the webhook on every replica and lets the leader keep the
// configuration up to date. It returns a check that fails until requests can be
// answered.
func SetupWithManager(mgr ctrl.Manager, o Options) (ready func(*http.Request) error, err error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	if o.Namespace == "" {
		return nil, errors.New("the webhook needs to know the namespace the manager runs in: set -namespace")
	}
	if o.now == nil {
		o.now = time.Now
	}
	if !slices.Contains(o.ExcludedNamespaces, o.Namespace) {
		o.ExcludedNamespaces = append(slices.Clone(o.ExcludedNamespaces), o.Namespace)
	}
	logger := mgr.GetLogger().WithName("webhook")
	signals := &signals{client: o.Client, last: map[string]time.Time{}, now: time.Now}
	h := &admissionHandler{
		reader: mgr.GetClient(), engine: o.Engine, noEngine: o.NoEngine,
		kinds:              &kindCache{discovery: o.Discovery, log: logger},
		limits:             newLimiter(o.UserConcurrency, o.UserRate, o.UserBurst),
		excludedNamespaces: o.ExcludedNamespaces, ownNamespace: o.Namespace,
		large: semaphore.NewWeighted(maxLarge), unjudged: signals.send, now: o.now, log: logger,
	}
	mgr.GetWebhookServer().Register(rulesPath, h)
	mgr.GetWebhookServer().Register(blockingPath, h)
	if c := o.Certificate; c != nil {
		c.client, c.secret = o.Client, client.ObjectKey{Namespace: o.Namespace, Name: o.SecretName}
		c.configuration, c.now, c.log = o.ConfigurationName, o.now, logger
		if c.interval = o.certificateInterval; c.interval == 0 {
			c.interval = certificateInterval
		}
		if err := mgr.Add(c); err != nil {
			return nil, err
		}
	}
	r := &reconciler{Options: o, reader: mgr.GetClient(), discovery: o.Discovery, now: o.now}
	if err := r.setup(mgr); err != nil {
		return nil, err
	}

	started := mgr.GetWebhookServer().StartedChecker()
	return func(request *http.Request) error {
		// The first list waits until the cache has everything.
		ctx, cancel := context.WithTimeout(request.Context(), time.Second)
		defer cancel()
		for _, list := range []client.ObjectList{&policyv1alpha1.RuleList{}, &policyv1alpha1.ExemptionList{}} {
			if err := mgr.GetClient().List(ctx, list, client.Limit(1)); err != nil {
				return err
			}
		}
		return started(request) // also needs a certificate
	}, nil
}

func (r *reconciler) setup(mgr ctrl.Manager) error {
	type queue = workqueue.TypedRateLimitingInterface[reconcile.Request]
	request := []reconcile.Request{{Name: "webhook"}}
	enqueue := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request { return request })
	definition := &metav1.PartialObjectMetadata{}
	definition.SetGroupVersionKind(crdVersion.WithKind("CustomResourceDefinition"))
	return ctrl.NewControllerManagedBy(mgr).
		Named("webhook").
		Watches(&policyv1alpha1.Rule{}, enqueue, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		WatchesMetadata(definition, enqueue, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// Without rules and CRDs there is no event.
		WatchesRawSource(source.Func(func(_ context.Context, q queue) error {
			q.Add(request[0])
			return nil
		})).
		WithOptions(controller.Options{MaxConcurrentReconciles: 1, RateLimiter: workqueue.NewTypedItemExponentialFailureRateLimiter[reconcile.Request](
			time.Second, checkInterval)}).
		Complete(reconcile.Func(func(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
			return reconcile.Result{RequeueAfter: checkInterval}, r.reconcile(ctx)
		}))
}

// signals tells audit, which may run in another replica, that something was admitted
// unjudged. The rules' status is the only place that all replicas can write.
type signals struct {
	client client.Client
	now    func() time.Time

	mu   sync.Mutex
	last map[string]time.Time // by rule
}

// send returns at once.
func (s *signals) send(rules []*policyv1alpha1.Rule) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rule := range rules {
		if now.Sub(s.last[rule.Name]) < signalInterval {
			continue
		}
		s.last[rule.Name] = now
		go s.write(rule.DeepCopy(), now)
	}
}

func (s *signals) write(rule *policyv1alpha1.Rule, now time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), signalTimeout)
	defer cancel()
	updated := rule.DeepCopy()
	updated.Status.LastAdmittedUnjudged = new(metav1.NewTime(now))
	if err := client.IgnoreNotFound(s.client.Status().Patch(ctx, updated, client.MergeFrom(rule))); err != nil {
		ctrl.Log.WithName("webhook").Error(err, "Could not ask for an audit of what was admitted unjudged", "rule", rule.Name)
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.last, rule.Name)
	}
}
