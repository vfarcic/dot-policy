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

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/vfarcic/dot-policy/internal/audit"
	"github.com/vfarcic/dot-policy/internal/crd"
	"github.com/vfarcic/dot-policy/internal/judge"
	"github.com/vfarcic/dot-policy/internal/judgeflags"
	"github.com/vfarcic/dot-policy/internal/match"
	"github.com/vfarcic/dot-policy/internal/metrics"
	"github.com/vfarcic/dot-policy/internal/webhook"
)

const (
	namespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

	// Limits on audit's requests to the API server, which have no limit by default. Every
	// judgment takes one, so the rate of judgments is added.
	auditQPS   = 20
	auditBurst = 40
	// auditAPITimeout keeps an API server that doesn't answer from stopping audit.
	auditAPITimeout = 2 * time.Minute

	// maxConcurrent is far above what one user or audit may do at the same time, so that
	// judges that don't answer some don't keep others waiting.
	maxConcurrent = 64

	// webhookAPITimeout limits the webhook's own requests to the API server, which
	// admission requests may be waiting for.
	webhookAPITimeout = 5 * time.Second
	// pageSize is for lists of the cache. An object can take megabytes in memory.
	pageSize = 20

	// schemaTimeout limits reading a CRD, which can have megabytes.
	schemaTimeout = 10 * time.Second
)

// policyOptions configure the judges and audit.
type policyOptions struct {
	judges             judgeflags.Config
	audit              audit.Config
	webhook            webhook.Config
	namespace          string
	excludedNamespaces string
	redactPaths        string
}

func (o *policyOptions) register(flags *flag.FlagSet) {
	o.judges.RegisterJudges(flags)
	o.audit.Register(flags)
	o.webhook.Register(flags)
	flags.StringVar(&o.namespace, "namespace", ownNamespace(),
		"namespace the manager runs in, for the webhook, the Secret in which audit keeps its state and the lease "+
			"of the leader election")
	flags.StringVar(&o.excludedNamespaces, "excluded-namespaces",
		strings.Join(match.DefaultExcludedNamespaces(ownNamespace()), ","),
		"comma-separated namespaces that no rule covers, with * for any characters. It replaces the default list, "+
			"which has the system namespaces and the one the manager runs in")
	flags.StringVar(&o.redactPaths, "redact-paths", "",
		"comma-separated paths of fields that are never sent to the judges, in addition to what looks like a secret, "+
			`such as spec.userData or metadata.annotations["example.com/note"]`)
}

// ownNamespace is empty outside a cluster.
func ownNamespace() string {
	data, err := os.ReadFile(namespaceFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// namespacePattern is the one of spec.match.namespaces.exclude.
var namespacePattern = regexp.MustCompile(`^[a-z0-9*]([-a-z0-9*]*[a-z0-9*])?$`)

func parseNamespaces(list string) ([]string, error) {
	namespaces := splitList(list)
	for _, namespace := range namespaces {
		if !namespacePattern.MatchString(namespace) {
			return nil, fmt.Errorf("-excluded-namespaces: %q isn't a namespace or a pattern", namespace)
		}
	}
	return namespaces, nil
}

func splitList(list string) []string {
	var items []string
	for item := range strings.SplitSeq(list, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

// cacheOptions are for the manager's cache, which keeps every Rule, every Exemption and the
// metadata of every CRD.
func cacheOptions() cache.Options {
	return cache.Options{
		DefaultTransform: trimMetadata,
		NewInformer: func(source toolscache.ListerWatcher, object runtime.Object, resync time.Duration,
			indexers toolscache.Indexers) toolscache.SharedIndexInformer {
			original := toolscache.ToListerWatcherWithContext(source)
			return toolscache.NewSharedIndexInformer(&toolscache.ListWatch{
				ListWithContextFunc: listInPages(original), WatchFuncWithContext: original.WatchWithContext,
			}, object, resync, indexers)
		},
	}
}

// listInPages reads a list in pages and trims each one before the next. An API server that
// streams lists (WatchList, the default in Kubernetes 1.32 and from 1.34) sends one object at a
// time instead. client-go asks the others for a list, and also those when that fails. It
// would hold everything in memory before it trims anything.
func listInPages(source toolscache.ListerWithContext) toolscache.ListWithContextFunc {
	return func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
		// With a version, API servers can answer from their cache and ignore the limit.
		options.ResourceVersion, options.ResourceVersionMatch = "", ""
		options.Limit, options.Continue = pageSize, ""
		var all []runtime.Object
		for {
			list, err := source.ListWithContext(ctx, options)
			if err != nil {
				return nil, err // also when it took too long for one consistent list: client-go starts again
			}
			if err := meta.EachListItem(list, func(object runtime.Object) error {
				_, err := trimMetadata(object)
				all = append(all, object)
				return err
			}); err != nil {
				return nil, err
			}
			page, err := meta.ListAccessor(list)
			if err != nil {
				return nil, err
			}
			if options.Continue = page.GetContinue(); options.Continue == "" {
				return list, meta.SetList(list, all) // every page has the version of the first
			}
		}
	}
}

// trimMetadata removes what nothing here reads from an object before it is cached. Whoever
// writes Exemptions in one namespace could otherwise fill the memory with it: the CRD
// limits what is in the spec, but not this. Nothing may therefore update an object that
// comes from the cache; patches of the status don't touch the metadata.
func trimMetadata(object any) (any, error) {
	o, ok := object.(metav1.Object)
	// An object can come here again while others read it, so it isn't written without need.
	if !ok || len(o.GetAnnotations())+len(o.GetLabels())+len(o.GetManagedFields())+len(o.GetFinalizers())+
		len(o.GetOwnerReferences()) == 0 {
		return object, nil
	}
	o.SetAnnotations(nil)
	o.SetLabels(nil)
	o.SetManagedFields(nil)
	o.SetFinalizers(nil)
	o.SetOwnerReferences(nil)
	return object, nil
}

// setupPolicies sets up audit and, if it is configured, the webhook. certificate is what
// the webhook server uses, or nil if it reads files.
func setupPolicies(mgr ctrl.Manager, o policyOptions, certificate *webhook.Certificate) error {
	namespaces, err := parseNamespaces(o.excludedNamespaces)
	if err != nil {
		return err
	}
	// Rules never cover dot-policy's own namespace, whatever the list says. Otherwise
	// they could keep it from being repaired.
	if o.namespace != "" && !slices.Contains(namespaces, o.namespace) {
		namespaces = append(namespaces, o.namespace)
	}
	o.audit.ExcludedNamespaces = namespaces

	config := rest.CopyConfig(mgr.GetConfig())
	config.QPS, config.Burst, config.Timeout = auditQPS+float32(o.audit.Rate), auditBurst, auditAPITimeout
	// Not the manager's client: it would keep every object it reads in memory.
	direct, err := client.New(config, client.Options{Scheme: mgr.GetScheme(), Mapper: mgr.GetRESTMapper()})
	if err != nil {
		return err
	}
	discoverer, err := discovery.NewDiscoveryClientForConfig(config)
	if err != nil {
		return err
	}
	unlimited := rest.CopyConfig(mgr.GetConfig())
	unlimited.QPS, unlimited.Timeout = -1, schemaTimeout
	schemas, err := client.New(unlimited, client.Options{Scheme: mgr.GetScheme(), Mapper: mgr.GetRESTMapper()})
	if err != nil {
		return err
	}
	engine, missing, err := newEngine(o, crd.NewCluster(schemas, mgr.GetRESTMapper()))
	if err != nil {
		return err
	}
	state := audit.NewState(direct, client.ObjectKey{Namespace: o.namespace, Name: o.webhook.SecretName})
	if !state.Lasting() {
		setupLog.Info("WARNING: the namespace of the manager isn't known, so every restart judges everything again " +
			"and resets the daily limit. Set -namespace to change that")
	}
	auditor, err := audit.New(audit.Options{
		Config: o.audit, Client: direct, API: config, Rules: mgr.GetClient(), Discovery: discoverer, State: state,
		Engine: engine, NoEngine: missing,
	})
	if err != nil {
		return err
	}
	if err := auditor.SetupWithManager(mgr); err != nil {
		return err
	}
	return setupWebhook(mgr, o, engine, missing, certificate)
}

func setupWebhook(mgr ctrl.Manager, o policyOptions, engine *judge.Engine, missing string,
	certificate *webhook.Certificate) error {
	// Its own limits: audit must not slow it down.
	config := rest.CopyConfig(mgr.GetConfig())
	config.Timeout = webhookAPITimeout
	direct, err := client.New(config, client.Options{Scheme: mgr.GetScheme(), Mapper: mgr.GetRESTMapper()})
	if err != nil {
		return err
	}
	if o.webhook.ConfigurationName == "" {
		setupLog.Info("There is no webhook, so rules in Enforce mode reject nothing. " +
			"Set -webhook-configuration to change that")
		return webhook.SetupWithoutWebhook(mgr, direct)
	}
	discoverer, err := discovery.NewDiscoveryClientForConfig(config)
	if err != nil {
		return err
	}
	ready, err := webhook.SetupWithManager(mgr, webhook.Options{
		Config: o.webhook, Namespace: o.namespace, ExcludedNamespaces: o.audit.ExcludedNamespaces,
		Client: direct, Discovery: discoverer, Engine: engine, NoEngine: missing, Certificate: certificate,
	})
	if err != nil {
		return err
	}
	return mgr.AddReadyzCheck("webhook", ready)
}

// newEngine returns no engine, and says what is missing, if an API key isn't set.
// Other mistakes are errors.
func newEngine(o policyOptions, schemas judge.SchemaSource) (engine *judge.Engine, missing string, err error) {
	judges, err := o.judges.Judges()
	if errors.Is(err, judge.ErrNoKey) {
		setupLog.Info("WARNING: nothing can be judged until the API key is set", "reason", err.Error())
		return nil, err.Error(), nil
	}
	if err != nil {
		return nil, "", err
	}
	config := judges.Config()
	config.Schemas, config.RedactPaths, config.MaxConcurrent = schemas, splitList(o.redactPaths), maxConcurrent
	config.Logger, config.Hooks = ctrl.Log.WithName("judge"), metrics.Hooks()
	if engine, err = judge.New(config); err != nil {
		return nil, "", err
	}
	if config.WithoutLLM {
		setupLog.Info("Judging without an LLM: every score below the threshold is a violation",
			"threshold", engine.Threshold())
	}
	for _, component := range engine.Unencrypted() {
		setupLog.Info("WARNING: manifests are sent unencrypted, because the URL of this judge uses http", "judge", component)
	}
	return engine, "", nil
}
