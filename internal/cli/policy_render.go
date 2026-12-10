package cli

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/policy/cilium"
	"github.com/brig-sh/brig/internal/wrap"
	"sigs.k8s.io/yaml"
)

// renderCiliumPolicy prints the CiliumNetworkPolicy for the egress section of
// one policy file.
//
// The file is read from the path given, not looked up by name, so a policy
// that is not installed can be rendered. The object name defaults to the
// policy's metadata.name.
func renderCiliumPolicy(args []string) error {
	var o cilium.Options
	fs := flag.NewFlagSet("render-cilium", flag.ContinueOnError)
	fs.StringVar(&o.Name, "name", "", "")
	fs.StringVar(&o.Namespace, "namespace", "", "")
	fs.BoolVar(&o.PodIdentity, "pod-identity", false, "")
	fs.BoolVar(&o.Cluster, "cluster", false, "")
	fs.StringVar(&o.BrokerCIDR, "broker-address", "", "")
	fs.Func("dns-search", "", func(v string) error {
		o.DNSSearch = append(o.DNSSearch, v)
		return nil
	})
	fs.Func("cluster-cidr", "", func(v string) error {
		o.ClusterCIDRs = append(o.ClusterCIDRs, v)
		return nil
	})
	sel := map[string]string{}
	seen := map[string]string{} // bare key -> the --selector value that set it
	var selErr error
	fs.Func("selector", "", func(v string) error {
		k, val, ok := strings.Cut(v, "=")
		if !ok || k == "" {
			selErr = usagef("selector %q is not key=value", v)
			return selErr
		}
		// A label key holds one value, so a second --selector for it
		// would silently replace the first. Cilium reads app, k8s:app and
		// any:app as the same label, so they are one key here.
		bare := strings.TrimPrefix(strings.TrimPrefix(k, "k8s:"), "any:")
		if old, dup := seen[bare]; dup {
			selErr = usagef("selector key %q is given twice, as %s and %s", bare, old, v)
			return selErr
		}
		seen[bare] = v
		sel[k] = val
		return nil
	})
	words, err := parseWords("render-cilium", "--name, --namespace, --selector, --pod-identity, --cluster, --broker-address, --dns-search and --cluster-cidr", fs, args)
	if err != nil {
		if selErr != nil {
			return selErr
		}
		return err
	}
	switch {
	case len(words) == 0:
		return errors.New("policy render-cilium needs a file, for example `brig policy render-cilium policy.yaml`")
	case len(words) > 1:
		return fmt.Errorf("policy render-cilium takes one file, not %q", words[1])
	}
	if len(sel) > 0 {
		o.PodSelector = sel
	}
	if err := o.Check(); err != nil {
		return usagef("%v", err)
	}
	p, err := readPolicyFile(words[0])
	if err != nil {
		return err
	}
	// A run and `brig policy check` refuse a passthrough route that the
	// egress can reach, since the guest would send its own key straight to
	// the upstream. The rendered object would let it through, so it is
	// refused here with the same words.
	if err := policy.RefusePassthroughEgress([]policy.Policy{p}); err != nil {
		return err
	}
	// --cluster opens every pod and node to the pod, so a passthrough
	// upstream inside the cluster would be reached past the broker too.
	if o.Cluster {
		hosts, err := policy.PassthroughHosts(p)
		if err != nil {
			return err
		}
		for _, name := range slices.Sorted(maps.Keys(hosts)) {
			if h := hosts[name]; inCluster(h, o.DNSSearch) {
				return fmt.Errorf("route %s of policy %s is passthrough, and its upstream %s is inside the cluster, which --cluster opens to the pod, so the guest could reach it past the broker with its own key; render without --cluster, or drop passthrough from the route", name, p.Metadata.Name, h)
			}
		}
	}
	np, err := cilium.Render(&p, o)
	if err != nil {
		return err
	}
	out, err := yaml.Marshal(np)
	if err != nil {
		return err
	}
	if _, err := os.Stdout.Write(out); err != nil {
		return err
	}
	// Cilium joins the allow rules of every policy that selects a pod, so
	// another policy that allows the host lets it through.
	for _, w := range np.Warnings() {
		wrap.Stderr.Say(w)
	}
	for _, h := range np.DroppedDenyHosts() {
		wrap.Stderr.Say(fmt.Sprintf("deny host %q is left out: the object denies it only by not allowing it, so it stays denied only while no other CiliumNetworkPolicy for these pods allows it, and while it shares no address with an allow host. Brig's deny wins over an allow on a shared address, as on a CDN; Cilium's does not", h))
	}
	return nil
}

// inCluster reports whether host may name a place inside the cluster: an
// address, a name under the cluster domain or a search domain, or a short
// name the pod's resolver completes into the cluster.
func inCluster(host string, search []string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	// The pod's resolver completes a short name with its search domains:
	// a single label to a Service of the pod's namespace, and a name that
	// ends in .svc or .svc.cluster to a Service of the named one.
	if !strings.Contains(h, ".") || strings.HasSuffix(h, ".svc") || strings.HasSuffix(h, ".svc.cluster") {
		return true
	}
	for _, d := range append([]string{cilium.ClusterDomain}, search...) {
		d = strings.TrimSuffix(strings.ToLower(d), ".")
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}
