package tektontasks

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/os-santiago/ai-sdlc/runtime/k8s/internal/building"
	"github.com/os-santiago/ai-sdlc/runtime/k8s/internal/buildworkload"
)

// The chart's delivery Deployment admission policy
// (deploy/helm/ai-sdlc-k8s-runtime/files/delivery-deployment-validations.yaml,
// rendered into templates/delivery.yaml): an UPDATE of a production
// Deployment by the delivery controller may change only containers' images,
// and only to a manifest module of the pinned registry, pinned by digest.
// The file is generated from the field lists below (-update-delivery-policy)
// and evaluated here with CEL as the API server applies it.

var updateDeliveryPolicy = flag.Bool("update-delivery-policy", false, "rewrite the delivery Deployment admission validations")

const deliveryPolicyFile = "../../deploy/helm/ai-sdlc-k8s-runtime/files/delivery-deployment-validations.yaml"

// maxDeliveryContainers bounds the containers compared by index (CEL has no
// range; nested loops over unbounded lists exceed the cost budget).
const maxDeliveryContainers = 4

var (
	deploymentSpecFields = []string{"replicas", "selector", "strategy", "minReadySeconds", "revisionHistoryLimit", "progressDeadlineSeconds", "paused"}
	metadataFields       = []string{"labels", "annotations", "finalizers", "ownerReferences"}
	// podSpecFields are compared exactly, like every other field the delivery
	// controller may not change: setting, changing or removing one is refused,
	// and an unchanged value (set by whoever owns the Deployment) is admitted.
	// Fields the oldest supported API server's PodSpec schema does not declare
	// are compared through dyn(), like the retired fields: a typed selector
	// for them is a CEL type-checking warning there (#1400).
	podSpecFields = []string{"activeDeadlineSeconds", "affinity", "automountServiceAccountToken", "dnsConfig", "dnsPolicy", "enableServiceLinks",
		"ephemeralContainers", "evictionResponders", "hostAliases", "hostIPC", "hostNetwork", "hostPID", "hostUsers", "hostname", "hostnameOverride",
		"imagePullSecrets", "initContainers", "nodeName", "nodeSelector", "os", "overhead", "preemptionPolicy", "priority", "priorityClassName",
		"readinessGates", "resourceClaims", "resources", "restartPolicy", "runtimeClassName", "schedulerName", "schedulingGates", "schedulingGroup",
		"securityContext", "serviceAccount", "serviceAccountName", "setHostnameAsFQDN", "shareProcessNamespace", "subdomain",
		"terminationGracePeriodSeconds", "tolerations", "topologySpreadConstraints", "volumes"}
	// retiredPodSpecFields left k8s.io/api but are still served by supported
	// API servers, which evaluate the policy: workloadRef (alpha, feature gate
	// GenericWorkload) is a 1.35 PodSpec field that 1.36 replaced with
	// schedulingGroup. The policy keeps comparing it so a 1.35 cluster with the
	// gate enabled cannot have it changed by the delivery controller (#1382).
	retiredPodSpecFields = []string{"workloadRef"}
	// podSpecFieldsKube134 are the JSON tags of corev1.PodSpec in k8s.io/api
	// v0.34 (Kubernetes 1.34, the oldest supported API server), including
	// containers. A typed selector for any other PodSpec field is a
	// type-checking warning on that server, so the generated policy reaches
	// those fields through dyn().
	podSpecFieldsKube134 = []string{"activeDeadlineSeconds", "affinity", "automountServiceAccountToken", "containers", "dnsConfig", "dnsPolicy",
		"enableServiceLinks", "ephemeralContainers", "hostAliases", "hostIPC", "hostNetwork", "hostPID", "hostUsers", "hostname", "hostnameOverride",
		"imagePullSecrets", "initContainers", "nodeName", "nodeSelector", "os", "overhead", "preemptionPolicy", "priority", "priorityClassName",
		"readinessGates", "resourceClaims", "resources", "restartPolicy", "runtimeClassName", "schedulerName", "schedulingGates", "securityContext",
		"serviceAccount", "serviceAccountName", "setHostnameAsFQDN", "shareProcessNamespace", "subdomain", "terminationGracePeriodSeconds",
		"tolerations", "topologySpreadConstraints", "volumes"}
	containerFields = []string{"args", "command", "env", "envFrom", "imagePullPolicy", "lifecycle", "livenessProbe", "name", "ports",
		"readinessProbe", "resizePolicy", "resources", "restartPolicy", "restartPolicyRules", "securityContext", "startupProbe", "stdin", "stdinOnce",
		"terminationMessagePath", "terminationMessagePolicy", "tty", "volumeDevices", "volumeMounts", "workingDir"}
)

// same is the presence-safe equality of one field of object and oldObject.
func same(path string) string {
	return fmt.Sprintf("(has(object.%[1]s) == has(oldObject.%[1]s)) && (!has(object.%[1]s) || object.%[1]s == oldObject.%[1]s)", path)
}

// sameDyn is same() for a PodSpec field absent from the oldest supported API
// server's schema: only a dynamic select type-checks there without warnings.
func sameDyn(field string) string {
	object := "dyn(object.spec.template.spec)." + field
	old := "dyn(oldObject.spec.template.spec)." + field
	return fmt.Sprintf("(has(%[1]s) == has(%[2]s)) && (!has(%[1]s) || %[1]s == %[2]s)", object, old)
}

// podSpecComparisons emits a typed same() for fields the oldest supported API
// server declares and a dyn() one for every newer or retired field.
func podSpecComparisons() string {
	parts := make([]string, 0, len(podSpecFields)+len(retiredPodSpecFields))
	for _, field := range podSpecFields {
		if slices.Contains(podSpecFieldsKube134, field) {
			parts = append(parts, same("spec.template.spec."+field))
		} else {
			parts = append(parts, sameDyn(field))
		}
	}
	for _, field := range retiredPodSpecFields {
		parts = append(parts, sameDyn(field))
	}
	return strings.Join(parts, " &&\n  ")
}

func all(paths []string, prefix string) string {
	parts := make([]string, len(paths))
	for i, p := range paths {
		parts[i] = same(prefix + p)
	}
	return strings.Join(parts, " &&\n  ")
}

type validation struct {
	Expression string `yaml:"expression"`
	Message    string `yaml:"message"`
}

func deliveryValidations() []validation {
	out := []validation{
		{all(metadataFields, "metadata."), "the delivery controller changes no Deployment metadata"},
		{all(deploymentSpecFields, "spec."), "the delivery controller changes only container images"},
		{same("spec.template.metadata"), "the delivery controller changes only container images"},
		{podSpecComparisons(), "the delivery controller changes only container images"},
		{fmt.Sprintf("size(object.spec.template.spec.containers) == size(oldObject.spec.template.spec.containers) && size(object.spec.template.spec.containers) <= %d", maxDeliveryContainers),
			"the delivery controller neither adds nor removes containers"},
	}
	for i := 0; i < maxDeliveryContainers; i++ {
		guard := fmt.Sprintf("size(object.spec.template.spec.containers) <= %d || (", i)
		prefix := fmt.Sprintf("spec.template.spec.containers[%d].", i)
		image := fmt.Sprintf("object.spec.template.spec.containers[%[1]d].image == oldObject.spec.template.spec.containers[%[1]d].image ||\n"+
			"  (object.metadata.name in __DEPLOYMENT_MODULES__ &&\n"+
			"   object.spec.template.spec.containers[%[1]d].image.startsWith(__REGISTRY_PREFIX__ + __DEPLOYMENT_MODULES__[object.metadata.name] + '@sha256:') &&\n"+
			"   object.spec.template.spec.containers[%[1]d].image.matches(r'^[^@]+@sha256:[0-9a-f]{64}$'))", i)
		out = append(out, validation{guard + "\n  " + all(containerFields, prefix) + " &&\n  (" + image + "))",
			"the delivery controller changes a container's image only, to its Deployment's own module in the pinned registry, by digest"})
	}
	return out
}

func renderDeliveryValidations() string {
	raw, err := yaml.Marshal(deliveryValidations())
	if err != nil {
		panic(err)
	}
	return "# Generated by internal/tektontasks/delivery_deployment_cel_test.go\n# (go test ./internal/tektontasks -run DeliveryDeployment -update-delivery-policy).\n# __REGISTRY_PREFIX__ (a CEL string) and __DEPLOYMENT_MODULES__ (a CEL map from\n# Deployment name to module) are filled in by templates/delivery.yaml.\n" + string(raw)
}

func deliveryPolicy(t *testing.T) policySpec {
	t.Helper()
	if *updateDeliveryPolicy {
		if err := os.WriteFile(deliveryPolicyFile, []byte(renderDeliveryValidations()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(deliveryPolicyFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != renderDeliveryValidations() {
		t.Fatal("the delivery policy file is out of date; run go test ./internal/tektontasks -run DeliveryDeployment -update-delivery-policy")
	}
	text := strings.ReplaceAll(strings.ReplaceAll(string(raw), "__REGISTRY_PREFIX__", "'registry.ai-sdlc-delivery.svc.cluster.local:5000/'"),
		"__DEPLOYMENT_MODULES__", "{'rest-villains': 'rest-villains', 'rest-heroes': 'rest-heroes'}")
	var validations []validation
	if err := yaml.Unmarshal([]byte(text), &validations); err != nil {
		t.Fatal(err)
	}
	var p policySpec
	p.MatchConstraints.ResourceRules = append(p.MatchConstraints.ResourceRules, struct {
		Operations []string `yaml:"operations"`
		Resources  []string `yaml:"resources"`
	}{[]string{"UPDATE"}, []string{"deployments"}})
	for _, v := range validations {
		p.Validations = append(p.Validations, struct {
			Expression string `yaml:"expression"`
		}{v.Expression})
	}
	return p
}

func deliveryDeployment(image string) map[string]any {
	return map[string]any{
		"metadata": map[string]any{"name": "rest-villains", "labels": map[string]any{"app.kubernetes.io/name": "rest-villains"}},
		"spec": map[string]any{"replicas": 1, "selector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "rest-villains"}},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"app.kubernetes.io/name": "rest-villains"}},
				"spec": map[string]any{"nodeSelector": map[string]any{"node-role.kubernetes.io/control-plane": ""},
					"containers": []any{map[string]any{"name": "rest-villains", "image": image, "ports": []any{map[string]any{"containerPort": 8084}}}}}}}}
}

func TestDeliveryDeploymentPolicyAdmitsOnlyAnImageChange(t *testing.T) {
	p := deliveryPolicy(t)
	registry := "registry.ai-sdlc-delivery.svc.cluster.local:5000"
	oldImage := registry + "/rest-villains@sha256:" + strings.Repeat("1", 64)
	newImage := registry + "/rest-villains@sha256:" + strings.Repeat("2", 64)
	update := func(change func(o map[string]any)) string {
		old := plain(t, deliveryDeployment(oldImage))
		next := plain(t, deliveryDeployment(newImage))
		if change != nil {
			change(next)
		}
		return verdict(t, p, admission{operation: "UPDATE", resource: "deployments", object: next, oldObject: old})
	}
	if got := update(nil); got != "admit" {
		t.Fatal("the image change is refused", got)
	}
	spec := func(o map[string]any) map[string]any { return o["spec"].(map[string]any) }
	pod := func(o map[string]any) map[string]any {
		return spec(o)["template"].(map[string]any)["spec"].(map[string]any)
	}
	container := func(o map[string]any) map[string]any { return pod(o)["containers"].([]any)[0].(map[string]any) }
	for name, change := range map[string]func(map[string]any){
		"tag": func(o map[string]any) { container(o)["image"] = registry + "/rest-villains:latest" },
		"other registry": func(o map[string]any) {
			container(o)["image"] = "evil.example/rest-villains@sha256:" + strings.Repeat("2", 64)
		},
		"other module": func(o map[string]any) { container(o)["image"] = registry + "/other@sha256:" + strings.Repeat("2", 64) },
		"sibling module": func(o map[string]any) {
			container(o)["image"] = registry + "/rest-heroes@sha256:" + strings.Repeat("2", 64)
		},
		"short digest": func(o map[string]any) {
			container(o)["image"] = registry + "/rest-villains@sha256:" + strings.Repeat("2", 63)
		},
		"suffix":         func(o map[string]any) { container(o)["image"] = newImage + "x" },
		"renamed object": func(o map[string]any) { o["metadata"].(map[string]any)["name"] = "unmanaged" },
		"lookalike": func(o map[string]any) {
			container(o)["image"] = registry + ".evil/rest-villains@sha256:" + strings.Repeat("2", 64)
		},
		"command":  func(o map[string]any) { container(o)["command"] = []any{"sh", "-c", "id"} },
		"env":      func(o map[string]any) { container(o)["env"] = []any{map[string]any{"name": "X", "value": "1"}} },
		"security": func(o map[string]any) { container(o)["securityContext"] = map[string]any{"privileged": true} },
		"port":     func(o map[string]any) { container(o)["ports"] = []any{} },
		"renamed":  func(o map[string]any) { container(o)["name"] = "other" },
		"extra container": func(o map[string]any) {
			pod(o)["containers"] = append(pod(o)["containers"].([]any), map[string]any{"name": "x", "image": newImage})
		},
		"volume": func(o map[string]any) {
			pod(o)["volumes"] = []any{map[string]any{"name": "host", "hostPath": map[string]any{"path": "/"}}}
		},
		"host network": func(o map[string]any) { pod(o)["hostNetwork"] = true },
		"hostname":     func(o map[string]any) { pod(o)["hostnameOverride"] = "delivery-override" },
		"workload":     func(o map[string]any) { pod(o)["workloadRef"] = map[string]any{"name": "x"} },
		// Kubernetes 1.37 PodSpec fields (#1382): a PodGroup changes how the
		// Pod is scheduled and preempted, and eviction responders who handles
		// its eviction; neither is the delivery controller's to set.
		"scheduling group": func(o map[string]any) {
			pod(o)["schedulingGroup"] = map[string]any{"podGroupName": "x"}
		},
		"eviction responders": func(o map[string]any) {
			pod(o)["evictionResponders"] = []any{map[string]any{"name": "example.com/responder", "priority": 200}}
		},
		"empty eviction responders": func(o map[string]any) { pod(o)["evictionResponders"] = []any{} },
		"restart rules": func(o map[string]any) {
			container(o)["restartPolicyRules"] = []any{map[string]any{"action": "Restart", "exitCodes": map[string]any{"operator": "In", "values": []any{43}}}}
		},
		"service account": func(o map[string]any) { pod(o)["serviceAccountName"] = "admin" },
		"node selector":   func(o map[string]any) { delete(pod(o), "nodeSelector") },
		"init container": func(o map[string]any) {
			pod(o)["initContainers"] = []any{map[string]any{"name": "i", "image": newImage}}
		},
		"replicas":        func(o map[string]any) { spec(o)["replicas"] = 5 },
		"template labels": func(o map[string]any) { spec(o)["template"].(map[string]any)["metadata"] = map[string]any{} },
		"labels":          func(o map[string]any) { o["metadata"].(map[string]any)["labels"] = map[string]any{"x": "y"} },
		"annotations":     func(o map[string]any) { o["metadata"].(map[string]any)["annotations"] = map[string]any{"x": "y"} },
	} {
		if got := update(change); got != "deny" {
			t.Error("admitted", name, got)
		}
	}
	// The rollback to the previous digest is an image change too.
	old := plain(t, deliveryDeployment(newImage))
	back := plain(t, deliveryDeployment(oldImage))
	if got := verdict(t, p, admission{operation: "UPDATE", resource: "deployments", object: back, oldObject: old}); got != "admit" {
		t.Fatal("the rollback is refused", got)
	}
	// A second container keeps its own image unchanged.
	two := func(first string) map[string]any {
		o := plain(t, deliveryDeployment(first))
		pod(o)["containers"] = append(pod(o)["containers"].([]any), map[string]any{"name": "sidecar", "image": "busybox"})
		return o
	}
	if got := verdict(t, p, admission{operation: "UPDATE", resource: "deployments", object: two(newImage), oldObject: two(oldImage)}); got != "admit" {
		t.Fatal("a two-container image change is refused", got)
	}
	changedSidecar := two(newImage)
	pod(changedSidecar)["containers"].([]any)[1].(map[string]any)["image"] = "evil"
	if got := verdict(t, p, admission{operation: "UPDATE", resource: "deployments", object: changedSidecar, oldObject: two(oldImage)}); got != "deny" {
		t.Fatal("a sidecar image change is admitted", got)
	}
}

// The Kubernetes 1.37 PodSpec fields, and the retired workloadRef, are
// compared with the stored Deployment, not only refused when added: a
// Deployment whose owner set one keeps receiving image deliveries, and the
// delivery controller can neither change nor remove it (#1382).
func TestDeliveryPolicyComparesNewAndRetiredPodSpecFields(t *testing.T) {
	p := deliveryPolicy(t)
	registry := "registry.ai-sdlc-delivery.svc.cluster.local:5000"
	oldImage := registry + "/rest-villains@sha256:" + strings.Repeat("1", 64)
	newImage := registry + "/rest-villains@sha256:" + strings.Repeat("2", 64)
	pod := func(o map[string]any) map[string]any {
		return o["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	}
	for field, values := range map[string][2]any{
		"schedulingGroup":    {map[string]any{"podGroupName": "a"}, map[string]any{"podGroupName": "b"}},
		"evictionResponders": {[]any{map[string]any{"name": "example.com/a", "priority": 200}}, []any{map[string]any{"name": "example.com/b", "priority": 200}}},
		"workloadRef":        {map[string]any{"name": "a"}, map[string]any{"name": "b"}},
	} {
		update := func(next func(map[string]any)) string {
			old := plain(t, deliveryDeployment(oldImage))
			pod(old)[field] = values[0]
			object := plain(t, deliveryDeployment(newImage))
			pod(object)[field] = values[0]
			next(object)
			return verdict(t, p, admission{operation: "UPDATE", resource: "deployments", object: plain(t, object), oldObject: plain(t, old)})
		}
		if got := update(func(map[string]any) {}); got != "admit" {
			t.Errorf("%s: an image change of a Deployment that keeps it is refused: %s", field, got)
		}
		if got := update(func(o map[string]any) { pod(o)[field] = values[1] }); got != "deny" {
			t.Errorf("%s: a changed value is admitted: %s", field, got)
		}
		if got := update(func(o map[string]any) { delete(pod(o), field) }); got != "deny" {
			t.Errorf("%s: a removed value is admitted: %s", field, got)
		}
	}
}

// jsonTags returns the sorted JSON field names of an API type, minus exempt.
func jsonTags(v any, exempt ...string) []string {
	var out []string
	ty := reflect.TypeOf(v)
	for i := 0; i < ty.NumField(); i++ {
		name := strings.Split(ty.Field(i).Tag.Get("json"), ",")[0]
		if name != "" && name != "-" && !slices.Contains(exempt, name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// The compared field lists are exactly the API types' fields, minus the
// fields the policy treats on purpose: containers (compared by index), a
// container's image (the one field it may change) and the pod template
// (compared as its metadata and pod spec). A k8s.io/api bump that adds a
// field, or a dropped entry, fails here.
func TestDeliveryPolicyComparesEveryAPIField(t *testing.T) {
	sorted := func(v []string) []string { v = slices.Clone(v); sort.Strings(v); return v }
	if got, want := sorted(podSpecFields), jsonTags(corev1.PodSpec{}, "containers"); !slices.Equal(got, want) {
		t.Fatalf("pod spec fields\n got %v\nwant %v", got, want)
	}
	// A retired field is absent from the API type; if it returns, it moves
	// back to podSpecFields.
	for _, retired := range retiredPodSpecFields {
		if slices.Contains(jsonTags(corev1.PodSpec{}), retired) || slices.Contains(podSpecFields, retired) {
			t.Fatalf("retired pod spec field %s is in the API type or the compared list", retired)
		}
	}
	if got, want := sorted(containerFields), jsonTags(corev1.Container{}, "image"); !slices.Equal(got, want) {
		t.Fatalf("container fields\n got %v\nwant %v", got, want)
	}
	if got, want := sorted(deploymentSpecFields), jsonTags(appsv1.DeploymentSpec{}, "template"); !slices.Equal(got, want) {
		t.Fatalf("deployment spec fields\n got %v\nwant %v", got, want)
	}
}

// A typed object/oldObject selector for a PodSpec field absent from the API
// server's schema is a CEL type-checking warning on that server, which the
// kind gate refuses (#1400). Every generated admission policy is checked
// against the JSON tags of the oldest supported type (podSpecFieldsKube134
// above, k8s.io/api v0.34) and of the compiled one: a field missing from
// either must be reached through dyn(), as the build Pod policy already did
// for workloadRef (#1382). This replaces the fixed three-field string guard
// that only covered the known offenders.
func TestGeneratedAdmissionPoliciesSelectOnlyServedPodSpecFields(t *testing.T) {
	current := jsonTags(corev1.PodSpec{})
	policyExpressions := func(raw []byte) []string {
		var policy struct {
			Spec struct {
				Variables []struct {
					Expression string `json:"expression"`
				} `json:"variables"`
				MatchConditions []struct {
					Expression string `json:"expression"`
				} `json:"matchConditions"`
				Validations []struct {
					Expression string `json:"expression"`
				} `json:"validations"`
				Mutations []struct {
					JSONPatch struct {
						Expression string `json:"expression"`
					} `json:"jsonPatch"`
				} `json:"mutations"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &policy); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, v := range policy.Spec.Variables {
			out = append(out, v.Expression)
		}
		for _, c := range policy.Spec.MatchConditions {
			out = append(out, c.Expression)
		}
		for _, v := range policy.Spec.Validations {
			out = append(out, v.Expression)
		}
		for _, m := range policy.Spec.Mutations {
			out = append(out, m.JSONPatch.Expression)
		}
		return out
	}
	id := "11111111-1111-1111-1111-111111111111"
	slot := building.Slot{ClusterUID: id, NamespaceUID: id, PVCUID: id, PVUID: id, NodeUID: id, NodeBootID: id,
		StorageIdentitySHA256: strings.Repeat("a", 64), Namespace: "ai-sdlc-builds", PVC: "slot-1", Node: "node-1",
		CapacityBytes: 4 << 30, InodeLimit: 32768}
	config := buildworkload.AdmissionConfiguration{Version: "ai-sdlc.build-admission-input/v1", ClusterUID: id, NamespaceUID: id,
		PublisherImage: "quay.io/os-santiago/ai-sdlc@sha256:" + strings.Repeat("a", 64),
		DeniedTargets:  []buildworkload.DeniedTarget{{Host: "10.0.0.1", Port: 443}, {Host: "10.0.0.2", Port: 443}}}
	buildPolicy, _, err := buildworkload.AdmissionForInstallation(config, []building.Slot{slot})
	if err != nil {
		t.Fatal(err)
	}
	buildMutation, _ := buildworkload.BoundsMutation()
	var delivery []string
	for _, v := range deliveryValidations() {
		delivery = append(delivery, v.Expression)
	}
	// The PodSpec path inside each policy's admitted object: the build
	// policies admit Pods, the delivery policy admits Deployments.
	for name, p := range map[string]struct {
		podSpecPath string
		expressions []string
	}{
		"build Pod validating policy": {"spec", policyExpressions(buildPolicy)},
		"build Pod mutating policy":   {"spec", policyExpressions(buildMutation)},
		"delivery Deployment policy":  {`spec\.template\.spec`, delivery},
	} {
		selector := regexp.MustCompile(`(?:^|[^\w.])(?:object|oldObject)\.` + p.podSpecPath + `\.([A-Za-z][A-Za-z0-9]*)`)
		found := 0
		for _, expression := range p.expressions {
			for _, match := range selector.FindAllStringSubmatch(expression, -1) {
				found++
				if field := match[1]; !slices.Contains(podSpecFieldsKube134, field) || !slices.Contains(current, field) {
					t.Errorf("%s: %s selects a PodSpec field absent from a supported schema; read it through dyn()", name, match[0])
				}
			}
		}
		if found == 0 {
			t.Errorf("%s: no typed PodSpec selectors found", name)
		}
	}
}
