// SPDX-FileCopyrightText: SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package dikioperator

import (
	"context"
	_ "embed"
	"fmt"
	"time"

	v1beta1constants "github.com/gardener/gardener/pkg/apis/core/v1beta1/constants"
	gardenerkubernetes "github.com/gardener/gardener/pkg/client/kubernetes"
	monitoringutils "github.com/gardener/gardener/pkg/component/observability/monitoring/utils"
	gutil "github.com/gardener/gardener/pkg/utils/gardener"
	"github.com/gardener/gardener/pkg/utils/managedresources"
	monitoringv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/gardener/gardener-extension-diki/pkg/constants"
)

var (
	//go:embed crds/diki.gardener.cloud_compliancescans.yaml
	crdComplianceScans []byte
	//go:embed crds/diki.gardener.cloud_reportoutputs.yaml
	crdReportOutputs []byte
	//go:embed crds/diki.gardener.cloud_scheduledcompliancescans.yaml
	crdScheduledComplianceScans []byte
)

// New creates a new dikioperator component.
func New(c client.Client, values Values) *Component {
	return &Component{
		client: c,
		values: values,
	}
}

// Component deploys and manages the diki-operator on the seed and shoot.
type Component struct {
	client client.Client
	values Values
}

// Deploy creates or updates the diki-operator seed and shoot resources.
func (c *Component) Deploy(ctx context.Context) error {
	seedResources, err := c.seedResources()
	if err != nil {
		return fmt.Errorf("failed to build seed resources: %w", err)
	}

	if err := managedresources.CreateForSeed(ctx, c.client, c.values.Namespace, constants.ManagedResourceNameSeed, false, seedResources); err != nil {
		return fmt.Errorf("failed to create seed ManagedResource: %w", err)
	}

	shootResources, err := c.shootResources()
	if err != nil {
		return fmt.Errorf("failed to build shoot resources: %w", err)
	}

	if err := managedresources.CreateForShoot(ctx, c.client, c.values.Namespace, constants.ManagedResourceNameShoot, constants.Origin, false, shootResources); err != nil {
		return fmt.Errorf("failed to create shoot ManagedResource: %w", err)
	}

	return nil
}

// Destroy removes the diki-operator seed and shoot resources.
func (c *Component) Destroy(ctx context.Context) error {
	if err := managedresources.DeleteForSeed(ctx, c.client, c.values.Namespace, constants.ManagedResourceNameSeed); err != nil {
		return err
	}
	return managedresources.DeleteForShoot(ctx, c.client, c.values.Namespace, constants.ManagedResourceNameShoot)
}

// Wait waits until both ManagedResources are healthy.
func (c *Component) Wait(ctx context.Context) error {
	timeoutCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	if err := managedresources.WaitUntilHealthy(timeoutCtx, c.client, c.values.Namespace, constants.ManagedResourceNameSeed); err != nil {
		return fmt.Errorf("waiting for seed ManagedResource to be healthy: %w", err)
	}

	return managedresources.WaitUntilHealthy(timeoutCtx, c.client, c.values.Namespace, constants.ManagedResourceNameShoot)
}

// WaitCleanup waits until both ManagedResources are deleted.
func (c *Component) WaitCleanup(ctx context.Context) error {
	timeoutCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	if err := managedresources.WaitUntilDeleted(timeoutCtx, c.client, c.values.Namespace, constants.ManagedResourceNameSeed); err != nil {
		return err
	}

	return managedresources.WaitUntilDeleted(timeoutCtx, c.client, c.values.Namespace, constants.ManagedResourceNameShoot)
}

// SetKeepObjects sets the keepObjects field on both ManagedResources.
func (c *Component) SetKeepObjects(ctx context.Context, keepObjects bool) error {
	if err := managedresources.SetKeepObjects(ctx, c.client, c.values.Namespace, constants.ManagedResourceNameSeed, keepObjects); err != nil {
		return err
	}
	return managedresources.SetKeepObjects(ctx, c.client, c.values.Namespace, constants.ManagedResourceNameShoot, keepObjects)
}

func (c *Component) seedResources() (map[string][]byte, error) {
	registry := managedresources.NewRegistry(gardenerkubernetes.SeedScheme, gardenerkubernetes.SeedCodec, gardenerkubernetes.SeedSerializer)

	deployment := c.deployment()
	if err := gutil.InjectGenericKubeconfig(deployment, c.values.GenericTokenKubeconfigSecretName, c.values.OperatorShootAccessSecretName); err != nil {
		return nil, fmt.Errorf("failed to inject generic kubeconfig: %w", err)
	}

	service := c.service()
	if err := gutil.InjectNetworkPolicyAnnotationsForScrapeTargets(service, networkingv1.NetworkPolicyPort{
		Port:     ptr.To(intstr.FromInt32(portMetrics)),
		Protocol: ptr.To(corev1.ProtocolTCP),
	}); err != nil {
		return nil, fmt.Errorf("failed to inject network policy annotations: %w", err)
	}
	if err := gutil.InjectNetworkPolicyAnnotationsForWebhookTargets(service, networkingv1.NetworkPolicyPort{
		Port:     ptr.To(intstr.FromInt32(portWebhook)),
		Protocol: ptr.To(corev1.ProtocolTCP),
	}); err != nil {
		return nil, fmt.Errorf("failed to inject webhook network policy annotations: %w", err)
	}

	return registry.AddAllAndSerialize(
		c.serviceAccount(),
		c.runServiceAccount(),
		c.configMap(),
		deployment,
		service,
		c.serviceMonitor(),
		c.role(),
		c.roleBinding(),
		c.runRole(),
		c.runRoleBinding(),
	)
}

func (c *Component) shootResources() (map[string][]byte, error) {
	registry := managedresources.NewRegistry(gardenerkubernetes.ShootScheme, gardenerkubernetes.ShootCodec, gardenerkubernetes.ShootSerializer)

	resources, err := registry.AddAllAndSerialize(
		c.operatorClusterRole(),
		c.operatorClusterRoleBinding(),
		c.scannerClusterRole(),
		c.scannerClusterRoleBinding(),
		c.exporterClusterRole(),
		c.exporterClusterRoleBinding(),
		c.roleLeaderElection(),
		c.roleBindingLeaderElection(),
		c.validatingWebhookConfiguration(),
		c.mutatingWebhookConfiguration(),
	)
	if err != nil {
		return nil, err
	}

	resources["crd-compliancescans.yaml"] = crdComplianceScans
	resources["crd-reportoutputs.yaml"] = crdReportOutputs
	resources["crd-scheduledcompliancescans.yaml"] = crdScheduledComplianceScans

	return resources, nil
}

// --- Seed resources ---

func (c *Component) serviceAccount() *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.DikiOperatorServiceName,
			Namespace: c.values.Namespace,
			Labels:    c.labels(),
		},
		AutomountServiceAccountToken: ptr.To(false),
	}
}

func (c *Component) configMap() *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.DikiOperatorServiceName,
			Namespace: c.values.Namespace,
			Labels:    c.labels(),
		},
		Data: map[string]string{
			configFileName: c.operatorConfig(),
		},
	}
}

func (c *Component) operatorConfig() string {
	return fmt.Sprintf(`apiVersion: config.diki.gardener.cloud/v1alpha1
kind: DikiOperatorConfiguration
log:
  level: info
  format: json
controllers:
  complianceScan:
    syncPeriod: 1h
    dikiRunner:
      waitInterval: 5s
      podCompletionTimeout: 10m
      execTimeout: 30s
      namespace: %[1]s
      targetKubeconfig:
        secretRef:
          name: %[2]s
          key: kubeconfig
        tokenSecretRef:
          name: %[3]s
          key: token
        mountPath: /var/run/secrets/gardener.cloud/shoot/generic-kubeconfig
server:
  healthProbes:
    port: %[4]d
  metrics:
    port: %[5]d
  webhooks:
    port: 10443
    tls:
      serverCertDir: /etc/diki-operator/webhooks/tls
leaderElection:
  leaderElect: true
  resourceName: diki-operator-leader-election
  resourceNamespace: kube-system
  leaseDuration: 15s
  renewDeadline: 10s
  retryPeriod: 2s
  resourceLock: leases
`, c.values.Namespace, c.values.GenericTokenKubeconfigSecretName, c.values.RunnerShootAccessSecretName, portHealth, portMetrics)
}

func (c *Component) service() *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.DikiOperatorServiceName,
			Namespace: c.values.Namespace,
			Labels:    c.labels(),
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: c.labels(),
			Ports: []corev1.ServicePort{
				{
					Name:       "metrics",
					Port:       portMetrics,
					Protocol:   corev1.ProtocolTCP,
					TargetPort: intstr.FromInt32(portMetrics),
				},
				{
					Name:       "webhooks",
					Port:       443,
					Protocol:   corev1.ProtocolTCP,
					TargetPort: intstr.FromInt32(portWebhook),
				},
			},
		},
	}
}

func (c *Component) serviceMonitor() *monitoringv1.ServiceMonitor {
	return &monitoringv1.ServiceMonitor{
		ObjectMeta: monitoringutils.ConfigObjectMeta(constants.DikiOperatorServiceName, c.values.Namespace, "shoot"),
		Spec: monitoringv1.ServiceMonitorSpec{
			Selector: metav1.LabelSelector{MatchLabels: c.labels()},
			Endpoints: []monitoringv1.Endpoint{{
				Port: "metrics",
			}},
		},
	}
}

func (c *Component) deployment() *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.DikiOperatorServiceName,
			Namespace: c.values.Namespace,
			Labels:    c.labels(),
		},
		Spec: appsv1.DeploymentSpec{
			Replicas:             ptr.To[int32](1),
			RevisionHistoryLimit: ptr.To[int32](2),
			Selector:             &metav1.LabelSelector{MatchLabels: c.labels()},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: c.podLabels(),
				},
				Spec: corev1.PodSpec{
					ServiceAccountName: constants.DikiOperatorServiceName,
					SecurityContext: &corev1.PodSecurityContext{
						SeccompProfile: &corev1.SeccompProfile{
							Type: corev1.SeccompProfileTypeRuntimeDefault,
						},
						RunAsNonRoot: ptr.To(true),
						RunAsUser:    ptr.To[int64](65532),
						RunAsGroup:   ptr.To[int64](65532),
						FSGroup:      ptr.To[int64](65532),
					},
					AutomountServiceAccountToken: ptr.To(true),
					Containers: []corev1.Container{{
						Name:            constants.DikiOperatorServiceName,
						Image:           c.values.Image,
						ImagePullPolicy: corev1.PullIfNotPresent,
						Args: []string{
							fmt.Sprintf("--config=%s/%s", configMountPath, configFileName),
							fmt.Sprintf("--kubeconfig=%s/kubeconfig", gutil.VolumeMountPathGenericKubeconfig),
						},
						Ports: []corev1.ContainerPort{
							{
								Name:          "health",
								ContainerPort: portHealth,
								Protocol:      corev1.ProtocolTCP,
							},
							{
								Name:          "metrics",
								ContainerPort: portMetrics,
								Protocol:      corev1.ProtocolTCP,
							},
							{
								Name:          "webhooks",
								ContainerPort: portWebhook,
								Protocol:      corev1.ProtocolTCP,
							},
						},
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: ptr.To(false),
							Capabilities: &corev1.Capabilities{
								Drop: []corev1.Capability{"ALL"},
							},
							ReadOnlyRootFilesystem: ptr.To(true),
						},
						LivenessProbe: &corev1.Probe{
							ProbeHandler: corev1.ProbeHandler{
								HTTPGet: &corev1.HTTPGetAction{
									Path:   "/healthz",
									Port:   intstr.FromInt32(portHealth),
									Scheme: corev1.URISchemeHTTP,
								},
							},
							InitialDelaySeconds: 10,
						},
						ReadinessProbe: &corev1.Probe{
							ProbeHandler: corev1.ProbeHandler{
								HTTPGet: &corev1.HTTPGetAction{
									Path:   "/readyz",
									Port:   intstr.FromInt32(portHealth),
									Scheme: corev1.URISchemeHTTP,
								},
							},
							InitialDelaySeconds: 5,
						},
						VolumeMounts: []corev1.VolumeMount{
							{
								Name:      configVolumeName,
								MountPath: configMountPath,
								ReadOnly:  true,
							},
							{
								Name:      webhookTLSVolumeName,
								MountPath: webhookTLSMountPath,
								ReadOnly:  true,
							},
						},
					}},
					Volumes: []corev1.Volume{
						{
							Name: configVolumeName,
							VolumeSource: corev1.VolumeSource{
								ConfigMap: &corev1.ConfigMapVolumeSource{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: constants.DikiOperatorServiceName,
									},
									DefaultMode: ptr.To[int32](0440),
								},
							},
						},
						{
							Name: webhookTLSVolumeName,
							VolumeSource: corev1.VolumeSource{
								Secret: &corev1.SecretVolumeSource{
									SecretName:  c.values.ServerTLSSecretName,
									DefaultMode: ptr.To[int32](0440),
								},
							},
						},
					},
				},
			},
		},
	}
}

func (c *Component) role() *rbacv1.Role {
	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.DikiOperatorServiceName,
			Namespace: c.values.Namespace,
			Labels:    c.labels(),
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{""},
				Resources: []string{"configmaps"},
				Verbs:     []string{"create"},
			},
			{
				APIGroups: []string{"batch"},
				Resources: []string{"jobs"},
				Verbs:     []string{"get", "list", "watch", "create", "update", "patch", "delete"},
			},
		},
	}
}

func (c *Component) roleBinding() *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.DikiOperatorServiceName,
			Namespace: c.values.Namespace,
			Labels:    c.labels(),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "Role",
			Name:     constants.DikiOperatorServiceName,
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      rbacv1.ServiceAccountKind,
				Name:      constants.DikiOperatorServiceName,
				Namespace: c.values.Namespace,
			},
		},
	}
}

func (c *Component) runServiceAccount() *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "diki-run",
			Namespace: c.values.Namespace,
			Labels:    c.labels(),
		},
		AutomountServiceAccountToken: ptr.To(false),
	}
}

func (c *Component) runRole() *rbacv1.Role {
	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "scanner.diki.gardener.cloud",
			Namespace: c.values.Namespace,
			Labels:    c.labels(),
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{""},
				Resources: []string{"pods"},
				Verbs:     []string{"create", "delete"},
			},
		},
	}
}

func (c *Component) runRoleBinding() *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "diki-scanner",
			Namespace: c.values.Namespace,
			Labels:    c.labels(),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "Role",
			Name:     "scanner.diki.gardener.cloud",
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      rbacv1.ServiceAccountKind,
				Name:      "diki-run",
				Namespace: c.values.Namespace,
			},
		},
	}
}

func (c *Component) roleLeaderElection() *rbacv1.Role {
	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.DikiOperatorServiceName + "-leader-election",
			Namespace: metav1.NamespaceSystem,
			Labels:    c.labels(),
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{"", "events.k8s.io"},
				Resources: []string{"events"},
				Verbs:     []string{"create", "update", "patch"},
			},
			{
				APIGroups: []string{"coordination.k8s.io"},
				Resources: []string{"leases"},
				Verbs:     []string{"get", "create", "update"},
			},
		},
	}
}

func (c *Component) roleBindingLeaderElection() *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.DikiOperatorServiceName + "-leader-election",
			Namespace: metav1.NamespaceSystem,
			Labels:    c.labels(),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "Role",
			Name:     constants.DikiOperatorServiceName + "-leader-election",
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      rbacv1.ServiceAccountKind,
				Name:      c.values.OperatorShootAccessServiceAccountName,
				Namespace: metav1.NamespaceSystem,
			},
		},
	}
}

// --- Shoot resources ---

func (c *Component) operatorClusterRole() *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "diki-operator",
			Labels: c.labels(),
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{"diki.gardener.cloud"},
				Resources: []string{"compliancescans"},
				Verbs:     []string{"create", "delete"},
			},
			{
				APIGroups: []string{"diki.gardener.cloud"},
				Resources: []string{"compliancescans", "compliancescans/status", "scheduledcompliancescans", "scheduledcompliancescans/status"},
				Verbs:     []string{"get", "list", "watch", "update", "patch"},
			},
			{
				APIGroups: []string{""},
				Resources: []string{"configmaps"},
				Verbs:     []string{"get", "list", "watch"},
			},
			{
				APIGroups: []string{"diki.gardener.cloud"},
				Resources: []string{"reportoutputs"},
				Verbs:     []string{"get", "list", "watch"},
			},
		},
	}
}

func (c *Component) operatorClusterRoleBinding() *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "diki-operator",
			Labels: c.labels(),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     "diki-operator",
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      rbacv1.ServiceAccountKind,
				Name:      c.values.OperatorShootAccessServiceAccountName,
				Namespace: metav1.NamespaceSystem,
			},
		},
	}
}

func (c *Component) scannerClusterRole() *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "scanner.diki.gardener.cloud",
			Labels: c.labels(),
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{""},
				Resources: []string{"configmaps", "nodes", "nodes/proxy", "namespaces", "pods", "replicationcontrollers", "services"},
				Verbs:     []string{"get", "list"},
			},
			{
				APIGroups: []string{"apps"},
				Resources: []string{"daemonsets", "deployments", "replicasets", "statefulsets"},
				Verbs:     []string{"get", "list"},
			},
			{
				APIGroups: []string{"batch"},
				Resources: []string{"jobs", "cronjobs"},
				Verbs:     []string{"get", "list"},
			},
			{
				APIGroups: []string{"autoscaling"},
				Resources: []string{"horizontalpodautoscalers"},
				Verbs:     []string{"get", "list"},
			},
			{
				APIGroups: []string{"storage.k8s.io"},
				Resources: []string{"storageclasses"},
				Verbs:     []string{"get", "list"},
			},
			{
				APIGroups: []string{"networking.k8s.io"},
				Resources: []string{"networkpolicies"},
				Verbs:     []string{"get", "list"},
			},
			{
				APIGroups: []string{"rbac.authorization.k8s.io"},
				Resources: []string{"roles", "clusterroles"},
				Verbs:     []string{"get", "list"},
			},
		},
	}
}

func (c *Component) scannerClusterRoleBinding() *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "diki-scanner",
			Labels: c.labels(),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     "scanner.diki.gardener.cloud",
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      rbacv1.ServiceAccountKind,
				Name:      c.values.RunnerShootAccessServiceAccountName,
				Namespace: metav1.NamespaceSystem,
			},
		},
	}
}

func (c *Component) exporterClusterRole() *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "exporter.diki.gardener.cloud",
			Labels: c.labels(),
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{"diki.gardener.cloud"},
				Resources: []string{"compliancescans"},
				Verbs:     []string{"get"},
			},
			{
				APIGroups: []string{"diki.gardener.cloud"},
				Resources: []string{"compliancescans/status"},
				Verbs:     []string{"get", "patch"},
			},
			{
				APIGroups: []string{""},
				Resources: []string{"configmaps"},
				Verbs:     []string{"create"},
			},
		},
	}
}

func (c *Component) exporterClusterRoleBinding() *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "diki-exporter",
			Labels: c.labels(),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     "exporter.diki.gardener.cloud",
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      rbacv1.ServiceAccountKind,
				Name:      c.values.RunnerShootAccessServiceAccountName,
				Namespace: metav1.NamespaceSystem,
			},
		},
	}
}

func (c *Component) validatingWebhookConfiguration() *admissionregistrationv1.ValidatingWebhookConfiguration {
	var (
		failurePolicy  = admissionregistrationv1.Fail
		matchPolicy    = admissionregistrationv1.Equivalent
		sideEffects    = admissionregistrationv1.SideEffectClassNone
		timeoutSeconds = ptr.To[int32](10)
		webhookURL     = fmt.Sprintf("https://%s.%s", constants.DikiOperatorServiceName, c.values.Namespace)
	)

	return &admissionregistrationv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "gardener-extension-diki",
			Labels: c.labels(),
		},
		Webhooks: []admissionregistrationv1.ValidatingWebhook{
			{
				Name:                    "compliancescans.diki.gardener.cloud",
				AdmissionReviewVersions: []string{"v1"},
				Rules: []admissionregistrationv1.RuleWithOperations{{
					Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update},
					Rule: admissionregistrationv1.Rule{
						APIGroups:   []string{"diki.gardener.cloud"},
						APIVersions: []string{"v1alpha1"},
						Resources:   []string{"compliancescans"},
					},
				}},
				ClientConfig: admissionregistrationv1.WebhookClientConfig{
					URL:      ptr.To(webhookURL + "/webhooks/compliancescan"),
					CABundle: c.values.WebhookCABundle,
				},
				FailurePolicy:  &failurePolicy,
				MatchPolicy:    &matchPolicy,
				SideEffects:    &sideEffects,
				TimeoutSeconds: timeoutSeconds,
			},
			{
				Name:                    "scheduledcompliancescans.diki.gardener.cloud",
				AdmissionReviewVersions: []string{"v1"},
				Rules: []admissionregistrationv1.RuleWithOperations{{
					Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update},
					Rule: admissionregistrationv1.Rule{
						APIGroups:   []string{"diki.gardener.cloud"},
						APIVersions: []string{"v1alpha1"},
						Resources:   []string{"scheduledcompliancescans"},
					},
				}},
				ClientConfig: admissionregistrationv1.WebhookClientConfig{
					URL:      ptr.To(webhookURL + "/webhooks/scheduledcompliancescan/validate"),
					CABundle: c.values.WebhookCABundle,
				},
				FailurePolicy:  &failurePolicy,
				MatchPolicy:    &matchPolicy,
				SideEffects:    &sideEffects,
				TimeoutSeconds: timeoutSeconds,
			},
		},
	}
}

func (c *Component) mutatingWebhookConfiguration() *admissionregistrationv1.MutatingWebhookConfiguration {
	var (
		failurePolicy  = admissionregistrationv1.Fail
		matchPolicy    = admissionregistrationv1.Equivalent
		sideEffects    = admissionregistrationv1.SideEffectClassNone
		timeoutSeconds = ptr.To[int32](10)
		webhookURL     = fmt.Sprintf("https://%s.%s", constants.DikiOperatorServiceName, c.values.Namespace)
	)

	return &admissionregistrationv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "gardener-extension-diki",
			Labels: c.labels(),
		},
		Webhooks: []admissionregistrationv1.MutatingWebhook{
			{
				Name:                    "scheduledcompliancescans.diki.gardener.cloud",
				AdmissionReviewVersions: []string{"v1"},
				Rules: []admissionregistrationv1.RuleWithOperations{{
					Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update},
					Rule: admissionregistrationv1.Rule{
						APIGroups:   []string{"diki.gardener.cloud"},
						APIVersions: []string{"v1alpha1"},
						Resources:   []string{"scheduledcompliancescans"},
					},
				}},
				ClientConfig: admissionregistrationv1.WebhookClientConfig{
					URL:      ptr.To(webhookURL + "/webhooks/scheduledcompliancescan/mutate"),
					CABundle: c.values.WebhookCABundle,
				},
				FailurePolicy:  &failurePolicy,
				MatchPolicy:    &matchPolicy,
				SideEffects:    &sideEffects,
				TimeoutSeconds: timeoutSeconds,
			},
		},
	}
}

func (c *Component) labels() map[string]string {
	return map[string]string{
		"app.kubernetes.io/name": constants.DikiOperatorServiceName,
	}
}

func (c *Component) podLabels() map[string]string {
	return map[string]string{
		"app.kubernetes.io/name":                                constants.DikiOperatorServiceName,
		v1beta1constants.LabelNetworkPolicyToDNS:                v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToRuntimeAPIServer:   v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToPublicNetworks:     v1beta1constants.LabelNetworkPolicyAllowed,
		v1beta1constants.LabelNetworkPolicyToPrivateNetworks:    v1beta1constants.LabelNetworkPolicyAllowed,
	}
}
