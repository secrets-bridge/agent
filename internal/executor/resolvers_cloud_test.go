package executor_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secrets-bridge/agent/internal/executor"
	"github.com/secrets-bridge/core/providers/awsparameterstore"
	"github.com/secrets-bridge/core/providers/azurekeyvault"
	"github.com/secrets-bridge/core/providers/gcpsecretmanager"
	"github.com/secrets-bridge/core/providers/kubernetessecret"
)

// fakeADC writes a syntactically valid service-account key and points
// Application Default Credentials at it. The key is generated per run
// and never leaves the test's temp dir; no call reaches Google, because
// the SDK only parses the key when it builds the client.
func fakeADC(t *testing.T) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	sa := map[string]string{
		"type":           "service_account",
		"project_id":     "test-project",
		"private_key_id": "k1",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   "sb@test-project.iam.gserviceaccount.com",
		"client_id":      "1",
		"token_uri":      "https://oauth2.googleapis.com/token",
	}
	b, err := json.Marshal(sa)
	if err != nil {
		t.Fatalf("marshal sa: %v", err)
	}
	p := filepath.Join(t.TempDir(), "sa.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatalf("write sa: %v", err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", p)
}

// --- gcp-sm ------------------------------------------------------------

func TestGCPResolver_WrongType(t *testing.T) {
	_, err := executor.GCPSecretManagerResolver(t.Context())("vault", nil)
	if err == nil || !strings.Contains(err.Error(), "providerType=") {
		t.Fatalf("got %v want providerType mismatch error", err)
	}
}

func TestGCPResolver_ProjectFromEnv(t *testing.T) {
	fakeADC(t)
	t.Setenv(executor.EnvGCPProject, "test-project")
	if _, err := executor.GCPSecretManagerResolver(t.Context())(gcpsecretmanager.Kind, nil); err != nil {
		t.Fatalf("GCPResolver: %v", err)
	}
}

// core treats an empty project as "a ref's Scope may supply it". The
// agent pins it, the way aws-sm pins its region, so a job can never
// choose the tenant.
func TestGCPResolver_MissingProject(t *testing.T) {
	_, err := executor.GCPSecretManagerResolver(t.Context())(gcpsecretmanager.Kind, nil)
	if err == nil || !strings.Contains(err.Error(), "project not configured") {
		t.Fatalf("got %v want project-required error", err)
	}
}

func TestGCPResolver_CredentialsInPayloadRefused(t *testing.T) {
	t.Setenv(executor.EnvGCPProject, "test-project")
	r := executor.GCPSecretManagerResolver(t.Context())
	for _, k := range []string{
		"credentials", "credentialsFile", "credentialsJSON", "credentialsJson",
		"serviceAccountKey", "serviceAccountKeyFile", "token", "accessToken", "apiKey",
	} {
		t.Run(k, func(t *testing.T) {
			_, err := r(gcpsecretmanager.Kind, map[string]any{k: "leak-attempt"})
			if err == nil || !strings.Contains(err.Error(), "MUST NOT be passed via job payload") {
				t.Fatalf("payload key %q: got %v want refusal", k, err)
			}
		})
	}
}

// AGT-01 / core#41: `endpoint` is the dangerous one. ADC mints a
// cloud-platform-scoped bearer token and the transport attaches it to
// every call whatever the host, so a payload endpoint would send the
// agent's Google credential to a host the requester picked.
// `labelAllowlist` and `annotations` both change which labels the
// boundary filter matches against (core#39, core#40), so both widen a
// label-scoped boundary.
func TestGCPResolver_SteeringKeysInPayloadRefused(t *testing.T) {
	t.Setenv(executor.EnvGCPProject, "test-project")
	r := executor.GCPSecretManagerResolver(t.Context())
	for _, k := range []string{
		gcpsecretmanager.ConfigProject,
		gcpsecretmanager.ConfigLocation,
		gcpsecretmanager.ConfigEndpoint,
		gcpsecretmanager.ConfigReplication,
		gcpsecretmanager.ConfigReplicaLocations,
		gcpsecretmanager.ConfigLabelAllowlist,
		gcpsecretmanager.ConfigAnnotations,
	} {
		t.Run(k, func(t *testing.T) {
			_, err := r(gcpsecretmanager.Kind, map[string]any{k: "attacker-chosen"})
			if err == nil || !strings.Contains(err.Error(), "connection-steering key") {
				t.Fatalf("payload key %q: got %v want refusal", k, err)
			}
		})
	}
}

func TestGCPResolver_UnknownPayloadKeyRefused(t *testing.T) {
	t.Setenv(executor.EnvGCPProject, "test-project")
	_, err := executor.GCPSecretManagerResolver(t.Context())(gcpsecretmanager.Kind,
		map[string]any{"somethingNew": "x"})
	if err == nil || !strings.Contains(err.Error(), "is not accepted in the job payload") {
		t.Fatalf("got %v want unknown-key refusal", err)
	}
}

// A job may ADD a label constraint. It may never drop or change one.
func TestGCPResolver_PayloadLabelFilterNarrows(t *testing.T) {
	fakeADC(t)
	t.Setenv(executor.EnvGCPProject, "test-project")
	t.Setenv(executor.EnvGCPLabelFilter, `{"tenant":"team-alpha"}`)
	_, err := executor.GCPSecretManagerResolver(t.Context())(gcpsecretmanager.Kind,
		map[string]any{gcpsecretmanager.ConfigLabelFilter: map[string]any{"app": "billing"}})
	if err != nil {
		t.Fatalf("narrowing filter should be accepted: %v", err)
	}
}

func TestGCPResolver_PayloadLabelFilterCannotWiden(t *testing.T) {
	t.Setenv(executor.EnvGCPProject, "test-project")
	t.Setenv(executor.EnvGCPLabelFilter, `{"tenant":"team-alpha"}`)
	_, err := executor.GCPSecretManagerResolver(t.Context())(gcpsecretmanager.Kind,
		map[string]any{gcpsecretmanager.ConfigLabelFilter: map[string]any{"tenant": "team-beta"}})
	if err == nil || !strings.Contains(err.Error(), "can narrow the agent's label filter, not change it") {
		t.Fatalf("got %v want conflict refusal", err)
	}
}

func TestGCPResolver_MalformedEnvLabelFilterIsLoud(t *testing.T) {
	t.Setenv(executor.EnvGCPProject, "test-project")
	t.Setenv(executor.EnvGCPLabelFilter, "tenant=team-alpha")
	_, err := executor.GCPSecretManagerResolver(t.Context())(gcpsecretmanager.Kind, nil)
	if err == nil || !strings.Contains(err.Error(), "must be a JSON object") {
		t.Fatalf("got %v want malformed-filter error", err)
	}
}

func TestGCPResolver_PayloadLabelFilterMustBeStrings(t *testing.T) {
	t.Setenv(executor.EnvGCPProject, "test-project")
	_, err := executor.GCPSecretManagerResolver(t.Context())(gcpsecretmanager.Kind,
		map[string]any{gcpsecretmanager.ConfigLabelFilter: map[string]any{"app": 7}})
	if err == nil || !strings.Contains(err.Error(), "must be a string") {
		t.Fatalf("got %v want string-value error", err)
	}
}

// The env-only knobs must actually reach core's parser. core names the
// offending config key and value in its error, so a bad value proves
// the wiring end to end.
func TestGCPResolver_EnvOnlyKnobsReachCore(t *testing.T) {
	cases := []struct {
		name, env, val, want string
	}{
		{"replication", executor.EnvGCPReplication, "sometimes", "config.replication must be"},
		{"replicaLocations", executor.EnvGCPReplicaLocations, "Nowhere_At_All", "location"},
		{"location", executor.EnvGCPLocation, "Not A Region", "location"},
		{"annotations", executor.EnvGCPAnnotations, "yes-please", "must be a bool"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(executor.EnvGCPProject, "test-project")
			if c.name == "replicaLocations" {
				t.Setenv(executor.EnvGCPReplication, "user-managed")
			}
			t.Setenv(c.env, c.val)
			_, err := executor.GCPSecretManagerResolver(t.Context())(gcpsecretmanager.Kind, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s=%q: got %v want error containing %q", c.env, c.val, err, c.want)
			}
		})
	}
}

func TestGCPResolver_LabelAllowlistReachesCore(t *testing.T) {
	fakeADC(t)
	t.Setenv(executor.EnvGCPProject, "test-project")
	t.Setenv(executor.EnvGCPLabelAllowlist, "environment, team ,")
	if _, err := executor.GCPSecretManagerResolver(t.Context())(gcpsecretmanager.Kind, nil); err != nil {
		t.Fatalf("allowlist should parse (trailing comma and spaces tolerated): %v", err)
	}
}

// --- kubernetes --------------------------------------------------------

// inCluster puts the resolver in a pod-shaped environment. New() still
// stops at the kubelet-mounted CA file, which does not exist outside a
// real pod; that error is the marker for "every config gate passed".
func inCluster(t *testing.T) {
	t.Helper()
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
}

const pastEveryConfigGate = "the CA file is unreadable"

func TestKubernetesResolver_WrongType(t *testing.T) {
	_, err := executor.KubernetesSecretResolver(t.Context())("vault", nil)
	if err == nil || !strings.Contains(err.Error(), "providerType=") {
		t.Fatalf("got %v want providerType mismatch error", err)
	}
}

// This provider takes nothing from the payload at all. `namespace` and
// `namespaceAllowlist` would widen reach; `serviceAccountDir` would
// point the token and CA load at a path the requester chose, which is
// the AGT-01 arbitrary-file-read primitive; the rest core refuses
// itself as credentials.
func TestKubernetesResolver_PayloadRefusedEntirely(t *testing.T) {
	inCluster(t)
	r := executor.KubernetesSecretResolver(t.Context())
	for _, k := range []string{
		kubernetessecret.ConfigNamespace,
		kubernetessecret.ConfigNamespaceAllowlist,
		kubernetessecret.ConfigServiceAccountDir,
		kubernetessecret.ConfigAuthMethod,
		kubernetessecret.ConfigValueKey,
		kubernetessecret.ConfigFieldManager,
		kubernetessecret.ConfigAnnotationAllowlist,
		kubernetessecret.ConfigTimeoutSeconds,
		"server", "token", "kubeconfig", "caFile", "somethingNew",
	} {
		t.Run(k, func(t *testing.T) {
			_, err := r(kubernetessecret.Kind, map[string]any{k: "attacker-chosen"})
			if err == nil || !strings.Contains(err.Error(), "not accepted in the job payload") {
				t.Fatalf("payload key %q: got %v want refusal", k, err)
			}
		})
	}
}

func TestKubernetesResolver_NamespaceRequired(t *testing.T) {
	inCluster(t)
	_, err := executor.KubernetesSecretResolver(t.Context())(kubernetessecret.Kind, nil)
	if err == nil || !strings.Contains(err.Error(), "a namespace is required") {
		t.Fatalf("got %v want namespace-required error", err)
	}
}

func TestKubernetesResolver_EnvReachesCore(t *testing.T) {
	cases := []struct {
		name, env, val, want string
	}{
		{"namespace", executor.EnvKubernetesNamespace, "Bad_Namespace!", "namespace"},
		{"namespaceAllowlist", executor.EnvKubernetesNamespaceAllowlist, "Bad_Namespace!", "namespaceAllowlist holds an invalid namespace"},
		// valueKey is validated after the namespace gate, so this case
		// needs a valid namespace to reach it at all.
		{"valueKey", executor.EnvKubernetesValueKey, "not a key!", "valueKey"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			inCluster(t)
			if c.name == "valueKey" {
				t.Setenv(executor.EnvKubernetesNamespace, "team-alpha")
			}
			t.Setenv(c.env, c.val)
			_, err := executor.KubernetesSecretResolver(t.Context())(kubernetessecret.Kind, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s=%q: got %v want error containing %q", c.env, c.val, err, c.want)
			}
		})
	}
}

func TestKubernetesResolver_ValidEnvPassesEveryConfigGate(t *testing.T) {
	inCluster(t)
	t.Setenv(executor.EnvKubernetesNamespaceAllowlist, "team-alpha, team-beta ,")
	t.Setenv(executor.EnvKubernetesValueKey, "value")
	t.Setenv(executor.EnvKubernetesFieldManager, "secrets-bridge-agent")
	t.Setenv(executor.EnvKubernetesAnnotationAllowlist, "owner,tier")
	t.Setenv(executor.EnvKubernetesTimeoutSeconds, "20")
	_, err := executor.KubernetesSecretResolver(t.Context())(kubernetessecret.Kind, nil)
	if err == nil || !strings.Contains(err.Error(), pastEveryConfigGate) {
		t.Fatalf("got %v want to reach the pod CA file (every config gate passed)", err)
	}
}

func TestKubernetesResolver_BadTimeoutIsLoud(t *testing.T) {
	inCluster(t)
	t.Setenv(executor.EnvKubernetesNamespace, "team-alpha")
	for _, v := range []string{"soon", "0", "-5", "20s"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv(executor.EnvKubernetesTimeoutSeconds, v)
			_, err := executor.KubernetesSecretResolver(t.Context())(kubernetessecret.Kind, nil)
			if err == nil || !strings.Contains(err.Error(), "positive whole number of seconds") {
				t.Fatalf("%s=%q: got %v want timeout error", executor.EnvKubernetesTimeoutSeconds, v, err)
			}
		})
	}
}

// --- dispatch ----------------------------------------------------------

func TestResolverByType_GCPRoutes(t *testing.T) {
	fakeADC(t)
	t.Setenv(executor.EnvGCPProject, "test-project")
	if _, err := executor.ResolverByType(t.Context())(gcpsecretmanager.Kind, nil); err != nil {
		t.Fatalf("ResolverByType(gcp-sm): %v", err)
	}
}

func TestResolverByType_KubernetesRoutes(t *testing.T) {
	inCluster(t)
	t.Setenv(executor.EnvKubernetesNamespace, "team-alpha")
	_, err := executor.ResolverByType(t.Context())(kubernetessecret.Kind, nil)
	// Routed to the kubernetes resolver, not the not-configured fallback.
	if err == nil || !strings.Contains(err.Error(), pastEveryConfigGate) {
		t.Fatalf("got %v want the kubernetes resolver to have handled it", err)
	}
}

// --- azure-kv ----------------------------------------------------------

// azureVault puts a valid vault URL and an auth method that builds its
// credential lazily in the environment. workload-identity, the
// connector's default, wants a client ID from the AKS webhook and fails
// to construct without one, so it is no use as a happy path here.
func azureVault(t *testing.T) {
	t.Helper()
	t.Setenv(executor.EnvAzureVaultURL, "https://example-vault.vault.azure.net/")
	t.Setenv(executor.EnvAzureAuthMethod, "managed-identity")
}

func TestAzureResolver_WrongType(t *testing.T) {
	_, err := executor.AzureKeyVaultResolver(t.Context())("vault", nil)
	if err == nil || !strings.Contains(err.Error(), "providerType=") {
		t.Fatalf("got %v want providerType mismatch error", err)
	}
}

func TestAzureResolver_VaultURLFromEnv(t *testing.T) {
	azureVault(t)
	if _, err := executor.AzureKeyVaultResolver(t.Context())(azurekeyvault.Kind, nil); err != nil {
		t.Fatalf("AzureResolver: %v", err)
	}
}

func TestAzureResolver_MissingVaultURL(t *testing.T) {
	_, err := executor.AzureKeyVaultResolver(t.Context())(azurekeyvault.Kind, nil)
	if err == nil || !strings.Contains(err.Error(), "vault URL not configured") {
		t.Fatalf("got %v want vault-URL-required error", err)
	}
}

func TestAzureResolver_CredentialsInPayloadRefused(t *testing.T) {
	azureVault(t)
	r := executor.AzureKeyVaultResolver(t.Context())
	// Mirrors the connector's own refusedConfigKeys. core refuses them
	// because the SDK should not take a credential through config;
	// the agent refuses them because they came from a requester.
	for _, k := range []string{
		"clientSecret", "client_secret", "clientCertificate",
		"clientCertificatePath", "clientCertificatePassword",
		"certificatePassword", "accessToken", "token", "password", "credentials",
	} {
		t.Run(k, func(t *testing.T) {
			_, err := r(azurekeyvault.Kind, map[string]any{k: "leak-attempt"})
			if err == nil || !strings.Contains(err.Error(), "MUST NOT be passed via job payload") {
				t.Fatalf("payload key %q: got %v want refusal", k, err)
			}
		})
	}
}

// vaultURL is the whole scope boundary: one client is pinned to one
// vault, so a payload that could set it would move the agent to another
// tenant's vault outright.
func TestAzureResolver_SteeringKeysInPayloadRefused(t *testing.T) {
	azureVault(t)
	r := executor.AzureKeyVaultResolver(t.Context())
	for _, k := range []string{
		azurekeyvault.ConfigVaultURL,
		azurekeyvault.ConfigAuthMethod,
		azurekeyvault.ConfigClientID,
		azurekeyvault.ConfigTenantID,
		azurekeyvault.ConfigTokenFilePath,
		azurekeyvault.ConfigLabelAllowlist,
		azurekeyvault.ConfigIncludeManaged,
		azurekeyvault.ConfigAllowBinary,
	} {
		t.Run(k, func(t *testing.T) {
			_, err := r(azurekeyvault.Kind, map[string]any{k: "attacker-chosen"})
			if err == nil || !strings.Contains(err.Error(), "connection-steering key") {
				t.Fatalf("payload key %q: got %v want refusal", k, err)
			}
		})
	}
}

func TestAzureResolver_UnknownPayloadKeyRefused(t *testing.T) {
	azureVault(t)
	_, err := executor.AzureKeyVaultResolver(t.Context())(azurekeyvault.Kind,
		map[string]any{"somethingNew": "x"})
	if err == nil || !strings.Contains(err.Error(), "is not accepted in the job payload") {
		t.Fatalf("got %v want unknown-key refusal", err)
	}
}

func TestAzureResolver_PayloadTagFilterNarrows(t *testing.T) {
	azureVault(t)
	t.Setenv(executor.EnvAzureTagFilter, `{"tenant":"team-alpha"}`)
	_, err := executor.AzureKeyVaultResolver(t.Context())(azurekeyvault.Kind,
		map[string]any{azurekeyvault.ConfigTagFilter: map[string]any{"app": "billing"}})
	if err != nil {
		t.Fatalf("narrowing filter should be accepted: %v", err)
	}
}

func TestAzureResolver_PayloadTagFilterCannotWiden(t *testing.T) {
	azureVault(t)
	t.Setenv(executor.EnvAzureTagFilter, `{"tenant":"team-alpha"}`)
	_, err := executor.AzureKeyVaultResolver(t.Context())(azurekeyvault.Kind,
		map[string]any{azurekeyvault.ConfigTagFilter: map[string]any{"tenant": "team-beta"}})
	if err == nil || !strings.Contains(err.Error(), "can narrow the agent's tag filter, not change it") {
		t.Fatalf("got %v want conflict refusal", err)
	}
}

func TestAzureResolver_MalformedEnvTagFilterIsLoud(t *testing.T) {
	azureVault(t)
	t.Setenv(executor.EnvAzureTagFilter, "tenant=team-alpha")
	_, err := executor.AzureKeyVaultResolver(t.Context())(azurekeyvault.Kind, nil)
	if err == nil || !strings.Contains(err.Error(), "must be a JSON object") {
		t.Fatalf("got %v want malformed-filter error", err)
	}
}

// The connector validates the vault URL and names the config key, which
// proves SB_AZURE_VAULT_URL reaches its parser.
func TestAzureResolver_EnvReachesCore(t *testing.T) {
	cases := []struct {
		name, env, val, want string
	}{
		{"plain http refused", executor.EnvAzureVaultURL, "http://example-vault.vault.azure.net/", "config.vaultURL must be an https:// URL"},
		{"unknown auth method", executor.EnvAzureAuthMethod, "sudo", "authMethod"},
		{"non-bool includeManaged", executor.EnvAzureIncludeManaged, "yes-please", "must be a bool"},
		{"non-bool allowBinary", executor.EnvAzureAllowBinary, "sometimes", "must be a bool"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			azureVault(t)
			t.Setenv(c.env, c.val)
			_, err := executor.AzureKeyVaultResolver(t.Context())(azurekeyvault.Kind, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s=%q: got %v want error containing %q", c.env, c.val, err, c.want)
			}
		})
	}
}

func TestAzureResolver_LabelAllowlistReachesCore(t *testing.T) {
	azureVault(t)
	t.Setenv(executor.EnvAzureLabelAllowlist, "environment, team ,")
	if _, err := executor.AzureKeyVaultResolver(t.Context())(azurekeyvault.Kind, nil); err != nil {
		t.Fatalf("allowlist should parse: %v", err)
	}
}

func TestResolverByType_AzureRoutes(t *testing.T) {
	azureVault(t)
	if _, err := executor.ResolverByType(t.Context())(azurekeyvault.Kind, nil); err != nil {
		t.Fatalf("ResolverByType(azure-kv): %v", err)
	}
}

// --- aws-ps ------------------------------------------------------------

// awsPS puts a region and the path prefix in the environment. The
// connector builds without credentials because the AWS SDK resolves them
// lazily, so this reaches New() the way the aws-sm tests do.
func awsPS(t *testing.T) {
	t.Helper()
	t.Setenv(executor.EnvAWSPSRegion, "us-east-1")
	t.Setenv(executor.EnvAWSPSPathPrefix, "/team-alpha/uat")
}

func TestAWSPSResolver_WrongType(t *testing.T) {
	_, err := executor.AWSParameterStoreResolver(t.Context())("aws-sm", nil)
	if err == nil || !strings.Contains(err.Error(), "providerType=") {
		t.Fatalf("got %v want providerType mismatch error", err)
	}
}

func TestAWSPSResolver_EnvIsEnough(t *testing.T) {
	awsPS(t)
	if _, err := executor.AWSParameterStoreResolver(t.Context())(awsparameterstore.Kind, nil); err != nil {
		t.Fatalf("AWSParameterStoreResolver: %v", err)
	}
}

func TestAWSPSResolver_MissingRegion(t *testing.T) {
	t.Setenv(executor.EnvAWSPSPathPrefix, "/team-alpha/uat")
	_, err := executor.AWSParameterStoreResolver(t.Context())(awsparameterstore.Kind, nil)
	if err == nil || !strings.Contains(err.Error(), "region not configured") {
		t.Fatalf("got %v want region-required error", err)
	}
}

// The error should name the env var an operator sets, not the config key
// the connector uses.
func TestAWSPSResolver_MissingPathPrefix(t *testing.T) {
	t.Setenv(executor.EnvAWSPSRegion, "us-east-1")
	_, err := executor.AWSParameterStoreResolver(t.Context())(awsparameterstore.Kind, nil)
	if err == nil || !strings.Contains(err.Error(), executor.EnvAWSPSPathPrefix) {
		t.Fatalf("got %v want an error naming %s", err, executor.EnvAWSPSPathPrefix)
	}
}

func TestAWSPSResolver_CredentialsInPayloadRefused(t *testing.T) {
	awsPS(t)
	r := executor.AWSParameterStoreResolver(t.Context())
	for _, k := range []string{
		"awsAccessKeyID", "awsSecretAccessKey", "awsSessionToken",
		"accessKeyID", "secretAccessKey", "sessionToken", "credentials",
	} {
		t.Run(k, func(t *testing.T) {
			_, err := r(awsparameterstore.Kind, map[string]any{k: "leak-attempt"})
			if err == nil || !strings.Contains(err.Error(), "MUST NOT be passed via job payload") {
				t.Fatalf("payload key %q: got %v want refusal", k, err)
			}
		})
	}
}

// pathPrefix is the enumeration boundary the connector enforces on every
// ref, so a payload that could set it would hand a requester another
// tenant's tree. allowPlaintext steers nothing but gives up the
// SecureString guarantee, which is an operator's call, never a
// requester's.
func TestAWSPSResolver_SteeringKeysInPayloadRefused(t *testing.T) {
	awsPS(t)
	r := executor.AWSParameterStoreResolver(t.Context())
	for _, k := range []string{
		awsparameterstore.ConfigRegion,
		awsparameterstore.ConfigRoleArn,
		awsparameterstore.ConfigEndpoint,
		awsparameterstore.ConfigPathPrefix,
		awsparameterstore.ConfigRecursive,
		awsparameterstore.ConfigTags,
		awsparameterstore.ConfigLabelAllowlist,
		awsparameterstore.ConfigTier,
		awsparameterstore.ConfigKMSKeyID,
		awsparameterstore.ConfigAllowPlaintext,
	} {
		t.Run(k, func(t *testing.T) {
			_, err := r(awsparameterstore.Kind, map[string]any{k: "attacker-chosen"})
			if err == nil || !strings.Contains(err.Error(), "connection-steering key") {
				t.Fatalf("payload key %q: got %v want refusal", k, err)
			}
		})
	}
}

func TestAWSPSResolver_UnknownPayloadKeyRefused(t *testing.T) {
	awsPS(t)
	_, err := executor.AWSParameterStoreResolver(t.Context())(awsparameterstore.Kind,
		map[string]any{"somethingNew": "x"})
	if err == nil || !strings.Contains(err.Error(), "is not accepted in the job payload") {
		t.Fatalf("got %v want unknown-key refusal", err)
	}
}

func TestAWSPSResolver_PayloadTagFilterNarrows(t *testing.T) {
	awsPS(t)
	t.Setenv(executor.EnvAWSPSTagFilter, `{"tenant":"team-alpha"}`)
	_, err := executor.AWSParameterStoreResolver(t.Context())(awsparameterstore.Kind,
		map[string]any{awsparameterstore.ConfigTagFilter: map[string]any{"app": "billing"}})
	if err != nil {
		t.Fatalf("narrowing filter should be accepted: %v", err)
	}
}

func TestAWSPSResolver_PayloadTagFilterCannotWiden(t *testing.T) {
	awsPS(t)
	t.Setenv(executor.EnvAWSPSTagFilter, `{"tenant":"team-alpha"}`)
	_, err := executor.AWSParameterStoreResolver(t.Context())(awsparameterstore.Kind,
		map[string]any{awsparameterstore.ConfigTagFilter: map[string]any{"tenant": "team-beta"}})
	if err == nil || !strings.Contains(err.Error(), "can narrow the agent's tag filter, not change it") {
		t.Fatalf("got %v want conflict refusal", err)
	}
}

func TestAWSPSResolver_MalformedEnvTagFilterIsLoud(t *testing.T) {
	awsPS(t)
	t.Setenv(executor.EnvAWSPSTagFilter, "tenant=team-alpha")
	_, err := executor.AWSParameterStoreResolver(t.Context())(awsparameterstore.Kind, nil)
	if err == nil || !strings.Contains(err.Error(), "must be a JSON object") {
		t.Fatalf("got %v want malformed-filter error", err)
	}
}

// The env-only knobs have to reach core's parser. core names the config
// key and value in its error, so a bad value proves the wiring.
func TestAWSPSResolver_EnvOnlyKnobsReachCore(t *testing.T) {
	cases := []struct {
		name, env, val, want string
	}{
		{"tier", executor.EnvAWSPSTier, "cheap", "tier must be Standard"},
		{"recursive", executor.EnvAWSPSRecursive, "yes-please", "recursive must be a bool"},
		{"tags", executor.EnvAWSPSTags, "sometimes", "tags must be a bool"},
		{"allowPlaintext", executor.EnvAWSPSAllowPlaintext, "maybe", "allowPlaintext must be a bool"},
		{"pathPrefix root", executor.EnvAWSPSPathPrefix, "/", "every parameter in the account"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			awsPS(t)
			t.Setenv(c.env, c.val)
			_, err := executor.AWSParameterStoreResolver(t.Context())(awsparameterstore.Kind, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s=%q: got %v want error containing %q", c.env, c.val, err, c.want)
			}
		})
	}
}

func TestAWSPSResolver_LabelAllowlistReachesCore(t *testing.T) {
	awsPS(t)
	t.Setenv(executor.EnvAWSPSLabelAllowlist, "environment, team ,")
	if _, err := executor.AWSParameterStoreResolver(t.Context())(awsparameterstore.Kind, nil); err != nil {
		t.Fatalf("allowlist should parse: %v", err)
	}
}

// aws-ps and aws-sm must not share connection identity: a VPC endpoint
// for Systems Manager is not the one for Secrets Manager.
func TestAWSPSResolver_DoesNotReadTheAWSSMEnvVars(t *testing.T) {
	t.Setenv(executor.EnvAWSRegion, "eu-west-1")
	t.Setenv(executor.EnvAWSEndpoint, "https://secretsmanager.example.com")
	t.Setenv(executor.EnvAWSPSPathPrefix, "/team-alpha/uat")
	_, err := executor.AWSParameterStoreResolver(t.Context())(awsparameterstore.Kind, nil)
	if err == nil || !strings.Contains(err.Error(), "region not configured") {
		t.Fatalf("got %v; aws-ps must not inherit SB_AWS_REGION", err)
	}
}

func TestResolverByType_AWSParameterStoreRoutes(t *testing.T) {
	awsPS(t)
	if _, err := executor.ResolverByType(t.Context())(awsparameterstore.Kind, nil); err != nil {
		t.Fatalf("ResolverByType(aws-ps): %v", err)
	}
}
