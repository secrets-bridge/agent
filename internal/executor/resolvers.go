// Package executor — resolvers.go: concrete provider resolvers.
//
// Each resolver translates the `target_provider_config` map embedded
// in a patch job's payload into a fully constructed
// core/providers.Provider, combined with agent-level connection identity.
//
// Trust boundary (AGT-01 hardening):
//
//   - CONNECTION IDENTITY — where the agent connects (vault address, AWS
//     region/endpoint) and as whom it connects (roleArn, kubernetes
//     role/mount/token path, auth method) — is PINNED from agent env or
//     a vetted local source. It is NEVER read from the job payload. A
//     requester who could steer these turns the agent into an SSRF,
//     arbitrary-file-read, and credential-exfil primitive.
//   - AUTH CREDENTIALS (vault token, AWS keys) come from agent env vars
//     or in-cluster identity (k8s auth, instance role). The job payload
//     MUST NOT carry credentials — that's a hard rule.
//   - The job payload may carry ONLY a small allowlist of non-identity
//     keys, and none of them may widen what the agent can reach
//     (AGT-N-01, AGT-N-03): Vault kvMount/kvPrefix are accepted only as an
//     echo of the agent's own pinned value, and an aws-sm tagFilter is
//     ANDed with SB_AWS_TAG_FILTER (it can add constraints, never drop
//     one). Every other key — connection-steering, credential, or
//     unrecognised — is refused so the job fails loud rather than
//     silently connecting somewhere the requester chose.
package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/secrets-bridge/core/providers"
	"github.com/secrets-bridge/core/providers/awsparameterstore"
	"github.com/secrets-bridge/core/providers/awssecretsmanager"
	"github.com/secrets-bridge/core/providers/azurekeyvault"
	"github.com/secrets-bridge/core/providers/gcpsecretmanager"
	"github.com/secrets-bridge/core/providers/kubernetessecret"
	"github.com/secrets-bridge/core/providers/vault"
)

// Env vars the Vault resolver consults for connection identity. These
// are the ONLY source for connection-steering material — the job payload
// can never override them. Documented here in one place so the helm
// chart / k8s manifests can mirror them.
const (
	EnvVaultAddr                = "SB_VAULT_ADDR"
	EnvVaultToken               = "SB_VAULT_TOKEN"
	EnvVaultNamespace           = "SB_VAULT_NAMESPACE"
	EnvVaultKVMount             = "SB_VAULT_KV_MOUNT"
	EnvVaultKVPrefix            = "SB_VAULT_KV_PREFIX"
	EnvVaultKubernetesRole      = "SB_VAULT_KUBERNETES_ROLE"
	EnvVaultKubernetesMountPath = "SB_VAULT_KUBERNETES_MOUNT_PATH"
	// EnvVaultListPageSize is the server's LIST page size, for a
	// Vault-compatible implementation that paginates where real Vault
	// does not. core#48 added the guard; without this nothing could turn
	// it on, so a directory at the page size was still reported as
	// complete.
	//
	// Leave unset against real Vault, which returns every key in one
	// call: a directory holding exactly this many keys would otherwise
	// become an error.
	EnvVaultListPageSize = "SB_VAULT_LIST_PAGE_SIZE"
)

// kubernetesSATokenPath is the projected ServiceAccount token path the
// agent hard-pins for Vault kubernetes auth. It is NEVER taken from the
// job payload OR an env var: a requester- (or operator-) controlled token
// path would let the agent be pointed at an arbitrary local file, read
// it, and POST its contents to Vault during login — the AGT-01
// arbitrary-file-read / credential-exfil primitive. The standard
// projected-token mount is the only vetted source.
const kubernetesSATokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // not a credential; a well-known mount path

// vaultSteeringKeys identify WHERE and as WHOM the agent connects. They
// are pinned from agent env and MUST NOT appear in the job payload
// (AGT-01). The credential literal (token) is refused separately with a
// dedicated message.
var vaultSteeringKeys = map[string]struct{}{
	vault.ConfigAddress: {},
	// Describes the server, not what the agent may reach. A payload that
	// could lower it would manufacture a false truncation error, and one
	// that could raise it would hide a real short read.
	vault.ConfigListPageSize:        {},
	vault.ConfigNamespace:           {},
	vault.ConfigAuthMethod:          {},
	vault.ConfigKubernetesRole:      {},
	vault.ConfigKubernetesMountPath: {},
	vault.ConfigKubernetesTokenPath: {},
}

// vaultPayloadAllowlist are the ONLY keys a job payload may carry for the
// Vault resolver. They describe the KV path layout, which is pinned from
// agent env just like the connection: the payload may repeat the agent's
// own value (legit jobs from the UI or a provider-connection scope do) but
// can never change it, since a different mount or a "../" prefix reaches
// another team's secrets (AGT-N-01). Any key outside this set is refused.
var vaultPayloadAllowlist = map[string]struct{}{
	vault.ConfigKVMount:  {},
	vault.ConfigKVPrefix: {},
}

// Env vars the AWS Secrets Manager resolver consults. Credentials
// themselves come from the standard AWS SDK chain (env vars like
// AWS_ACCESS_KEY_ID / AWS_SESSION_TOKEN, shared config, IRSA, instance
// role) — secrets-bridge does NOT introduce new credential env vars.
// SB_AWS_* exists only for the non-credential knobs (region, endpoint,
// optional assume-role).
const (
	EnvAWSRegion   = "SB_AWS_REGION"
	EnvAWSRoleArn  = "SB_AWS_ROLE_ARN"
	EnvAWSEndpoint = "SB_AWS_ENDPOINT" // LocalStack / VPC endpoint override
	// EnvAWSTagFilter is a JSON object of {tag: value} pairs. Every AWS
	// tag listed MUST be present (with the same value) on a secret for
	// it to survive ListMetadata filtering. Intended for "this agent is
	// locked to environment X" — paired with the IAM tag condition on
	// the read side for defense in depth. Empty/unset = no filter.
	EnvAWSTagFilter = "SB_AWS_TAG_FILTER"
)

// VaultResolver implements ProviderResolver for providerType="vault".
//
// Connection identity (address, namespace, auth method, kubernetes
// role/mount/token path) and the KV layout (mount, prefix) come ONLY from
// agent env vars (SB_VAULT_*). The job payload may carry kvMount/kvPrefix
// only as an echo of those pinned values (AGT-N-01). Any other payload
// key — including any connection-steering key or the token literal — is
// refused (AGT-01).
//
// Auth selection (driven entirely by the PINNED env config):
//   - If SB_VAULT_TOKEN is set, use token auth.
//   - Else if SB_VAULT_KUBERNETES_ROLE is set, use k8s auth with the
//     hard-pinned ServiceAccount token path.
//   - Else error — no auth configured.
func VaultResolver(ctx context.Context) ProviderResolver {
	return func(providerType string, config map[string]any) (providers.Provider, error) {
		if providerType != vault.Kind {
			return nil, fmt.Errorf("vault resolver received providerType=%q", providerType)
		}
		merged, err := mergeVaultConfig(config)
		if err != nil {
			return nil, err
		}
		return vault.New(ctx, merged)
	}
}

func mergeVaultConfig(payload map[string]any) (providers.Config, error) {
	out := providers.Config{}

	// Connection identity + credential: pinned from agent env ONLY. The
	// payload can never steer any of these (AGT-01).
	setIfEnv := func(key, env string) {
		if v := os.Getenv(env); v != "" {
			out[key] = v
		}
	}
	setIfEnv(vault.ConfigAddress, EnvVaultAddr)
	setIfEnv(vault.ConfigToken, EnvVaultToken)
	setIfEnv(vault.ConfigNamespace, EnvVaultNamespace)
	setIfEnv(vault.ConfigKubernetesRole, EnvVaultKubernetesRole)
	setIfEnv(vault.ConfigKubernetesMountPath, EnvVaultKubernetesMountPath)
	setIfEnv(vault.ConfigListPageSize, EnvVaultListPageSize)

	// KV layout: pinned from env too (AGT-N-01). The mount is always set
	// explicitly so "unset" means core's default mount, not "whatever a
	// payload names".
	out[vault.ConfigKVMount] = pinnedVaultKVMount()
	if prefix := pinnedVaultKVPrefix(); prefix != "" {
		out[vault.ConfigKVPrefix] = prefix
	}

	// Validate the payload. The keys in vaultPayloadAllowlist are accepted
	// only when they echo the pinned value, so they never change the
	// resolved config; credential literals and connection-steering keys
	// are refused, and anything unrecognised is refused too so a new
	// steering key added to core can't silently pass through.
	for k, v := range payload {
		switch {
		case k == vault.ConfigToken:
			return nil, errors.New("vault: token MUST NOT be passed via job payload (use agent env var)")
		case isKey(vaultSteeringKeys, k):
			return nil, fmt.Errorf("vault: connection-steering key %q MUST NOT be passed via job payload (pinned from agent env)", k)
		case isKey(vaultPayloadAllowlist, k):
			if err := requireVaultKVEcho(k, v); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("vault: key %q is not accepted in the job payload", k)
		}
	}

	// Auth method is derived entirely from the PINNED env config, never
	// the payload. Vault's New() defaults to kubernetes auth when the key
	// is absent, so set it explicitly for predictable behavior.
	switch {
	case hasKey(out, vault.ConfigToken):
		out[vault.ConfigAuthMethod] = "token"
	case hasKey(out, vault.ConfigKubernetesRole):
		out[vault.ConfigAuthMethod] = "kubernetes"
		// Hard-pin the ServiceAccount token path — never env, never
		// payload — so the agent can only ever read the well-known
		// projected-token mount during login (AGT-01).
		out[vault.ConfigKubernetesTokenPath] = kubernetesSATokenPath
	default:
		return nil, errors.New("vault: no auth configured — set SB_VAULT_TOKEN or SB_VAULT_KUBERNETES_ROLE")
	}

	if !hasKey(out, vault.ConfigAddress) {
		return nil, errors.New("vault: address not configured — set SB_VAULT_ADDR")
	}
	return out, nil
}

// isKey reports whether k is present in set.
func isKey(set map[string]struct{}, k string) bool {
	_, ok := set[k]
	return ok
}

// hasKey reports whether the resolved config carries key k.
func hasKey(c providers.Config, k string) bool {
	_, ok := c[k]
	return ok
}

// AWSSecretsManagerResolver implements ProviderResolver for
// providerType="aws-sm".
//
// Connection identity (region, endpoint, roleArn) comes ONLY from agent
// env vars (SB_AWS_*). The job payload may carry ONLY the narrowing
// ListMetadata tagFilter, which is ANDed with SB_AWS_TAG_FILTER
// (AGT-N-03); any other key — credential, connection-steering, or
// unrecognised — is refused (AGT-01).
//
// Credentials are NEVER passed via this resolver: the underlying
// core/providers/awssecretsmanager provider relies on the AWS SDK's
// default credential chain (env vars, shared config, IRSA, instance
// role). Operators wire whichever credential source matches their
// deployment posture; the agent doesn't model auth.
func AWSSecretsManagerResolver(ctx context.Context) ProviderResolver {
	return func(providerType string, config map[string]any) (providers.Provider, error) {
		if providerType != awssecretsmanager.Kind {
			return nil, fmt.Errorf("aws-sm resolver received providerType=%q", providerType)
		}
		merged, err := mergeAWSConfig(config)
		if err != nil {
			return nil, err
		}
		return awssecretsmanager.New(ctx, merged)
	}
}

// awsCredentialKeys are credential-looking keys the resolver REFUSES in
// the job payload — credentials must never travel from the CP to the
// agent over the wire. Defense in depth.
var awsCredentialKeys = map[string]struct{}{
	"awsAccessKeyID":     {},
	"awsSecretAccessKey": {},
	"awsSessionToken":    {},
	"accessKeyID":        {},
	"secretAccessKey":    {},
	"sessionToken":       {},
	"credentials":        {},
}

// awsSteeringKeys identify WHERE and as WHOM the agent connects. They are
// pinned from agent env (SB_AWS_*) and MUST NOT appear in the job payload
// (AGT-01).
var awsSteeringKeys = map[string]struct{}{
	awssecretsmanager.ConfigRegion:   {},
	awssecretsmanager.ConfigRoleArn:  {},
	awssecretsmanager.ConfigEndpoint: {},
}

// mergeAWSConfig builds the aws-sm config from agent env plus the job
// payload. The ONLY key a payload may carry is tagFilter: a ListMetadata
// NARROWING filter (used by admin-enqueued discover jobs), not connection
// identity. It selects which secrets are visible, not where/as-whom the
// agent connects, and it is merged with SB_AWS_TAG_FILTER (see
// mergeTagFilters), never substituted for it. Every other payload key —
// credential, steering, or unrecognised — is refused.
func mergeAWSConfig(payload map[string]any) (providers.Config, error) {
	out := providers.Config{}

	setIfEnv := func(key, env string) {
		if v := os.Getenv(env); v != "" {
			out[key] = v
		}
	}
	setIfEnv(awssecretsmanager.ConfigRegion, EnvAWSRegion)
	setIfEnv(awssecretsmanager.ConfigRoleArn, EnvAWSRoleArn)
	setIfEnv(awssecretsmanager.ConfigEndpoint, EnvAWSEndpoint)

	// SB_AWS_TAG_FILTER is JSON-encoded (e.g.
	// `{"EnvironmentName":"tenant-a-uat"}`). Parse loudly so a typo
	// in chart values doesn't silently disable the safety net.
	var envFilter map[string]string
	if raw := os.Getenv(EnvAWSTagFilter); raw != "" {
		if err := json.Unmarshal([]byte(raw), &envFilter); err != nil {
			return nil, fmt.Errorf("aws-sm: %s must be a JSON object of {tag: value} pairs: %w", EnvAWSTagFilter, err)
		}
	}

	// Validate the payload. Only the narrowing tagFilter is accepted;
	// credential literals and connection-steering keys are refused, and
	// anything unrecognised is refused too so a new steering key added to
	// core can't silently pass through (AGT-01).
	var payloadFilter map[string]string
	for k, v := range payload {
		switch {
		case isKey(awsCredentialKeys, k):
			return nil, fmt.Errorf("aws-sm: %q MUST NOT be passed via job payload (use SDK credential chain)", k)
		case isKey(awsSteeringKeys, k):
			return nil, fmt.Errorf("aws-sm: connection-steering key %q MUST NOT be passed via job payload (pinned from agent env)", k)
		case k == awssecretsmanager.ConfigTagFilter:
			pf, err := payloadStringMap("aws-sm", "tag", v)
			if err != nil {
				return nil, err
			}
			payloadFilter = pf
		default:
			return nil, fmt.Errorf("aws-sm: key %q is not accepted in the job payload", k)
		}
	}

	merged, err := mergeNarrowingFilters("aws-sm", EnvAWSTagFilter, "tag", envFilter, payloadFilter)
	if err != nil {
		return nil, err
	}
	if len(merged) > 0 {
		out[awssecretsmanager.ConfigTagFilter] = merged
	}

	if !hasKey(out, awssecretsmanager.ConfigRegion) {
		return nil, errors.New("aws-sm: region not configured — set SB_AWS_REGION")
	}
	return out, nil
}

// payloadTagFilter reads a job payload's tagFilter: a JSON object of
// string tag values. Anything else fails the job rather than being
// silently ignored.
// payloadStringMap coerces a payload-supplied filter map. `unit` names
// what the map keys are (a "tag" on aws-sm, a "label" on gcp-sm) so the
// error text matches the provider the operator is configuring.
func payloadStringMap(kind, unit string, v any) (map[string]string, error) {
	switch m := v.(type) {
	case map[string]string:
		return m, nil
	case map[string]any:
		out := make(map[string]string, len(m))
		for k, raw := range m {
			s, ok := raw.(string)
			if !ok {
				return nil, fmt.Errorf("%s: payload %sFilter value for %s %q must be a string", kind, unit, unit, k)
			}
			out[k] = s
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%s: payload %sFilter must be a JSON object of {%s: value} pairs", kind, unit, unit)
	}
}

// mergeTagFilters ANDs the agent's SB_AWS_TAG_FILTER with a job payload's
// tagFilter (AGT-N-03). The payload can only add constraints: every env
// tag survives, an empty payload map clears nothing, and a payload that
// names an env tag with a different value fails the job instead of
// quietly replacing the operator's boundary.
// mergeNarrowingFilters ANDs a payload-supplied filter into the agent's
// own pinned one. The payload may add a constraint; it may never drop
// or change one, so a job can narrow what the agent reaches and never
// widen it (AGT-N-01).
func mergeNarrowingFilters(kind, envVar, unit string, env, payload map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(env)+len(payload))
	for k, v := range env {
		out[k] = v
	}
	for k, v := range payload {
		if ev, ok := env[k]; ok && ev != v {
			return nil, fmt.Errorf("%s: payload %sFilter conflicts with %s on %s %q; a job can narrow the agent's %s filter, not change it", kind, unit, envVar, unit, k, unit)
		}
		out[k] = v
	}
	return out, nil
}

// ResolverByType builds a ProviderResolver that dispatches on
// providerType. Registers vault and aws-sm; the other providers slot
// in here as they're added. Unknown types fall back to
// NotConfiguredResolver so jobs fail loud rather than silently no-op.
func ResolverByType(ctx context.Context) ProviderResolver {
	resolvers := map[string]ProviderResolver{
		vault.Kind:             VaultResolver(ctx),
		awssecretsmanager.Kind: AWSSecretsManagerResolver(ctx),
		awsparameterstore.Kind: AWSParameterStoreResolver(ctx),
		gcpsecretmanager.Kind:  GCPSecretManagerResolver(ctx),
		kubernetessecret.Kind:  KubernetesSecretResolver(ctx),
		azurekeyvault.Kind:     AzureKeyVaultResolver(ctx),
	}
	return func(providerType string, config map[string]any) (providers.Provider, error) {
		if r, ok := resolvers[providerType]; ok {
			return r(providerType, config)
		}
		return NotConfiguredResolver(providerType, config)
	}
}

// Env vars the GCP Secret Manager resolver consults for connection
// identity. As with Vault and aws-sm these are the ONLY source for
// connection-steering material — the job payload can never override
// them. Credentials come from Application Default Credentials (workload
// identity on GKE, the metadata server on GCE, GOOGLE_APPLICATION_CREDENTIALS
// in dev); the agent defines no credential env var of its own.
//
// SB_GCP_ENDPOINT matters most here. Application Default Credentials
// mint a cloud-platform-scoped bearer token and the transport attaches
// it to every call whatever the host, so a payload-supplied endpoint
// would redirect the agent's Google credential to a host the requester
// chose, where it is replayable against the real API. It is pinned here
// and refused in the payload (core#41).
const (
	EnvGCPProject          = "SB_GCP_PROJECT"
	EnvGCPLocation         = "SB_GCP_LOCATION"
	EnvGCPEndpoint         = "SB_GCP_ENDPOINT"
	EnvGCPReplication      = "SB_GCP_REPLICATION"
	EnvGCPReplicaLocations = "SB_GCP_REPLICA_LOCATIONS"
	EnvGCPLabelAllowlist   = "SB_GCP_LABEL_ALLOWLIST"
	EnvGCPAnnotations      = "SB_GCP_ANNOTATIONS"
	EnvGCPLabelFilter      = "SB_GCP_LABEL_FILTER"
)

// gcpCredentialKeys are credential literals. The underlying connector
// takes none of them — it reads Application Default Credentials — but
// refusing the likely names now closes the door before a future core
// change opens it.
var gcpCredentialKeys = map[string]struct{}{
	"credentials":           {},
	"credentialsFile":       {},
	"credentialsJSON":       {},
	"credentialsJson":       {},
	"serviceAccountKey":     {},
	"serviceAccountKeyFile": {},
	"token":                 {},
	"accessToken":           {},
	"apiKey":                {},
}

// gcpSteeringKeys name where the agent connects or widen what it can
// see. `endpoint` and `location` choose the host; `project` chooses the
// tenant; `labelAllowlist` and `annotations` both change which labels
// ListMetadata matches its boundary filter against, so either can widen
// a label-scoped boundary (core#39, core#40).
var gcpSteeringKeys = map[string]struct{}{
	gcpsecretmanager.ConfigProject:          {},
	gcpsecretmanager.ConfigLocation:         {},
	gcpsecretmanager.ConfigEndpoint:         {},
	gcpsecretmanager.ConfigReplication:      {},
	gcpsecretmanager.ConfigReplicaLocations: {},
	gcpsecretmanager.ConfigLabelAllowlist:   {},
	gcpsecretmanager.ConfigAnnotations:      {},
}

// GCPSecretManagerResolver builds a GCP Secret Manager provider from
// agent env plus the narrow slice of the job payload that may only
// narrow what the agent reaches.
func GCPSecretManagerResolver(ctx context.Context) ProviderResolver {
	return func(providerType string, config map[string]any) (providers.Provider, error) {
		if providerType != gcpsecretmanager.Kind {
			return nil, fmt.Errorf("gcp-sm resolver received providerType=%q", providerType)
		}
		merged, err := mergeGCPConfig(config)
		if err != nil {
			return nil, err
		}
		return gcpsecretmanager.New(ctx, merged)
	}
}

func mergeGCPConfig(payload map[string]any) (providers.Config, error) {
	out := providers.Config{}

	setIfEnv := func(key, env string) {
		if v := os.Getenv(env); v != "" {
			out[key] = v
		}
	}
	setIfEnv(gcpsecretmanager.ConfigProject, EnvGCPProject)
	setIfEnv(gcpsecretmanager.ConfigLocation, EnvGCPLocation)
	setIfEnv(gcpsecretmanager.ConfigEndpoint, EnvGCPEndpoint)
	setIfEnv(gcpsecretmanager.ConfigReplication, EnvGCPReplication)
	setIfEnv(gcpsecretmanager.ConfigAnnotations, EnvGCPAnnotations)

	if locs := splitList(os.Getenv(EnvGCPReplicaLocations)); len(locs) > 0 {
		out[gcpsecretmanager.ConfigReplicaLocations] = locs
	}
	if allow := splitList(os.Getenv(EnvGCPLabelAllowlist)); len(allow) > 0 {
		out[gcpsecretmanager.ConfigLabelAllowlist] = allow
	}

	var envFilter map[string]string
	if raw := os.Getenv(EnvGCPLabelFilter); raw != "" {
		if err := json.Unmarshal([]byte(raw), &envFilter); err != nil {
			return nil, fmt.Errorf("gcp-sm: %s must be a JSON object of {label: value} pairs: %w", EnvGCPLabelFilter, err)
		}
	}

	var payloadFilter map[string]string
	for k, v := range payload {
		switch {
		case isKey(gcpCredentialKeys, k):
			return nil, fmt.Errorf("gcp-sm: %q MUST NOT be passed via job payload (use Application Default Credentials)", k)
		case isKey(gcpSteeringKeys, k):
			return nil, fmt.Errorf("gcp-sm: connection-steering key %q MUST NOT be passed via job payload (pinned from agent env)", k)
		case k == gcpsecretmanager.ConfigLabelFilter:
			pf, err := payloadStringMap("gcp-sm", "label", v)
			if err != nil {
				return nil, err
			}
			payloadFilter = pf
		default:
			return nil, fmt.Errorf("gcp-sm: key %q is not accepted in the job payload", k)
		}
	}

	merged, err := mergeNarrowingFilters("gcp-sm", EnvGCPLabelFilter, "label", envFilter, payloadFilter)
	if err != nil {
		return nil, err
	}
	if len(merged) > 0 {
		out[gcpsecretmanager.ConfigLabelFilter] = merged
	}

	// core treats an empty project as "a SecretRef.Scope may supply it
	// per call". The agent does not: the project is part of where it
	// connects, so it is pinned here the way aws-sm pins its region.
	if !hasKey(out, gcpsecretmanager.ConfigProject) {
		return nil, errors.New("gcp-sm: project not configured — set SB_GCP_PROJECT")
	}
	return out, nil
}

// Env vars the Kubernetes Secret resolver consults. There is no address
// among them: the connector authenticates in-cluster only, from the
// projected ServiceAccount token, and refuses every key that could name
// another API server or carry a credential to it (ErrCredentialInConfig).
//
// Lists are comma-separated rather than JSON so `helm --set` can carry
// them without escaping.
const (
	EnvKubernetesNamespace           = "SB_KUBERNETES_NAMESPACE"
	EnvKubernetesNamespaceAllowlist  = "SB_KUBERNETES_NAMESPACE_ALLOWLIST"
	EnvKubernetesValueKey            = "SB_KUBERNETES_VALUE_KEY"
	EnvKubernetesFieldManager        = "SB_KUBERNETES_FIELD_MANAGER"
	EnvKubernetesAnnotationAllowlist = "SB_KUBERNETES_ANNOTATION_ALLOWLIST"
	EnvKubernetesTimeoutSeconds      = "SB_KUBERNETES_TIMEOUT_SECONDS"
)

// KubernetesSecretResolver builds a Kubernetes Secret provider from
// agent env alone.
//
// Unlike Vault, aws-sm and gcp-sm this resolver accepts NOTHING from
// the job payload. The connector has no narrowing key to offer: a ref's
// Scope already carries the namespace, and the connector checks it
// against namespaceAllowlist on every call. Every remaining key would
// only widen reach — `namespaceAllowlist` itself, and
// `serviceAccountDir`, which is a test-only override that would turn
// the agent into the AGT-01 arbitrary-file-read primitive by pointing
// its token and CA load at a path the requester chose.
func KubernetesSecretResolver(ctx context.Context) ProviderResolver {
	return func(providerType string, config map[string]any) (providers.Provider, error) {
		if providerType != kubernetessecret.Kind {
			return nil, fmt.Errorf("kubernetes resolver received providerType=%q", providerType)
		}
		merged, err := mergeKubernetesConfig(config)
		if err != nil {
			return nil, err
		}
		return kubernetessecret.New(ctx, merged)
	}
}

func mergeKubernetesConfig(payload map[string]any) (providers.Config, error) {
	for k := range payload {
		return nil, fmt.Errorf("kubernetes: key %q is not accepted in the job payload; this provider is configured from agent env only", k)
	}

	out := providers.Config{}
	setIfEnv := func(key, env string) {
		if v := os.Getenv(env); v != "" {
			out[key] = v
		}
	}
	setIfEnv(kubernetessecret.ConfigNamespace, EnvKubernetesNamespace)
	setIfEnv(kubernetessecret.ConfigValueKey, EnvKubernetesValueKey)
	setIfEnv(kubernetessecret.ConfigFieldManager, EnvKubernetesFieldManager)

	if ns := splitList(os.Getenv(EnvKubernetesNamespaceAllowlist)); len(ns) > 0 {
		out[kubernetessecret.ConfigNamespaceAllowlist] = ns
	}
	if ann := splitList(os.Getenv(EnvKubernetesAnnotationAllowlist)); len(ann) > 0 {
		out[kubernetessecret.ConfigAnnotationAllowlist] = ann
	}
	if raw := os.Getenv(EnvKubernetesTimeoutSeconds); raw != "" {
		secs, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || secs <= 0 {
			return nil, fmt.Errorf("kubernetes: %s must be a positive whole number of seconds, got %q", EnvKubernetesTimeoutSeconds, raw)
		}
		out[kubernetessecret.ConfigTimeoutSeconds] = secs
	}
	return out, nil
}

// splitList parses a comma-separated env var, dropping empty entries so
// a trailing comma is not an error.
func splitList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Env vars the Azure Key Vault resolver consults for connection
// identity. Credentials come from workload identity, a managed identity
// or the Azure environment variables the SDK already reads; the agent
// defines no credential env var of its own.
//
// SB_AZURE_TOKEN_FILE_PATH deliberately does not exist. The connector
// takes a tokenFilePath, but on AKS the workload-identity webhook sets
// AZURE_FEDERATED_TOKEN_FILE itself and the SDK reads it, and the path
// has changed before. Exposing it here would add an operator-set file
// path for no benefit, next to a credential load that reads it.
const (
	EnvAzureVaultURL       = "SB_AZURE_VAULT_URL"
	EnvAzureAuthMethod     = "SB_AZURE_AUTH_METHOD"
	EnvAzureClientID       = "SB_AZURE_CLIENT_ID"
	EnvAzureTenantID       = "SB_AZURE_TENANT_ID"
	EnvAzureLabelAllowlist = "SB_AZURE_LABEL_ALLOWLIST"
	EnvAzureIncludeManaged = "SB_AZURE_INCLUDE_MANAGED"
	EnvAzureAllowBinary    = "SB_AZURE_ALLOW_BINARY"
	EnvAzureTagFilter      = "SB_AZURE_TAG_FILTER"
)

// azureCredentialKeys mirrors the connector's own refusal list. core
// refuses these because the SDK should not take a credential through
// config at all; the agent refuses them because they would arrive from
// a requester.
var azureCredentialKeys = map[string]struct{}{
	"clientSecret":              {},
	"client_secret":             {},
	"clientCertificate":         {},
	"clientCertificatePath":     {},
	"clientCertificatePassword": {},
	"certificatePassword":       {},
	"accessToken":               {},
	"token":                     {},
	"password":                  {},
	"credentials":               {},
}

// azureSteeringKeys name the vault, the identity used to reach it, or
// what the agent is willing to expose. vaultURL is the whole scope
// boundary: one client is pinned to one vault, so a payload that could
// set it would move the agent to another tenant's vault outright.
var azureSteeringKeys = map[string]struct{}{
	azurekeyvault.ConfigVaultURL:       {},
	azurekeyvault.ConfigAuthMethod:     {},
	azurekeyvault.ConfigClientID:       {},
	azurekeyvault.ConfigTenantID:       {},
	azurekeyvault.ConfigTokenFilePath:  {},
	azurekeyvault.ConfigLabelAllowlist: {},
	azurekeyvault.ConfigIncludeManaged: {},
	azurekeyvault.ConfigAllowBinary:    {},
}

// AzureKeyVaultResolver builds an Azure Key Vault provider from agent
// env plus the narrow slice of the job payload that may only narrow
// what the agent reaches.
func AzureKeyVaultResolver(ctx context.Context) ProviderResolver {
	return func(providerType string, config map[string]any) (providers.Provider, error) {
		if providerType != azurekeyvault.Kind {
			return nil, fmt.Errorf("azure-kv resolver received providerType=%q", providerType)
		}
		merged, err := mergeAzureConfig(config)
		if err != nil {
			return nil, err
		}
		return azurekeyvault.New(ctx, merged)
	}
}

func mergeAzureConfig(payload map[string]any) (providers.Config, error) {
	out := providers.Config{}

	setIfEnv := func(key, env string) {
		if v := os.Getenv(env); v != "" {
			out[key] = v
		}
	}
	setIfEnv(azurekeyvault.ConfigVaultURL, EnvAzureVaultURL)
	setIfEnv(azurekeyvault.ConfigAuthMethod, EnvAzureAuthMethod)
	setIfEnv(azurekeyvault.ConfigClientID, EnvAzureClientID)
	setIfEnv(azurekeyvault.ConfigTenantID, EnvAzureTenantID)
	setIfEnv(azurekeyvault.ConfigIncludeManaged, EnvAzureIncludeManaged)
	setIfEnv(azurekeyvault.ConfigAllowBinary, EnvAzureAllowBinary)

	if allow := splitList(os.Getenv(EnvAzureLabelAllowlist)); len(allow) > 0 {
		out[azurekeyvault.ConfigLabelAllowlist] = allow
	}

	var envFilter map[string]string
	if raw := os.Getenv(EnvAzureTagFilter); raw != "" {
		if err := json.Unmarshal([]byte(raw), &envFilter); err != nil {
			return nil, fmt.Errorf("azure-kv: %s must be a JSON object of {tag: value} pairs: %w", EnvAzureTagFilter, err)
		}
	}

	var payloadFilter map[string]string
	for k, v := range payload {
		switch {
		case isKey(azureCredentialKeys, k):
			return nil, fmt.Errorf("azure-kv: %q MUST NOT be passed via job payload (use workload or managed identity)", k)
		case isKey(azureSteeringKeys, k):
			return nil, fmt.Errorf("azure-kv: connection-steering key %q MUST NOT be passed via job payload (pinned from agent env)", k)
		case k == azurekeyvault.ConfigTagFilter:
			pf, err := payloadStringMap("azure-kv", "tag", v)
			if err != nil {
				return nil, err
			}
			payloadFilter = pf
		default:
			return nil, fmt.Errorf("azure-kv: key %q is not accepted in the job payload", k)
		}
	}

	merged, err := mergeNarrowingFilters("azure-kv", EnvAzureTagFilter, "tag", envFilter, payloadFilter)
	if err != nil {
		return nil, err
	}
	if len(merged) > 0 {
		out[azurekeyvault.ConfigTagFilter] = merged
	}

	if !hasKey(out, azurekeyvault.ConfigVaultURL) {
		return nil, errors.New("azure-kv: vault URL not configured — set SB_AZURE_VAULT_URL")
	}
	return out, nil
}

// Env vars the AWS Parameter Store resolver consults. They carry their
// own SB_AWS_PS_ prefix rather than sharing the aws-sm ones, because
// endpoint is per-service: a VPC endpoint for Secrets Manager is not the
// one for Systems Manager, so folding them together would quietly send
// one service's traffic to the other's endpoint.
//
// Credentials come from the standard AWS SDK chain (IRSA, instance role,
// AWS_* env, shared profile), the same as aws-sm. There is no credential
// env var of ours.
const (
	EnvAWSPSRegion         = "SB_AWS_PS_REGION"
	EnvAWSPSRoleArn        = "SB_AWS_PS_ROLE_ARN"
	EnvAWSPSEndpoint       = "SB_AWS_PS_ENDPOINT"
	EnvAWSPSPathPrefix     = "SB_AWS_PS_PATH_PREFIX"
	EnvAWSPSRecursive      = "SB_AWS_PS_RECURSIVE"
	EnvAWSPSTags           = "SB_AWS_PS_TAGS"
	EnvAWSPSTagFilter      = "SB_AWS_PS_TAG_FILTER"
	EnvAWSPSLabelAllowlist = "SB_AWS_PS_LABEL_ALLOWLIST"
	EnvAWSPSTier           = "SB_AWS_PS_TIER"
	EnvAWSPSKMSKeyID       = "SB_AWS_PS_KMS_KEY_ID"
	EnvAWSPSAllowPlaintext = "SB_AWS_PS_ALLOW_PLAINTEXT"
)

// awsPSCredentialKeys are credential literals. The connector takes none
// of them, but refusing the likely names closes the door before a future
// core change opens it.
var awsPSCredentialKeys = map[string]struct{}{
	"awsAccessKeyID":     {},
	"awsSecretAccessKey": {},
	"awsSessionToken":    {},
	"accessKeyID":        {},
	"secretAccessKey":    {},
	"sessionToken":       {},
	"credentials":        {},
}

// awsPSSteeringKeys name where the agent connects, what it may reach, or
// what safety it is willing to give up.
//
// pathPrefix is the one that matters most. Parameter Store names form a
// path hierarchy, and the prefix is the enumeration boundary the
// connector enforces on every ref; a payload that could set it would let
// a requester read another tenant's tree outright.
//
// allowPlaintext belongs here too, even though it steers nothing. It
// permits overwriting a String parameter, which leaves the value
// readable to anyone with ssm:GetParameter. That is an operator's
// decision to make, never a requester's.
var awsPSSteeringKeys = map[string]struct{}{
	awsparameterstore.ConfigRegion:         {},
	awsparameterstore.ConfigRoleArn:        {},
	awsparameterstore.ConfigEndpoint:       {},
	awsparameterstore.ConfigPathPrefix:     {},
	awsparameterstore.ConfigRecursive:      {},
	awsparameterstore.ConfigTags:           {},
	awsparameterstore.ConfigLabelAllowlist: {},
	awsparameterstore.ConfigTier:           {},
	awsparameterstore.ConfigKMSKeyID:       {},
	awsparameterstore.ConfigAllowPlaintext: {},
}

// AWSParameterStoreResolver builds a Parameter Store provider from agent
// env plus the narrow slice of the job payload that may only narrow what
// the agent reaches.
func AWSParameterStoreResolver(ctx context.Context) ProviderResolver {
	return func(providerType string, config map[string]any) (providers.Provider, error) {
		if providerType != awsparameterstore.Kind {
			return nil, fmt.Errorf("aws-ps resolver received providerType=%q", providerType)
		}
		merged, err := mergeAWSPSConfig(config)
		if err != nil {
			return nil, err
		}
		return awsparameterstore.New(ctx, merged)
	}
}

func mergeAWSPSConfig(payload map[string]any) (providers.Config, error) {
	out := providers.Config{}

	setIfEnv := func(key, env string) {
		if v := os.Getenv(env); v != "" {
			out[key] = v
		}
	}
	setIfEnv(awsparameterstore.ConfigRegion, EnvAWSPSRegion)
	setIfEnv(awsparameterstore.ConfigRoleArn, EnvAWSPSRoleArn)
	setIfEnv(awsparameterstore.ConfigEndpoint, EnvAWSPSEndpoint)
	setIfEnv(awsparameterstore.ConfigPathPrefix, EnvAWSPSPathPrefix)
	setIfEnv(awsparameterstore.ConfigRecursive, EnvAWSPSRecursive)
	setIfEnv(awsparameterstore.ConfigTags, EnvAWSPSTags)
	setIfEnv(awsparameterstore.ConfigTier, EnvAWSPSTier)
	setIfEnv(awsparameterstore.ConfigKMSKeyID, EnvAWSPSKMSKeyID)
	setIfEnv(awsparameterstore.ConfigAllowPlaintext, EnvAWSPSAllowPlaintext)

	if allow := splitList(os.Getenv(EnvAWSPSLabelAllowlist)); len(allow) > 0 {
		out[awsparameterstore.ConfigLabelAllowlist] = allow
	}

	var envFilter map[string]string
	if raw := os.Getenv(EnvAWSPSTagFilter); raw != "" {
		if err := json.Unmarshal([]byte(raw), &envFilter); err != nil {
			return nil, fmt.Errorf("aws-ps: %s must be a JSON object of {tag: value} pairs: %w", EnvAWSPSTagFilter, err)
		}
	}

	var payloadFilter map[string]string
	for k, v := range payload {
		switch {
		case isKey(awsPSCredentialKeys, k):
			return nil, fmt.Errorf("aws-ps: %q MUST NOT be passed via job payload (use the SDK credential chain)", k)
		case isKey(awsPSSteeringKeys, k):
			return nil, fmt.Errorf("aws-ps: connection-steering key %q MUST NOT be passed via job payload (pinned from agent env)", k)
		case k == awsparameterstore.ConfigTagFilter:
			pf, err := payloadStringMap("aws-ps", "tag", v)
			if err != nil {
				return nil, err
			}
			payloadFilter = pf
		default:
			return nil, fmt.Errorf("aws-ps: key %q is not accepted in the job payload", k)
		}
	}

	merged, err := mergeNarrowingFilters("aws-ps", EnvAWSPSTagFilter, "tag", envFilter, payloadFilter)
	if err != nil {
		return nil, err
	}
	if len(merged) > 0 {
		out[awsparameterstore.ConfigTagFilter] = merged
	}

	if !hasKey(out, awsparameterstore.ConfigRegion) {
		return nil, errors.New("aws-ps: region not configured — set SB_AWS_PS_REGION")
	}
	// The connector requires this too, but failing here names the env
	// var an operator actually sets rather than the config key.
	if !hasKey(out, awsparameterstore.ConfigPathPrefix) {
		return nil, errors.New("aws-ps: path prefix not configured — set SB_AWS_PS_PATH_PREFIX; without it a list would enumerate every parameter in the account")
	}
	return out, nil
}
