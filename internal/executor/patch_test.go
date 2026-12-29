package executor_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/secrets-bridge/agent/internal/client"
	"github.com/secrets-bridge/agent/internal/executor"
	"github.com/secrets-bridge/core/providers"
)

// --- fakes ----------------------------------------------------------

type fakeWrapClient struct {
	values  map[string]string // wrap_id -> plaintext
	keyName map[string]string // wrap_id -> key_name
	err     error
	calls   []string
}

func (f *fakeWrapClient) GetWrap(_ context.Context, _, _, wrapID string, _, _ []byte) (*client.Wrap, error) {
	f.calls = append(f.calls, wrapID)
	if f.err != nil {
		return nil, f.err
	}
	v, ok := f.values[wrapID]
	if !ok {
		return nil, client.ErrNotFound
	}
	return &client.Wrap{
		WrapID:    wrapID,
		KeyName:   f.keyName[wrapID],
		Plaintext: []byte(v),
	}, nil
}

type fakeProvider struct {
	mu        sync.Mutex
	existing  []byte
	getErr    error
	putErr    error
	putCalls  []putCall
	putReturn providers.SecretVersion
}

type putCall struct {
	ref   providers.SecretRef
	value []byte
}

func (p *fakeProvider) GetValue(_ context.Context, _ providers.SecretRef) (providers.SecretValue, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.getErr != nil {
		return providers.SecretValue{}, p.getErr
	}
	if p.existing == nil {
		return providers.SecretValue{}, providers.ErrNotFound
	}
	return providers.SecretValue{Bytes: append([]byte(nil), p.existing...), ContentType: "application/json"}, nil
}

func (p *fakeProvider) PutValue(_ context.Context, ref providers.SecretRef, v providers.SecretValue, _ providers.PutOptions) (providers.SecretVersion, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.putErr != nil {
		return providers.SecretVersion{}, p.putErr
	}
	cp := append([]byte(nil), v.Bytes...)
	p.putCalls = append(p.putCalls, putCall{ref: ref, value: cp})
	p.existing = cp
	return p.putReturn, nil
}

func (p *fakeProvider) GetMetadata(context.Context, providers.SecretRef) (providers.SecretMetadata, error) {
	return providers.SecretMetadata{}, errors.New("not used by patch executor")
}
func (p *fakeProvider) ListMetadata(context.Context, providers.ProviderScope) ([]providers.SecretMetadata, error) {
	return nil, errors.New("not used by patch executor")
}

func resolverReturning(p providers.Provider) executor.ProviderResolver {
	return func(string, map[string]any) (providers.Provider, error) { return p, nil }
}

// --- tests ----------------------------------------------------------

func TestPatchExecutor_HappyPath_NewBundle(t *testing.T) {
	fp := &fakeProvider{} // no existing bundle
	wc := &fakeWrapClient{
		values: map[string]string{
			"wrap-1": "hunter2",
			"wrap-2": "billing-svc",
		},
		keyName: map[string]string{
			"wrap-1": "DB_PASSWORD",
			"wrap-2": "DB_USER",
		},
	}
	exec := executor.PatchExecutor{
		AgentID:         "agent-x",
		AgentSecret:     "secret-x",
		AgentPublicKey:  make([]byte, 32),
		AgentPrivateKey: make([]byte, 32),
		Client:          wc,
		ResolveProvider: resolverReturning(fp),
	}

	job := &client.Job{
		ID:      "job-1",
		JobType: "patch",
		Payload: map[string]any{
			"target_provider_type": "vault",
			"target_secret_ref":    "secret/data/billing/prod/db",
			"wraps": []any{
				map[string]any{"wrap_id": "wrap-1", "key_name": "DB_PASSWORD"},
				map[string]any{"wrap_id": "wrap-2", "key_name": "DB_USER"},
			},
		},
	}

	out := exec.Execute(t.Context(), job)
	if out.Status != client.StatusSucceeded {
		t.Fatalf("status=%q error=%q want succeeded", out.Status, out.Error)
	}
	if len(fp.putCalls) != 1 {
		t.Fatalf("PutValue calls=%d want 1", len(fp.putCalls))
	}
	var got map[string]string
	if err := json.Unmarshal(fp.putCalls[0].value, &got); err != nil {
		t.Fatalf("PutValue body not JSON: %v", err)
	}
	if got["DB_PASSWORD"] != "hunter2" || got["DB_USER"] != "billing-svc" {
		t.Fatalf("bundle = %v want both keys", got)
	}
}

func TestPatchExecutor_HappyPath_MergesWithExisting(t *testing.T) {
	// Existing bundle has API_KEY which our patch doesn't touch. After
	// the executor runs, both API_KEY (untouched) and DB_PASSWORD (new)
	// must be present.
	fp := &fakeProvider{existing: []byte(`{"API_KEY":"keep-me"}`)}
	wc := &fakeWrapClient{
		values:  map[string]string{"wrap-1": "rotated-pw"},
		keyName: map[string]string{"wrap-1": "DB_PASSWORD"},
	}
	exec := executor.PatchExecutor{
		AgentID: "a", AgentSecret: "s", Client: wc,
		AgentPublicKey:  make([]byte, 32),
		AgentPrivateKey: make([]byte, 32),
		ResolveProvider: resolverReturning(fp),
	}
	job := &client.Job{Payload: map[string]any{
		"target_provider_type": "vault",
		"target_secret_ref":    "secret/data/x",
		"wraps":                []any{map[string]any{"wrap_id": "wrap-1", "key_name": "DB_PASSWORD"}},
	}}
	out := exec.Execute(t.Context(), job)
	if out.Status != client.StatusSucceeded {
		t.Fatalf("status: %q err: %q", out.Status, out.Error)
	}
	var got map[string]string
	_ = json.Unmarshal(fp.putCalls[0].value, &got)
	if got["API_KEY"] != "keep-me" {
		t.Fatalf("API_KEY clobbered: %v", got)
	}
	if got["DB_PASSWORD"] != "rotated-pw" {
		t.Fatalf("DB_PASSWORD not written: %v", got)
	}
}

func TestPatchExecutor_WrapFetchFails_NoPutValue(t *testing.T) {
	fp := &fakeProvider{}
	wc := &fakeWrapClient{err: client.ErrWrapGone}
	exec := executor.PatchExecutor{
		AgentID: "a", AgentSecret: "s", Client: wc,
		AgentPublicKey:  make([]byte, 32),
		AgentPrivateKey: make([]byte, 32),
		ResolveProvider: resolverReturning(fp),
	}
	job := &client.Job{Payload: map[string]any{
		"target_provider_type": "vault",
		"target_secret_ref":    "secret/data/x",
		"wraps":                []any{map[string]any{"wrap_id": "wrap-1", "key_name": "X"}},
	}}
	out := exec.Execute(t.Context(), job)
	if out.Status != client.StatusFailed {
		t.Fatalf("status: %q", out.Status)
	}
	if !strings.Contains(out.Error, "fetch wrap") {
		t.Fatalf("error doesn't mention fetch wrap: %q", out.Error)
	}
	if len(fp.putCalls) != 0 {
		t.Fatalf("PutValue called %d times on fetch failure", len(fp.putCalls))
	}
}

func TestPatchExecutor_ProviderPutFails_PropagatesError(t *testing.T) {
	fp := &fakeProvider{putErr: errors.New("cas conflict")}
	wc := &fakeWrapClient{
		values:  map[string]string{"w": "v"},
		keyName: map[string]string{"w": "K"},
	}
	exec := executor.PatchExecutor{
		AgentID: "a", AgentSecret: "s", Client: wc,
		AgentPublicKey:  make([]byte, 32),
		AgentPrivateKey: make([]byte, 32),
		ResolveProvider: resolverReturning(fp),
	}
	job := &client.Job{Payload: map[string]any{
		"target_provider_type": "vault",
		"target_secret_ref":    "secret/data/x",
		"wraps":                []any{map[string]any{"wrap_id": "w", "key_name": "K"}},
	}}
	out := exec.Execute(t.Context(), job)
	if out.Status != client.StatusFailed {
		t.Fatalf("status: %q", out.Status)
	}
	if !strings.Contains(out.Error, "cas conflict") {
		t.Fatalf("error doesn't propagate provider error: %q", out.Error)
	}
}

func TestPatchExecutor_PayloadValidation(t *testing.T) {
	exec := executor.PatchExecutor{
		AgentID: "a", AgentSecret: "s",
		AgentPublicKey:  make([]byte, 32),
		AgentPrivateKey: make([]byte, 32),
		Client:          &fakeWrapClient{},
		ResolveProvider: resolverReturning(&fakeProvider{}),
	}
	cases := []struct {
		name string
		p    map[string]any
		want string
	}{
		{
			"missing provider type",
			map[string]any{"target_secret_ref": "x", "wraps": []any{map[string]any{"wrap_id": "w"}}},
			"target_provider_type",
		},
		{
			"missing secret ref",
			map[string]any{"target_provider_type": "vault", "wraps": []any{map[string]any{"wrap_id": "w"}}},
			"target_secret_ref",
		},
		{
			"empty wraps",
			map[string]any{"target_provider_type": "vault", "target_secret_ref": "x", "wraps": []any{}},
			"wraps array empty",
		},
		{
			"wrap missing id",
			map[string]any{"target_provider_type": "vault", "target_secret_ref": "x", "wraps": []any{map[string]any{"key_name": "K"}}},
			"wrap_id empty",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := exec.Execute(t.Context(), &client.Job{Payload: tc.p})
			if out.Status != client.StatusFailed {
				t.Fatalf("status: %q", out.Status)
			}
			if !strings.Contains(out.Error, tc.want) {
				t.Fatalf("error %q does not contain %q", out.Error, tc.want)
			}
		})
	}
}

func TestRouter_DispatchesByJobType(t *testing.T) {
	patchCalled := false
	r := executor.Router{
		ByType: map[string]executor.Executor{
			"patch": executorFunc(func(ctx context.Context, job *client.Job) client.JobOutcome {
				patchCalled = true
				return client.JobOutcome{Status: client.StatusSucceeded}
			}),
		},
	}
	if out := r.Execute(t.Context(), &client.Job{JobType: "patch"}); !patchCalled || out.Status != client.StatusSucceeded {
		t.Fatalf("patch called=%v status=%q want patch dispatched", patchCalled, out.Status)
	}
	patchCalled = false
	out := r.Execute(t.Context(), &client.Job{JobType: "sync"})
	if patchCalled || out.Status != client.StatusFailed {
		t.Fatalf("for sync job: patch=%v status=%q want failed without dispatch", patchCalled, out.Status)
	}
}

func TestRouter_NoMatch_Fails(t *testing.T) {
	r := executor.Router{}
	out := r.Execute(t.Context(), &client.Job{JobType: "weird"})
	if out.Status != client.StatusFailed {
		t.Fatalf("status: %q", out.Status)
	}
	if !strings.Contains(out.Error, "weird") {
		t.Fatalf("error %q does not mention the job_type", out.Error)
	}
}

// executorFunc adapts a plain func into an Executor for table tests.
type executorFunc func(ctx context.Context, job *client.Job) client.JobOutcome

func (f executorFunc) Execute(ctx context.Context, job *client.Job) client.JobOutcome {
	return f(ctx, job)
}

// --- agent#72: a patch must not change the type of untouched keys -----

// patchOneKey runs a patch that sets a single key, against whatever the
// provider currently holds, and returns the bytes written.
func patchOneKey(t *testing.T, existing []byte, key, value string) (client.JobOutcome, *fakeProvider) {
	t.Helper()
	fp := &fakeProvider{existing: existing}
	wc := &fakeWrapClient{
		values:  map[string]string{"wrap-1": value},
		keyName: map[string]string{"wrap-1": key},
	}
	exec := executor.PatchExecutor{
		AgentID: "a", AgentSecret: "s", Client: wc,
		AgentPublicKey:  make([]byte, 32),
		AgentPrivateKey: make([]byte, 32),
		ResolveProvider: resolverReturning(fp),
	}
	job := &client.Job{
		ID: "job-1", JobType: "patch",
		Payload: map[string]any{
			"target_provider_type": "vault",
			"target_secret_ref":    "secret/data/app/config",
			"wraps":                []any{map[string]any{"wrap_id": "wrap-1", "key_name": key}},
		},
	}
	return exec.Execute(t.Context(), job), fp
}

// Decoding into map[string]any and re-encoding turned 5432 into "5432",
// true into "true", a list into its own JSON text and null into the
// string "null". An app reading a number or a boolean could fail on its
// next restart with nothing reporting a problem.
func TestPatchExecutor_PreservesUntouchedValueTypes(t *testing.T) {
	before := `{"name":"old","port":5432,"tls":true,"hosts":["a","b"],` +
		`"nested":{"x":1,"y":[2,3]},"nothing":null,"text":"stays"}`

	out, fp := patchOneKey(t, []byte(before), "name", "new")
	if out.Status != client.StatusSucceeded {
		t.Fatalf("status=%q error=%q", out.Status, out.Error)
	}
	if len(fp.putCalls) != 1 {
		t.Fatalf("PutValue calls=%d want 1", len(fp.putCalls))
	}

	var got map[string]json.RawMessage
	if err := json.Unmarshal(fp.putCalls[0].value, &got); err != nil {
		t.Fatalf("written bundle is not a JSON object: %v", err)
	}
	for _, c := range []struct{ key, want string }{
		{"port", `5432`},
		{"tls", `true`},
		{"hosts", `["a","b"]`},
		{"nested", `{"x":1,"y":[2,3]}`},
		{"nothing", `null`},
		{"text", `"stays"`},
	} {
		if string(got[c.key]) != c.want {
			t.Errorf("key %q = %s, want %s (an untouched key changed type)", c.key, got[c.key], c.want)
		}
	}
	if string(got["name"]) != `"new"` {
		t.Errorf("the patched key = %s, want \"new\"", got["name"])
	}
}

// Decoding through float64 silently corrupted integers past 2^53:
// 9007199254740993 was written back as 9007199254740992.
func TestPatchExecutor_PreservesLargeIntegersExactly(t *testing.T) {
	before := `{"name":"old","id":9007199254740993,"big":123456789012345678901234567890}`

	_, fp := patchOneKey(t, []byte(before), "name", "new")
	if len(fp.putCalls) != 1 {
		t.Fatalf("PutValue calls=%d want 1", len(fp.putCalls))
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(fp.putCalls[0].value, &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if string(got["id"]) != "9007199254740993" {
		t.Errorf("id = %s, want 9007199254740993 (lost precision through float64)", got["id"])
	}
	if string(got["big"]) != "123456789012345678901234567890" {
		t.Errorf("big = %s, want it unchanged", got["big"])
	}
}

// A value that is not a JSON object has no keys to merge into. The old
// code returned an empty map and carried on, replacing the whole secret
// with just the patched keys and reporting success.
func TestPatchExecutor_RefusesNonObjectValues(t *testing.T) {
	cases := map[string]string{
		"plain text":  "hunter2",
		"json string": `"hunter2"`,
		"json list":   `["a","b"]`,
		"json null":   `null`,
		"json number": `5432`,
		"json bool":   `true`,
		"empty":       ``,
	}
	for name, existing := range cases {
		t.Run(name, func(t *testing.T) {
			out, fp := patchOneKey(t, []byte(existing), "name", "new")
			if out.Status == client.StatusSucceeded {
				t.Fatalf("status succeeded; the original value would have been replaced by the patched keys alone")
			}
			if len(fp.putCalls) != 0 {
				t.Fatalf("PutValue ran %d times; a refused patch must not write", len(fp.putCalls))
			}
			if !strings.Contains(out.Error, "not a JSON object") {
				t.Fatalf("error = %q, want it to name the reason", out.Error)
			}
			// The error must never carry any part of the value, and
			// encoding/json quotes the offending input in its own
			// errors, so the unmarshal error can never be wrapped.
			if existing != "" && strings.Contains(out.Error, existing) {
				t.Fatalf("error leaked the value: %q", out.Error)
			}
			if strings.Contains(out.Error, "hunter2") || strings.Contains(out.Error, "new") {
				t.Fatalf("error leaked a value: %q", out.Error)
			}
		})
	}
}

// A secret that does not exist yet has nothing to preserve, so the
// refusal must not block a first write.
func TestPatchExecutor_MissingSecretStillCreates(t *testing.T) {
	out, fp := patchOneKey(t, nil, "name", "new")
	if out.Status != client.StatusSucceeded {
		t.Fatalf("status=%q error=%q want succeeded for a new secret", out.Status, out.Error)
	}
	if len(fp.putCalls) != 1 {
		t.Fatalf("PutValue calls=%d want 1", len(fp.putCalls))
	}
}

// A patched value is JSON-encoded, so a quote or a backslash in a
// password cannot break the bundle.
func TestPatchExecutor_EscapesAwkwardPatchedValues(t *testing.T) {
	awkward := `pa"ss\word	with
newline`
	_, fp := patchOneKey(t, []byte(`{"other":1}`), "DB_PASSWORD", awkward)
	if len(fp.putCalls) != 1 {
		t.Fatalf("PutValue calls=%d want 1", len(fp.putCalls))
	}
	// map[string]json.RawMessage, not map[string]string: `other` is
	// still a number, which is the whole point of the fix.
	var got map[string]json.RawMessage
	if err := json.Unmarshal(fp.putCalls[0].value, &got); err != nil {
		t.Fatalf("an awkward value broke the bundle: %v", err)
	}
	var pw string
	if err := json.Unmarshal(got["DB_PASSWORD"], &pw); err != nil {
		t.Fatalf("the patched value is not a JSON string: %v", err)
	}
	if pw != awkward {
		t.Fatalf("value round-tripped as %q, want %q", pw, awkward)
	}
	if string(got["other"]) != "1" {
		t.Fatalf("other = %s, want the number 1", got["other"])
	}
}
