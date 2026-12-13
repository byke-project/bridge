package relay

import (
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func noFiles(string) ([]byte, error) { return nil, os.ErrNotExist }

func TestCredentialsFromTheEnvironment(t *testing.T) {
	files := map[string]string{"/run/secrets/llm": "sk-fake-llm-0123456789\n", "/run/secrets/erp-ca.pem": testCA(t)}
	read := func(p string) ([]byte, error) {
		if v, ok := files[p]; ok {
			return []byte(v), nil
		}
		return nil, errors.New("no such file")
	}
	got, err := SecretsFromEnv(envOf(map[string]string{
		"BYKE_BRIDGE_SECRETS":                          " ERP_TOKEN , LLM ",
		"BYKE_BRIDGE_SECRET_ERP_TOKEN":                 "Bearer fake-erp-0123456789",
		"BYKE_BRIDGE_SECRET_ERP_TOKEN_HOSTS":           "ERP.internal:443, http://10.0.0.5:8080",
		"BYKE_BRIDGE_SECRET_ERP_TOKEN_HEADERS":         "X-ERP-Key",
		"BYKE_BRIDGE_SECRET_ERP_TOKEN_CA_FILE":         "/run/secrets/erp-ca.pem",
		"BYKE_BRIDGE_SECRET_ERP_TOKEN_PATHS":           "GET /api/*, post /api/orders",
		"BYKE_BRIDGE_SECRET_ERP_TOKEN_RPM":             "60",
		"BYKE_BRIDGE_SECRET_LLM_FILE":                  "/run/secrets/llm",
		"BYKE_BRIDGE_SECRET_LLM_HOSTS":                 "api.llm.example:443",
		"BYKE_BRIDGE_SECRET_LLM_MODELS":                "small, large",
		"BYKE_BRIDGE_SECRET_LLM_TOKENS_PER_DAY":        "5000000",
		"BYKE_BRIDGE_SECRET_NOT_LISTED_IS_IGNORED_TOO": "x",
	}), read)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "ERP_TOKEN" || got[0].RPM != 60 || got[1].Value != "sk-fake-llm-0123456789" ||
		got[1].TokensPerDay != 5000000 || strings.Join(got[1].Models, "|") != "small|large" {
		t.Fatalf("read: %+v", got)
	}
	held, infos, err := compileSecrets(got)
	if err != nil {
		t.Fatal(err)
	}
	erp := infos[0]
	if strings.Join(erp.Hosts, ",") != "ERP.internal:443,http://10.0.0.5:8080" || strings.Join(erp.Paths, ",") != "GET /api/*,POST /api/orders" ||
		infos[1].RPM != 120 || strings.Join(erp.Headers, ",") != "X-ERP-Key" || !erp.CA || infos[1].CA ||
		strings.Join(infos[1].Headers, ",") != "Authorization,X-API-Key,api-key" {
		t.Fatalf("described: %+v", infos)
	}
	h := held["ERP_TOKEN"]
	if !h.hosts["https://erp.internal:443"] || !h.hosts["http://10.0.0.5:8080"] || h.hosts["http://erp.internal:443"] {
		t.Fatalf("bindings: %v", h.hosts)
	}
	// The token of "<Scheme> <token>" is scrubbed too.
	if !contains(held["ERP_TOKEN"].scrub, "fake-erp-0123456789") {
		t.Fatalf("scrub forms: %q", held["ERP_TOKEN"].scrub)
	}
}

func TestBadCredentialSettingsStopTheRelayWithAClearError(t *testing.T) {
	base := func(extra map[string]string) map[string]string {
		m := map[string]string{
			"BYKE_BRIDGE_SECRETS":          "ERP",
			"BYKE_BRIDGE_SECRET_ERP":       "Bearer fake-erp-0123456789",
			"BYKE_BRIDGE_SECRET_ERP_HOSTS": "erp.internal:443",
		}
		for k, v := range extra {
			if v == "-" {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		return m
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"a bad name", base(map[string]string{"BYKE_BRIDGE_SECRETS": "ERP,bad-name"}), "not a credential's name"},
		{"no hosts", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_HOSTS": "-"}), "needs its hosts"},
		{"a host without a port", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_HOSTS": "erp.internal"}), "not host:port"},
		{"a wildcard host", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_HOSTS": "*.internal:443"}), "not host:port"},
		{"another scheme", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_HOSTS": "ftp://erp.internal:21"}), "other than http"},
		{"http without a port", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_HOSTS": "http://erp.internal"}), "not host:port"},
		{"a binding with a path", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_HOSTS": "http://erp.internal:80/api"}), "not host:port"},
		{"a bad header", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_HEADERS": "X Key"}), "not a header's name"},
		{"an unreadable authority", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_CA_FILE": "/x"}), "_CA_FILE could not be read"},
		{"names whose authority clash", base(map[string]string{"BYKE_BRIDGE_SECRETS": "ERP,ERP_CA"}), "BYKE_BRIDGE_SECRET_ERP_CA_FILE would set both"},
		{"no value", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP": "-"}), "has no value"},
		{"value and file", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_FILE": "/x"}), "not both"},
		{"an unreadable file", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP": "-", "BYKE_BRIDGE_SECRET_ERP_FILE": "/x"}), "could not be read"},
		{"a short value", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP": "short"}), "shorter than"},
		{"a line break", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP": "Bearer fake\nX-Evil: 1"}), "line break"},
		{"a bad rpm", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_RPM": "0"}), "_RPM"},
		{"a bad cap", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_TOKENS_PER_DAY": "lots"}), "_TOKENS_PER_DAY"},
		{"a bad path", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_PATHS": "/no-method"}), "METHOD /path"},
		{"a star mid-path", base(map[string]string{"BYKE_BRIDGE_SECRET_ERP_PATHS": "GET /a/*/b"}), "METHOD /path"},
		{"twice", base(map[string]string{"BYKE_BRIDGE_SECRETS": "ERP,ERP"}), "named twice"},
		{"names that clash", base(map[string]string{"BYKE_BRIDGE_SECRETS": "ERP,ERP_RPM",
			"BYKE_BRIDGE_SECRET_ERP_RPM": "60", "BYKE_BRIDGE_SECRET_ERP_RPM_HOSTS": "x:1"}), "clash"},
	} {
		_, err := SecretsFromEnv(envOf(tc.env), noFiles)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", tc.name, err, tc.want)
			continue
		}
		if strings.Contains(err.Error(), "fake-erp") {
			t.Errorf("%s: the error shows the value: %v", tc.name, err)
		}
	}
	// None named: none held, no error.
	if got, err := SecretsFromEnv(envOf(nil), noFiles); err != nil || len(got) != 0 {
		t.Fatalf("none: %v %v", got, err)
	}
	// New checks credentials given in code too.
	if _, err := New(Config{StateDir: t.TempDir(), Token: "t", Secrets: []Secret{{Name: "X", Value: "fake-value-123"}}}); err == nil ||
		!strings.Contains(err.Error(), "needs its hosts") {
		t.Fatalf("New: %v", err)
	}
}

func testCA(t *testing.T) string {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

func TestACredentialsAuthorityMustBePEM(t *testing.T) {
	_, err := SecretsFromEnv(envOf(map[string]string{"BYKE_BRIDGE_SECRETS": "ERP", "BYKE_BRIDGE_SECRET_ERP": fakeERP,
		"BYKE_BRIDGE_SECRET_ERP_HOSTS": "erp.internal:443", "BYKE_BRIDGE_SECRET_ERP_CA_FILE": "/ca"}),
		func(string) ([]byte, error) { return []byte("not a certificate"), nil })
	if err == nil || !strings.Contains(err.Error(), "not PEM certificates") {
		t.Fatalf("%v", err)
	}
}
