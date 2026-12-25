package envscrub

import (
	"strings"
	"testing"
)

func TestBuildScrubsSecretsAndInjectsProxy(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "super-secret")
	t.Setenv("GITHUB_TOKEN", "ghp_secret")
	t.Setenv("CUSTOM_ALLOWED_VAR", "keep-me")
	t.Setenv("PATH", "/usr/bin:/bin")

	env := Build([]string{"CUSTOM_ALLOWED_VAR"}, "http://127.0.0.1:41234", "/tmp/priv-tmp", map[string]string{
		"_INTERNAL": "1",
	})

	m := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			m[k] = v
		}
	}

	if _, leaked := m["AWS_SECRET_ACCESS_KEY"]; leaked {
		t.Error("AWS_SECRET_ACCESS_KEY was not scrubbed")
	}
	if _, leaked := m["GITHUB_TOKEN"]; leaked {
		t.Error("GITHUB_TOKEN was not scrubbed")
	}
	if m["CUSTOM_ALLOWED_VAR"] != "keep-me" {
		t.Errorf("expected CUSTOM_ALLOWED_VAR=keep-me, got %q", m["CUSTOM_ALLOWED_VAR"])
	}
	if m["HTTPS_PROXY"] != "http://127.0.0.1:41234" || m["NODE_USE_ENV_PROXY"] != "1" {
		t.Errorf("proxy env not injected properly: %v", m)
	}
	if m["TMPDIR"] != "/tmp/priv-tmp" {
		t.Errorf("expected TMPDIR=/tmp/priv-tmp, got %q", m["TMPDIR"])
	}
	if m["_INTERNAL"] != "1" {
		t.Errorf("expected _INTERNAL=1, got %q", m["_INTERNAL"])
	}
}
