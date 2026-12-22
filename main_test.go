package webhooksignaturevalidation_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	webhooksignaturevalidation "github.com/Roshick/caddy-module-webhook-signature-validation"
)

type Middleware = webhooksignaturevalidation.Middleware

const testSecret = "my_super_secret"

func sign(payload string) string {
	mac := hmac.New(sha256.New, []byte(testSecret))
	mac.Write([]byte(payload))
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func provisioned(t *testing.T, m *Middleware) *Middleware {
	t.Helper()
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision: %v", err)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	return m
}

func serve(t *testing.T, m *Middleware, payload string, headers map[string]string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(payload))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()

	var forwardedBody string
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		b, _ := io.ReadAll(r.Body)
		forwardedBody = string(b)
		w.WriteHeader(http.StatusOK)
		return nil
	})

	if err := m.ServeHTTP(rec, req, next); err != nil {
		t.Fatalf("serve: %v", err)
	}
	return rec.Code, forwardedBody
}

func TestServeHTTP(t *testing.T) {
	t.Parallel()

	payload := `{"hello":"world"}`

	tests := []struct {
		name       string
		middleware *Middleware
		headers    map[string]string
		wantStatus int
	}{
		{
			"default header valid",
			&Middleware{Secret: testSecret},
			map[string]string{"X-Hub-Signature-256": sign(payload)},
			http.StatusOK,
		},
		{
			"default header invalid",
			&Middleware{Secret: testSecret},
			map[string]string{"X-Hub-Signature-256": "sha256=deadbeef"},
			http.StatusUnauthorized,
		},
		{"default header missing", &Middleware{Secret: testSecret}, nil, http.StatusUnauthorized},
		{
			"custom header valid",
			&Middleware{Secret: testSecret, HeaderName: "X-Signature-256"},
			map[string]string{"X-Signature-256": sign(payload)},
			http.StatusOK,
		},
		{
			"custom header ignores default header",
			&Middleware{Secret: testSecret, HeaderName: "X-Signature-256"},
			map[string]string{"X-Hub-Signature-256": sign(payload)},
			http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			status, body := serve(t, provisioned(t, tt.middleware), payload, tt.headers)
			if status != tt.wantStatus {
				t.Fatalf("status = %d, want %d", status, tt.wantStatus)
			}
			if status == http.StatusOK && body != payload {
				t.Fatalf("forwarded body = %q, want %q", body, payload)
			}
		})
	}
}

func TestUnmarshalCaddyfile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		input      string
		wantErr    bool
		wantSecret string
		wantHeader string
	}{
		{"secret only", `validate_webhook_signature s3cret`, false, "s3cret", ""},
		{"secret and header", `validate_webhook_signature s3cret X-Signature-256`, false, "s3cret", "X-Signature-256"},
		{"no args", `validate_webhook_signature`, true, "", ""},
		{"too many args", `validate_webhook_signature s3cret X-Signature-256 extra`, true, "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m Middleware
			err := m.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tt.input))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if m.Secret != tt.wantSecret || m.HeaderName != tt.wantHeader {
				t.Fatalf(
					"got secret=%q header=%q, want secret=%q header=%q",
					m.Secret,
					m.HeaderName,
					tt.wantSecret,
					tt.wantHeader,
				)
			}
		})
	}
}

func TestProvisionDefaultsHeader(t *testing.T) {
	t.Parallel()

	m := provisioned(t, &Middleware{Secret: testSecret})
	if m.HeaderName != "X-Hub-Signature-256" {
		t.Fatalf("header = %q, want %q", m.HeaderName, "X-Hub-Signature-256")
	}
}
