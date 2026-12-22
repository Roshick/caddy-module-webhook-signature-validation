package webhooksignaturevalidation

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

//nolint:gochecknoinits // Caddy modules must register themselves via a package-level init function.
func init() {
	caddy.RegisterModule(new(Middleware))
	httpcaddyfile.RegisterHandlerDirective("validate_webhook_signature", parseCaddyfile)
}

const defaultHeaderName = "X-Hub-Signature-256"

// Middleware implements an HTTP handler.
type Middleware struct {
	Secret string `json:"secret,omitempty"`
	// HeaderName is the request header carrying the signature. Defaults to X-Hub-Signature-256.
	HeaderName string `json:"header_name,omitempty"`
}

// CaddyModule returns the Caddy module information.
func (*Middleware) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.webhook_signature_validation",
		New: func() caddy.Module { return new(Middleware) },
	}
}

// Provision implements caddy.Provisioner.
func (m *Middleware) Provision(_ caddy.Context) error {
	if m.HeaderName == "" {
		m.HeaderName = defaultHeaderName
	}
	return nil
}

// Validate implements caddy.Validator.
func (m *Middleware) Validate() error {
	if m.Secret == "" {
		return fmt.Errorf("webhook secret is empty")
	}

	return nil
}

// ServeHTTP implements caddyhttp.MiddlewareHandler.
func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	var buffer bytes.Buffer
	r.Body = io.NopCloser(io.TeeReader(r.Body, &buffer))
	payloadBytes, err := io.ReadAll(r.Body)
	if err != nil {
		// bad request in case of payload error
		w.WriteHeader(http.StatusBadRequest)
		_, err = w.Write(nil)
		return err
	}
	r.Body = io.NopCloser(&buffer)

	actual := []byte(strings.TrimPrefix(r.Header.Get(m.HeaderName), "sha256="))

	mac := hmac.New(sha256.New, []byte(m.Secret))
	mac.Write(payloadBytes)
	expected := []byte(hex.EncodeToString(mac.Sum(nil)))

	if !hmac.Equal(actual, expected) {
		// unauthorized in case of invalid signature
		w.WriteHeader(http.StatusUnauthorized)
		_, err = w.Write(nil)
		return err
	}

	// pass to the next handler
	return next.ServeHTTP(w, r)
}

// UnmarshalCaddyfile implements caddyfile.Unmarshaler.
func (m *Middleware) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	// consume directive name
	d.Next()

	// require an argument
	if !d.NextArg() {
		return d.ArgErr()
	}

	m.Secret = d.Val()

	// optional signature header name
	if d.NextArg() {
		m.HeaderName = d.Val()
	}

	if d.NextArg() {
		return d.ArgErr()
	}

	return nil
}

// parseCaddyfile unmarshals tokens from h into a new Middleware.
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	m := new(Middleware)
	err := m.UnmarshalCaddyfile(h.Dispenser)
	return m, err
}

// Interface guards.
var (
	_ caddy.Provisioner           = (*Middleware)(nil)
	_ caddy.Validator             = (*Middleware)(nil)
	_ caddyhttp.MiddlewareHandler = (*Middleware)(nil)
	_ caddyfile.Unmarshaler       = (*Middleware)(nil)
)
