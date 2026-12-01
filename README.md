# Caddy Webhook Signature Validation Module

This Caddy handler module validates HMAC-SHA256 signed webhook payloads using a shared secret. It works for GitHub and any sender using the same scheme (`sha256=<hex>` in a request header), e.g. Spacelift. Requests with a missing or invalid signature are rejected with `401`; valid requests are passed on with the body intact.

## Directive

```caddyfile
validate_webhook_signature <secret> [<signature_header_name>]
```

- `<secret>`: the shared webhook secret.
- `<signature_header_name>` (optional): the header carrying the signature. Defaults to `X-Hub-Signature-256` (GitHub).

In JSON config, the handler is `webhook_signature_validation` with the fields `secret` and `header_name`.

## Installation

1. Install [xcaddy](https://github.com/caddyserver/xcaddy):

    ```bash
    go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
    ```

2. Build Caddy with this module:

    ```bash
    xcaddy build --with github.com/Roshick/caddy-module-webhook-signature-validation
    ```

## Example

```caddyfile
{
    order validate_webhook_signature before basic_auth
}

:80 {
    handle_path /github {
        validate_webhook_signature {$GITHUB_WEBHOOK_SECRET}
        reverse_proxy http://localhost:8080
    }

    handle_path /spacelift {
        validate_webhook_signature {$SPACELIFT_WEBHOOK_SECRET} X-Signature-256
        reverse_proxy http://localhost:8081
    }
}
```

## Migrating from `caddy-module-github-webhook-validation-payload`

- Module path: `github.com/Roshick/caddy-module-github-webhook-validation-payload` → `github.com/Roshick/caddy-module-webhook-signature-validation`
- Directive: `validate_github_webhook_payload` → `validate_webhook_signature`
- Handler ID: `github_webhook_validation_payload` → `webhook_signature_validation`

## Contribution

Contributions are welcome! Please feel free to submit a pull request or open an issue.

## License

This project is licensed under the MIT License. See the `LICENSE` file for more details.
