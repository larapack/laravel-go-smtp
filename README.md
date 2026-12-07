# Laravel Go SMTP

An SMTP mail transport for Laravel Go 0.2.0. It uses Laravel's MIME renderer for text, HTML, and attachments. To, CC, and BCC recipients are included in the SMTP envelope.

```sh
go get github.com/larapack/laravel-go-smtp
```

In the existing `Register` callback in `bootstrap/app.go`, register the transport before returning. Import `smtpmail "github.com/larapack/laravel-go-smtp"`.

```go
env := app.Env()
transport, err := smtpmail.New(smtpmail.Config{
    Host:     env.String("SMTP_HOST", ""),
    Username: env.String("SMTP_USERNAME", ""),
    Password: env.String("SMTP_PASSWORD", ""),
})
if err != nil {
    return err
}
app.Mailer("smtp", transport)
```

Set `MAIL_MAILER=smtp`, `MAIL_FROM_ADDRESS` and `SMTP_HOST`. Set `SMTP_USERNAME` and `SMTP_PASSWORD` if the relay requires SMTP PLAIN authentication.

| Security mode | Default port | Behavior |
| --- | --- | --- |
| `STARTTLS` (default) | 587 | Requires the relay to upgrade the connection before sending mail or credentials. |
| `ImplicitTLS` | 465 | Begins with TLS. |
| `Plaintext` | 25 | For trusted development relays. Authentication is disabled. |

Set `Port` to override the default. For local Mailpit, use `Host: "127.0.0.1", Port: 1025, Security: smtpmail.Plaintext`. For a private CA, supply a TLS configuration with the appropriate root certificates. SMTP sessions have a one-minute default timeout, configurable via `Config.Timeout`.

A 5xx authentication, envelope, or DATA rejection stops Laravel Go's queued mail from retrying, while a 4xx rejection can be retried. SMTP relays can accept a message even if the connection drops before the client receives confirmation. Applications should account for possible duplicate delivery on retry.

This package uses Go's standard SMTP client. Relays that advertise required EHLO extensions such as STARTTLS or SMTPUTF8 only in lowercase can be rejected as unsupported.

The package is MIT licensed and informed by Laravel Go's former in-tree SMTP transport. See [the upstream removal](https://github.com/laravel/go-framework/pull/117).
