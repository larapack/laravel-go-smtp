// Package smtp delivers Laravel Go mail through an SMTP relay.
package smtp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	stdsmtp "net/smtp"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/mail"
)

type Security string

const (
	STARTTLS    Security = "starttls"
	ImplicitTLS Security = "tls"
	Plaintext   Security = "plaintext"
)

type Config struct {
	Host string
	Port int
	// Security defaults to required STARTTLS. Use Plaintext only with a trusted development relay.
	Security Security
	Username string
	Password string
	// Timeout bounds the SMTP session and defaults to one minute.
	Timeout time.Duration
	// TLS optionally supplies a custom CA or other TLS settings. It is cloned by New.
	TLS *tls.Config
}

type Transport struct {
	config Config
}

var _ mail.Transport = (*Transport)(nil)

func New(config Config) (*Transport, error) {
	if strings.TrimSpace(config.Host) == "" {
		return nil, errors.New("smtp: host is required")
	}
	if config.Security == "" {
		config.Security = STARTTLS
	}
	switch config.Security {
	case STARTTLS, ImplicitTLS, Plaintext:
	default:
		return nil, errors.New("smtp: unknown security mode")
	}
	if config.Port == 0 {
		switch config.Security {
		case ImplicitTLS:
			config.Port = 465
		case STARTTLS:
			config.Port = 587
		case Plaintext:
			config.Port = 25
		}
	}
	if config.Port < 1 || config.Port > 65535 || config.Timeout < 0 {
		return nil, errors.New("smtp: invalid port or timeout")
	}
	if (config.Security == Plaintext && config.Username != "") || (config.Username == "" && config.Password != "") {
		return nil, errors.New("smtp: credentials require a username and TLS")
	}
	if config.Timeout == 0 {
		config.Timeout = time.Minute
	}
	if config.TLS == nil {
		config.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		config.TLS = config.TLS.Clone()
		if config.TLS.MinVersion < tls.VersionTLS12 {
			config.TLS.MinVersion = tls.VersionTLS12
		}
	}
	if config.TLS.ServerName == "" {
		config.TLS.ServerName = config.Host
	}
	return &Transport{config: config}, nil
}

func (t *Transport) Send(ctx context.Context, email *mail.Email) error {
	if email == nil || email.From.Email == "" || len(email.To)+len(email.CC)+len(email.BCC) == 0 {
		return errors.New("smtp: sender and at least one recipient are required")
	}
	message, err := email.MIME(ctx)
	if err != nil {
		return fmt.Errorf("smtp: render message: %w", err)
	}

	config := t.config
	ctx, cancel := context.WithTimeout(ctx, config.Timeout)
	defer cancel()
	address := net.JoinHostPort(config.Host, strconv.Itoa(config.Port))
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("smtp: dial relay: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("smtp: set relay deadline: %w", err)
	}

	session := conn
	if config.Security == ImplicitTLS {
		session = tls.Client(conn, config.TLS)
	}
	err = t.deliver(session, deadline, email, message)
	if err != nil && ctx.Err() != nil {
		var rejected *RejectedError
		if errors.As(err, &rejected) {
			return err
		}
		return fmt.Errorf("smtp: relay session: %w", ctx.Err())
	}
	return err
}

func (t *Transport) deliver(conn net.Conn, deadline time.Time, email *mail.Email, message []byte) error {
	config := t.config
	client, err := stdsmtp.NewClient(conn, config.Host)
	if err != nil {
		return fmt.Errorf("smtp: read relay greeting: %w", err)
	}
	if config.Security == STARTTLS {
		if supported, _ := client.Extension("STARTTLS"); !supported {
			return errors.New("smtp: relay does not advertise required STARTTLS")
		}
		if err := client.StartTLS(config.TLS); err != nil {
			return fmt.Errorf("smtp: negotiate STARTTLS: %w", err)
		}
	}
	recipients := slices.Concat(email.To, email.CC, email.BCC)
	addresses := slices.Concat([]mail.Address{email.From}, recipients, email.ReplyTo)
	if slices.ContainsFunc(addresses, func(address mail.Address) bool {
		return strings.IndexFunc(address.Email, func(r rune) bool { return r > 127 }) >= 0
	}) {
		if supported, _ := client.Extension("SMTPUTF8"); !supported {
			return errors.New("smtp: relay does not advertise SMTPUTF8 required by an email address")
		}
	}
	if config.Username != "" {
		auth := stdsmtp.PlainAuth("", config.Username, config.Password, config.Host)
		if err := client.Auth(auth); err != nil {
			if reply, ok := errors.AsType[*textproto.Error](err); ok {
				return &RejectedError{Command: "authentication", Code: reply.Code}
			}
			return errors.New("smtp: relay authentication failed")
		}
	}
	if err := client.Mail(email.From.Email); err != nil {
		return rejection("sender", err)
	}
	for _, recipient := range recipients {
		if err := client.Rcpt(recipient.Email); err != nil {
			return rejection("recipient", err)
		}
	}
	data, err := client.Data()
	if err != nil {
		return rejection("message", err)
	}
	if _, err := data.Write(message); err != nil {
		return fmt.Errorf("smtp: write message: %w", err)
	}
	if err := data.Close(); err != nil {
		return rejection("message", err)
	}
	// The message is accepted after DATA. A failed QUIT must not trigger a retry.
	quitDeadline := time.Now().Add(250 * time.Millisecond)
	if deadline.Before(quitDeadline) {
		quitDeadline = deadline
	}
	if err := conn.SetDeadline(quitDeadline); err == nil {
		_ = client.Quit()
	}
	return nil
}

// RejectedError reports the SMTP reply code for an authentication, envelope, or DATA rejection.
type RejectedError struct {
	Command string
	Code    int
}

func (e *RejectedError) Error() string {
	return fmt.Sprintf("smtp: relay rejected %s (SMTP %d)", e.Command, e.Code)
}

// Permanent allows Laravel Go's queued mail to stop retrying 5xx SMTP replies.
func (e *RejectedError) Permanent() bool { return e.Code >= 500 && e.Code < 600 }

func rejection(command string, err error) error {
	if reply, ok := errors.AsType[*textproto.Error](err); ok {
		return &RejectedError{Command: command, Code: reply.Code}
	}
	return fmt.Errorf("smtp: %s: %w", command, err)
}
