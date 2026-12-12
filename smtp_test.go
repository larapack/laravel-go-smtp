package smtp_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"

	smtp "github.com/larapack/laravel-go-smtp"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/mail"
)

func TestPackageRegistrationSendsThroughLaravelMailer(t *testing.T) {
	body := make(chan string, 1)
	host, port := relay(t, func(conn net.Conn) error {
		reader := textproto.NewReader(bufio.NewReader(conn))
		fmt.Fprint(conn, "220 test relay\r\n")
		var commands []string
		for {
			line, err := reader.ReadLine()
			if err != nil {
				return err
			}
			switch {
			case strings.HasPrefix(line, "EHLO "):
				fmt.Fprint(conn, "250 test relay\r\n")
			case strings.HasPrefix(line, "MAIL "), strings.HasPrefix(line, "RCPT "):
				commands = append(commands, line)
				fmt.Fprint(conn, "250 ok\r\n")
			case line == "DATA":
				if got := strings.Join(commands, "\n"); got != "MAIL FROM:<sender@example.test>\nRCPT TO:<to@example.test>" {
					return fmt.Errorf("unexpected SMTP envelope: %q", got)
				}
				fmt.Fprint(conn, "354 send message\r\n")
				message, err := reader.ReadDotBytes()
				if err != nil {
					return err
				}
				body <- string(message)
				fmt.Fprint(conn, "250 accepted\r\n")
				if err := expectCommand(reader, "QUIT"); err != nil {
					return err
				}
				fmt.Fprint(conn, "221 bye\r\n")
				return nil
			default:
				return fmt.Errorf("unexpected command %q", line)
			}
		}
	})
	transport, err := smtp.New(smtp.Config{Host: host, Port: port, Security: smtp.Plaintext})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Mail.Mailer = "smtp"
	cfg.Mail.FromAddress = "sender@example.test"
	cfg.Mail.FromName = "Audit"
	app, err := laravel.New(laravel.Options{
		Config: cfg,
		Env:    config.NewEnv(nil),
		Register: func(registrar *laravel.Registrar) error {
			registrar.Mailer("smtp", transport)
			return nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	err = mail.To(mail.Addr("to@example.test")).Send(app.Context(t.Context()), mail.Message{
		Subject: "registered",
		Text:    "sent through Laravel",
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-body:
		if !strings.Contains(got, "Subject: registered") || !strings.Contains(got, "sent through Laravel") {
			t.Fatalf("unexpected MIME message: %s", got)
		}
	default:
		t.Fatal("Laravel did not deliver a message to the SMTP relay")
	}
}

func TestDeliveryAndRejection(t *testing.T) {
	for _, status := range []int{250, 450, 550} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			commands := make(chan []string, 1)
			body := make(chan string, 1)
			host, port := relay(t, func(conn net.Conn) error {
				reader := textproto.NewReader(bufio.NewReader(conn))
				fmt.Fprint(conn, "220 test relay\r\n")
				var envelope []string
				for {
					line, err := reader.ReadLine()
					if err != nil {
						return err
					}
					switch {
					case strings.HasPrefix(line, "EHLO "):
						fmt.Fprint(conn, "250 test relay\r\n")
					case strings.HasPrefix(line, "MAIL "), strings.HasPrefix(line, "RCPT "):
						envelope = append(envelope, line)
						fmt.Fprint(conn, "250 ok\r\n")
					case line == "DATA":
						fmt.Fprint(conn, "354 send message\r\n")
						raw, err := reader.ReadDotBytes()
						if err != nil {
							return err
						}
						commands <- envelope
						body <- string(raw)
						fmt.Fprintf(conn, "%d delivery result\r\n", status)
						if status == 250 {
							if err := expectCommand(reader, "QUIT"); err != nil {
								return err
							}
							// A relay that never acknowledges QUIT must not delay successful delivery.
							_, err := reader.ReadLine()
							return nilIfClosed(err)
						}
						return nil
					default:
						return fmt.Errorf("unexpected command %q", line)
					}
				}
			})
			transport, err := smtp.New(smtp.Config{Host: host, Port: port, Security: smtp.Plaintext})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err = transport.Send(ctx, message())
			if status == 250 {
				if err != nil {
					t.Fatal(err)
				}
				if ctx.Err() != nil {
					t.Fatal("delivery waited for the session deadline")
				}
			} else if rejected, ok := errors.AsType[*smtp.RejectedError](err); !ok || rejected.Code != status || rejected.Permanent() != (status == 550) {
				t.Fatalf("unexpected delivery error: %v", err)
			}
			envelope := strings.Join(<-commands, "\n")
			for _, address := range []string{"sender@example.test", "to@example.test", "cc@example.test", "hidden@example.test"} {
				if !strings.Contains(envelope, "<"+address+">") {
					t.Errorf("missing envelope address %s", address)
				}
			}
			wire := <-body
			if strings.Contains(wire, "hidden@example.test") || !strings.Contains(wire, "Subject: audit") || !strings.Contains(wire, "hello SMTP") {
				t.Errorf("unexpected MIME message: %s", wire)
			}
		})
	}
}

func TestRequiresSTARTTLSByDefault(t *testing.T) {
	host, port := relay(t, func(conn net.Conn) error {
		fmt.Fprint(conn, "220 test relay\r\n")
		reader := bufio.NewReader(conn)
		if _, err := reader.ReadString('\n'); err != nil {
			return err
		}
		fmt.Fprint(conn, "250 test relay\r\n")
		if line, err := reader.ReadString('\n'); err == nil {
			return fmt.Errorf("sent a command without TLS: %q", line)
		}
		return nil
	})
	transport, err := smtp.New(smtp.Config{Host: host, Port: port, Username: "example"})
	if err != nil {
		t.Fatal(err)
	}
	if err := transport.Send(t.Context(), message()); err == nil || !strings.Contains(err.Error(), "required STARTTLS") {
		t.Fatalf("expected TLS failure, got %v", err)
	}
}

func TestTLSDelivery(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	certificate := fixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	fixture.Close()

	for _, security := range []smtp.Security{smtp.STARTTLS, smtp.ImplicitTLS} {
		t.Run(string(security), func(t *testing.T) {
			testTLSDelivery(t, security, certificate, roots, 235)
		})
	}
	for _, status := range []int{454, 535} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			testTLSDelivery(t, smtp.STARTTLS, certificate, roots, status)
		})
	}
}

func testTLSDelivery(t *testing.T, security smtp.Security, certificate tls.Certificate, roots *x509.CertPool, status int) {
	t.Helper()
	host, port := relay(t, func(conn net.Conn) error {
		if security == smtp.STARTTLS {
			reader := textproto.NewReader(bufio.NewReader(conn))
			fmt.Fprint(conn, "220 test relay\r\n")
			if err := expectCommand(reader, "EHLO "); err != nil {
				return err
			}
			fmt.Fprint(conn, "250-test relay\r\n250 STARTTLS\r\n")
			if err := expectCommand(reader, "STARTTLS"); err != nil {
				return err
			}
			fmt.Fprint(conn, "220 proceed\r\n")
		}
		secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}})
		if err := secure.Handshake(); err != nil {
			return err
		}
		reader := textproto.NewReader(bufio.NewReader(secure))
		if security == smtp.ImplicitTLS {
			fmt.Fprint(secure, "220 test relay\r\n")
		}
		if err := expectCommand(reader, "EHLO "); err != nil {
			return err
		}
		fmt.Fprint(secure, "250-test relay\r\n250 AUTH PLAIN\r\n")
		if err := expectCommand(reader, "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00test-user\x00test-password"))); err != nil {
			return errors.New("expected synthetic PLAIN authentication after TLS")
		}
		fmt.Fprintf(secure, "%d synthetic authentication reply\r\n", status)
		if status == 535 {
			if err := expectCommand(reader, "*"); err != nil {
				return err
			}
			// Leave AUTH cleanup unanswered until the client deadline.
			_, err := reader.ReadLine()
			return nilIfClosed(err)
		}
		if status != 235 {
			for _, step := range []struct{ command, reply string }{{"*", "501 canceled\r\n"}, {"QUIT", "221 bye\r\n"}} {
				if err := expectCommand(reader, step.command); err != nil {
					return err
				}
				fmt.Fprint(secure, step.reply)
			}
			return nil
		}
		for _, prefix := range []string{"MAIL FROM", "RCPT TO", "RCPT TO", "RCPT TO", "DATA"} {
			if err := expectCommand(reader, prefix); err != nil {
				return err
			}
			if prefix != "DATA" {
				fmt.Fprint(secure, "250 ok\r\n")
			}
		}
		fmt.Fprint(secure, "354 send message\r\n")
		if _, err := reader.ReadDotBytes(); err != nil {
			return err
		}
		_, err := fmt.Fprint(secure, "250 accepted\r\n")
		return err
	})
	transport, err := smtp.New(smtp.Config{
		Host: host, Port: port, Security: security,
		Username: "test-user", Password: "test-password",
		TLS: &tls.Config{RootCAs: roots}, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err = transport.Send(ctx, message())
	if status != 235 {
		rejected, ok := errors.AsType[*smtp.RejectedError](err)
		if !ok || rejected.Code != status || rejected.Permanent() != (status == 535) || strings.Contains(err.Error(), "synthetic authentication reply") {
			t.Fatalf("unexpected authentication result: %v", err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
}

func TestRequiresSMTPUTF8ForInternationalizedAddress(t *testing.T) {
	host, port := relay(t, func(conn net.Conn) error {
		reader := textproto.NewReader(bufio.NewReader(conn))
		fmt.Fprint(conn, "220 test relay\r\n")
		if err := expectCommand(reader, "EHLO "); err != nil {
			return err
		}
		fmt.Fprint(conn, "250 test relay\r\n")
		_, err := reader.ReadLine()
		return nilIfClosed(err)
	})
	transport, err := smtp.New(smtp.Config{Host: host, Port: port, Security: smtp.Plaintext})
	if err != nil {
		t.Fatal(err)
	}
	email := message()
	email.BCC[0].Email = "søren@example.test"
	if err := transport.Send(t.Context(), email); err == nil || !strings.Contains(err.Error(), "SMTPUTF8") {
		t.Fatalf("expected missing SMTPUTF8 error, got %v", err)
	}
}

func TestUsesSMTPUTF8WhenRelayAdvertisesIt(t *testing.T) {
	host, port := relay(t, func(conn net.Conn) error {
		reader := textproto.NewReader(bufio.NewReader(conn))
		fmt.Fprint(conn, "220 test relay\r\n")
		if err := expectCommand(reader, "EHLO "); err != nil {
			return err
		}
		fmt.Fprint(conn, "250-test relay\r\n250 SMTPUTF8\r\n")
		var commands []string
		for {
			line, err := reader.ReadLine()
			if err != nil {
				return err
			}
			switch {
			case strings.HasPrefix(line, "MAIL FROM:"):
				commands = append(commands, line)
				fmt.Fprint(conn, "250 sender accepted\r\n")
			case strings.HasPrefix(line, "RCPT TO:"):
				commands = append(commands, line)
				fmt.Fprint(conn, "250 recipient accepted\r\n")
			case line == "DATA":
				if got := strings.Join(commands, "\n"); got != "MAIL FROM:<sender@example.test> SMTPUTF8\nRCPT TO:<to@example.test>\nRCPT TO:<cc@example.test>\nRCPT TO:<søren@example.test>" {
					return fmt.Errorf("unexpected SMTPUTF8 envelope: %q", got)
				}
				fmt.Fprint(conn, "354 send message\r\n")
				if _, err := reader.ReadDotBytes(); err != nil {
					return err
				}
				fmt.Fprint(conn, "250 accepted\r\n")
				if err := expectCommand(reader, "QUIT"); err != nil {
					return err
				}
				fmt.Fprint(conn, "221 bye\r\n")
				return nil
			default:
				return fmt.Errorf("unexpected command %q", line)
			}
		}
	})
	transport, err := smtp.New(smtp.Config{Host: host, Port: port, Security: smtp.Plaintext})
	if err != nil {
		t.Fatal(err)
	}
	email := message()
	email.BCC[0].Email = "søren@example.test"
	if err := transport.Send(t.Context(), email); err != nil {
		t.Fatal(err)
	}
}

func expectCommand(reader *textproto.Reader, prefix string) error {
	line, err := reader.ReadLine()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, prefix) {
		return errors.New("unexpected SMTP command")
	}
	return nil
}

func TestCancellationClosesSession(t *testing.T) {
	connected := make(chan struct{})
	host, port := relay(t, func(conn net.Conn) error {
		close(connected)
		_, err := bufio.NewReader(conn).ReadByte()
		return nilIfClosed(err)
	})
	transport, err := smtp.New(smtp.Config{Host: host, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		select {
		case <-connected:
			cancel()
		case <-ctx.Done():
		}
	}()
	if err := transport.Send(ctx, message()); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

func nilIfClosed(err error) error {
	if err == nil {
		return errors.New("expected client to close without sending data")
	}
	if timeout, ok := errors.AsType[net.Error](err); ok && timeout.Timeout() {
		return err
	}
	return nil
}

func relay(t *testing.T, run func(net.Conn) error) (string, int) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	t.Cleanup(func() {
		_ = listener.Close()
		if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		done <- run(conn)
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func message() *mail.Email {
	return &mail.Email{
		ID:      "audit",
		From:    mail.Address{Email: "sender@example.test"},
		To:      []mail.Address{{Email: "to@example.test"}},
		CC:      []mail.Address{{Email: "cc@example.test"}},
		BCC:     []mail.Address{{Email: "hidden@example.test"}},
		Subject: "audit",
		Text:    "hello SMTP",
	}
}
