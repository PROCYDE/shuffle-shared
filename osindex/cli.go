package osindex

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/shuffle/opensearch-go/v4"
)

const usage = `usage: osindex [-user NAME -password-stdin] COMMAND

Manage Shuffle's OpenSearch indices outside of a running backend. Ships in
the Shuffle backend image ("shuffle-backend osindex COMMAND") so it can run
where only that image is available.

Commands:
  plan       show what migrate would change, change nothing
  migrate    create missing indices, adjust settings, migrate earlier layouts
  maintain   roll over and expire log generations, adjust settings
  retention  delete data older than the configured retention
  cleanup    remove rollover policies and index templates of earlier
             versions (needs an administrative OpenSearch user)
  cleanup-commands
             print the same as requests for the Dev Tools console of
             OpenSearch Dashboards; needs no connection

Connection: SHUFFLE_OPENSEARCH_URL, SHUFFLE_OPENSEARCH_USERNAME,
SHUFFLE_OPENSEARCH_PASSWORD, SHUFFLE_OPENSEARCH_APIKEY,
SHUFFLE_OPENSEARCH_CERTIFICATE_FILE, SHUFFLE_OPENSEARCH_SKIPSSL_VERIFY.
Index settings: the SHUFFLE_OPENSEARCH_* variables of the backend.

Options:
  -user NAME        connect as NAME instead of SHUFFLE_OPENSEARCH_USERNAME
  -password-stdin   read the password for -user from standard input
`

// Main runs the command line interface and returns the exit code.
func Main(args []string, getenv func(string) string, stderr io.Writer) int {
	return MainWithIO(args, getenv, os.Stdin, os.Stdout, stderr)
}

// MainWithIO is Main with explicit standard input and output.
func MainWithIO(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("osindex", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	user := fs.String("user", "", "")
	passwordStdin := fs.Bool("password-stdin", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	args = fs.Args()
	logger := log.New(stderr, "", log.LstdFlags)
	if args[0] == "cleanup-commands" {
		cfg, err := ConfigFromEnv(getenv)
		if err != nil {
			logger.Print(err)
			return 1
		}
		fmt.Fprint(stdout, New(nil, cfg, logger.Printf).CleanupCommands())
		return 0
	}
	if *user != "" {
		password := ""
		if *passwordStdin {
			line, err := bufio.NewReader(stdin).ReadString('\n')
			if err != nil && err != io.EOF {
				logger.Print(err)
				return 1
			}
			password = strings.TrimRight(line, "\r\n")
		}
		base := getenv
		getenv = func(k string) string {
			switch k {
			case "SHUFFLE_OPENSEARCH_USERNAME":
				return *user
			case "SHUFFLE_OPENSEARCH_PASSWORD":
				return password
			case "SHUFFLE_OPENSEARCH_APIKEY":
				return ""
			}
			return base(k)
		}
	}
	cfg, err := ConfigFromEnv(getenv)
	if err != nil {
		logger.Print(err)
		return 1
	}
	client, err := ClientFromEnv(getenv)
	if err != nil {
		logger.Print(err)
		return 1
	}
	// SIGTERM too: kubectl exec and container runtimes stop with it, and a
	// cancelled migration rolls back and unblocks writes.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := args[0]
	if cfg.Mode == ModeOff && cmd != "cleanup" {
		logger.Print("index management is off: set SHUFFLE_OPENSEARCH_INDEX_PREFIX, or SHUFFLE_OPENSEARCH_INDEX_MANAGEMENT=auto to manage unprefixed indices")
		return 1
	}
	if cmd == "plan" {
		cfg.Mode = ModeDryRun
	}
	r := New(client, cfg, logger.Printf)
	if cmd == "migrate" {
		r.Force() // an administrator asks for it now: ignore the back-off
	}
	switch cmd {
	case "plan", "migrate":
		err = r.Run(ctx)
	case "maintain":
		err = r.Maintain(ctx)
	case "retention":
		err = r.ApplyRetention(ctx)
	case "cleanup":
		err = r.Cleanup(ctx)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		logger.Print(err)
		return 1
	}
	return 0
}

// ClientFromEnv connects like the Shuffle backend does.
func ClientFromEnv(getenv func(string) string) (*opensearch.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.EqualFold(getenv("SHUFFLE_OPENSEARCH_SKIPSSL_VERIFY"), "true") {
		tlsCfg.InsecureSkipVerify = true
	}
	if f := getenv("SHUFFLE_OPENSEARCH_CERTIFICATE_FILE"); f != "" {
		pem, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM(pem)
		tlsCfg.RootCAs = pool
	}
	addr := getenv("SHUFFLE_OPENSEARCH_URL")
	if addr == "" {
		addr = "https://shuffle-opensearch:9200"
	}
	cfg := opensearch.Config{
		Addresses: strings.Split(addr, ","),
		Username:  getenv("SHUFFLE_OPENSEARCH_USERNAME"),
		Password:  getenv("SHUFFLE_OPENSEARCH_PASSWORD"),
		Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment},
	}
	if key := getenv("SHUFFLE_OPENSEARCH_APIKEY"); key != "" {
		cfg.Header = http.Header{"Authorization": {"ApiKey " + key}}
	}
	return opensearch.NewClient(cfg)
}
