package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"aiploy/internal/agentui"
	"aiploy/internal/api"
	"aiploy/internal/config"
	"aiploy/internal/dashboard"
	"aiploy/internal/deploy"
	"aiploy/internal/hosts"
	"aiploy/internal/metrics"
	"aiploy/internal/pki"
	"aiploy/internal/proxy"
	"aiploy/internal/settings"
	"aiploy/internal/store"
)

func main() {
	// Subcommands that open the store like the daemon and answer without
	// starting the loops or a listener.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "backup-state":
			runBackupState(os.Args[2:])
			return
		case "operator":
			runOperator(os.Args[2:])
			return
		case "settings":
			runSettings(os.Args[2:])
			return
		}
	}
	configPath := flag.String("config", "/etc/aiploy/config.yaml", "config file")
	domain := flag.String("domain", "", "override domain")
	listen := flag.String("listen", "", "override listen address")
	stateDir := flag.String("state-dir", "", "override state directory")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil && *configPath != "" {
		// Ohne Datei weiterlaufen, wenn Domain per Flag/Env gesetzt ist.
		if _, statErr := os.Stat(*configPath); statErr != nil && (*domain != "" || os.Getenv("AIPLOY_DOMAIN") != "") {
			// No config file: everything comes from the environment (the
			// env-aware Load with an empty path — it applies AIPLOY_MTLS_MODE
			// and friends, which the old manual Defaults+Domain fallback
			// silently dropped). When not even the environment has a domain,
			// the flag wins over Defaults.
			if envCfg, lerr := config.Load(""); lerr == nil {
				cfg = envCfg
			} else {
				cfg = config.Defaults()
				cfg.Domain = *domain
			}
		} else if err != nil {
			log.Fatalf("config: %v", err)
		}
	}
	if *domain != "" {
		cfg.Domain = *domain
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *stateDir != "" {
		cfg.StateDir = *stateDir
	}
	// The flag overrides and the no-config-file fallback happen after the
	// validated Load: validate again so flags cannot bypass the loopback,
	// hostname and Caddyfile-interpolation rules (e.g. --listen 0.0.0.0:8080
	// with mtls_mode: required must fail the start).
	if err := cfg.Validate(); err != nil {
		log.Fatalf("config: %v", err)
	}
	if cfg.Domain == "" {
		log.Fatalf("domain missing (flag --domain, env AIPLOY_DOMAIN or config)")
	}
	for _, d := range []string{cfg.StateDir, cfg.WorkDir(), cfg.KeysDir(), cfg.LogsDir()} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			log.Fatalf("mkdir %s: %v", d, err)
		}
	}

	// Offline CA: verify root, intermediate and key before anything else
	// happens — a broken or soon-expiring hierarchy must fail the start
	// with a precise message instead of producing broken TLS later.
	if cfg.CAMode == config.CAModeOffline {
		verifyOfflineCA(cfg)
	}

	st, err := store.Open(cfg.DBPath(), cfg.MasterKeyPath())
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()

	// Client CA for mTLS: created before the first proxy reload, atomically
	// and idempotently (concurrent starts serialize on a flock).
	//
	// When the database already holds client certificates, a missing or
	// incomplete client CA pair is fatal: creating a new CA would silently
	// invalidate every enrolled certificate (the binding checks the
	// stored serials against certificates signed by the original CA). The
	// operator must restore client-ca.crt/client-ca.key from the state
	// backup instead.
	certCount, cerr := st.CountClientCerts()
	if cerr != nil {
		log.Fatalf("client certificates: %v", cerr)
	}
	if certCount > 0 {
		if err := pki.VerifyClientCA(cfg.PKIDir); err != nil {
			log.Fatalf("mTLS client CA: %v — the database holds %d client certificate(s); creating a new client CA would invalidate them all. Restore %s and %s from the state backup instead.",
				err, certCount,
				filepath.Join(cfg.PKIDir, pki.ClientCACertFile), filepath.Join(cfg.PKIDir, pki.ClientCAKeyFile))
		}
	} else if err := pki.EnsureClientCA(cfg.PKIDir); err != nil {
		log.Fatalf("client CA: %v", err)
	}

	// Live configuration (phase D, spec 07 §4.1): precedence AIPLOY_*
	// environment variable > database > config file > default. The manager
	// is built from the validated start-up configuration (file, environment,
	// and the --domain/--listen/--state-dir flags) plus the settings table,
	// before anything renders a proxy configuration: the first reload
	// already renders from the effective values.
	fileCfg := config.File{Config: cfg, Present: map[string]bool{}}
	if *configPath != "" {
		if f, ferr := config.ReadFile(*configPath); ferr == nil {
			fileCfg.Present = f.Present
		}
	}
	set, serr := settings.New(fileCfg, st, os.Getenv)
	if serr != nil {
		log.Fatalf("settings: %v", serr)
	}
	// The operator account of the dashboard (phase D): the daily sweep
	// prunes its ended sessions and used or expired setup codes.
	accounts := dashboard.New(st)

	if st.CountTokens() == 0 {
		opTok, _, _ := st.NewToken("operator", "operator", "")
		agTok, _, _ := st.NewToken("agent", "agent", "")
		content := fmt.Sprintf("operator: %s\nagent: %s\n", opTok, agTok)
		if err := os.WriteFile(cfg.BootstrapPath(), []byte(content), 0o600); err != nil {
			log.Fatalf("bootstrap tokens schreiben: %v", err)
		}
		log.Printf("bootstrap tokens written to %s", cfg.BootstrapPath())
	}

	mgr := deploy.NewManager(cfg, st)
	mgr.UseSettings(set)

	// The published host port changes when a container is restarted (Docker
	// assigns a new ephemeral port) — refresh the stored ports before the
	// proxy configuration is rendered. A failure is not fatal.
	refreshed, refreshErr := mgr.RefreshPorts()
	if refreshed > 0 {
		log.Printf("port refresh: %d environment(s) updated", refreshed)
	}
	if refreshErr != nil {
		log.Printf("warn: port refresh on startup failed: %v", refreshErr)
	}
	// Egress allowlists (phase C3): the chains follow the actual networks;
	// a Docker restart or a firewall re-run may have dropped them.
	if n, err := mgr.EgressReconcileAll(); err != nil {
		log.Printf("warn: egress reconcile on startup failed: %v", err)
	} else if n > 0 {
		log.Printf("egress reconcile: %d environment(s) updated", n)
	}

	// Load the Caddy configuration from the actual state (if Caddy is
	// running). With mTLS enabled a failed first reload is fatal: the API
	// would be reachable with a bearer token only (no client_auth, no
	// stamping) — a rejected configuration must never silently downgrade the
	// second factor.
	//
	// This block runs BEFORE the orphan recovery and the loops: a fatal
	// start-up check must not re-mark running deployments and restart queued
	// ones — otherwise every iteration of the systemd restart loop would
	// churn the deployments while the operator fixes the configuration.
	reloadErr := mgr.ReloadProxy()
	if reloadErr != nil {
		if mgr.Cfg().MTLSEnabled() {
			log.Fatalf("mTLS is enabled (%s) but the initial Caddy configuration could not be loaded: %v — the API would be reachable without client certificates. Fix Caddy/config and start again.", mgr.Cfg().MTLSMode, reloadErr)
		}
		log.Printf("warn: caddy reload on startup failed: %v", reloadErr)
	} else if mgr.Cfg().MTLSEnabled() {
		// The load succeeded, so Caddy accepted the rendered configuration
		// and the file was persisted. Verify the persisted file against the
		// mTLS expectations anyway: a stale or hand-edited file must not
		// pass.
		data, rerr := os.ReadFile(mgr.Cfg().CaddyConfigPath)
		if rerr != nil {
			log.Fatalf("mTLS is enabled but the persisted Caddyfile is not readable: %v", rerr)
		}
		if err := proxy.VerifyMTLSRendered(string(data), mgr.Cfg()); err != nil {
			log.Fatalf("mTLS is enabled (%s) but the persisted Caddyfile does not enforce it: %v — refusing to start with an API that is reachable without client certificates.", mgr.Cfg().MTLSMode, err)
		}
	}
	// The agent-UI (docs/plan/agent-ui.md §6.2): the gate in front of the
	// OpenCode container is a password + TOTP gate, not a client
	// certificate. Its block must exist as soon as the gate is switched
	// on — and it must not demand a client certificate (that would lock
	// the operator out of the sign-in). The check runs independently of
	// the mTLS mode.
	if cfg.AgentUIEnabled() {
		data, rerr := os.ReadFile(mgr.Cfg().CaddyConfigPath)
		if rerr != nil {
			log.Fatalf("the agent-UI is enabled but the persisted Caddyfile is not readable: %v", rerr)
		}
		if err := proxy.VerifyAgentUIRendered(string(data), mgr.Cfg()); err != nil {
			log.Fatalf("the agent-UI is enabled but the persisted Caddyfile does not enforce it: %v — refusing to start with a web UI that is reachable without the gate.", err)
		}
	}

	// Leftover pending guarded switch (phase D, spec 07 §4.1.2): the
	// in-memory state never survives a restart (settings.New does not adopt
	// the row). The first reload above loaded the confirmed configuration
	// into the running Caddy and persisted it — a Caddy that still ran the
	// switched configuration is repaired by it. The row is audited as a
	// revert (daemon_restart) and deleted only when that first reload
	// succeeded; with a failed reload it is kept so a later start retries.
	if derr := set.DiscardPendingAtStart(time.Now(), reloadErr); derr != nil {
		log.Printf("warn: discarding the leftover pending guarded switch failed: %v", derr)
	}

	// Transient registry credentials and build secrets (phase C7): swept
	// BEFORE the orphaned deployments recover — a queued deployment that is
	// restarted needs its transient directories from the first command on
	// (the sweep itself skips directories with a queued or running
	// deployment; see SweepTransientCredentials).
	mgr.SweepTransientCredentials()

	// Deployments of a previous process: running ones are marked failed
	// (interrupted), queued ones are started again. After the start-up
	// verification above — a fatal configuration must not churn deployments.
	if queuedIDs, rerr := mgr.RecoverOrphanedDeployments(); rerr != nil {
		log.Printf("warn: recovering orphaned deployments failed: %v", rerr)
	} else {
		for _, id := range queuedIDs {
			go mgr.RunDeployment(id)
		}
		if len(queuedIDs) > 0 {
			log.Printf("startup recovery: %d queued deployment(s) restarted", len(queuedIDs))
		}
	}
	// The reconciler reads its interval (reconcile_interval_sec: environment
	// > database > file > default, default 120 s) from the snapshot per
	// iteration; the argument is only the fallback for a manager without
	// live settings.
	mgr.StartReconciler(120 * time.Second)
	mgr.StartLoops()
	// Metrics (phase D, spec 07 §4.6): one pass per metrics_interval_sec
	// (read from the snapshot per iteration, like the other loops).
	metrics.New(st, func() config.Config { return mgr.Cfg() }).Start(func() time.Duration {
		return time.Duration(mgr.Cfg().MetricsIntervalSec) * time.Second
	})
	srv := api.NewServer(cfg, st, mgr)
	srv.UseSettings(set)
	srv.DashboardAccountStatus(accounts.Exists)
	// Attached hosts (phase D, spec 07 §4.7): wired before the first
	// Handler() call (the routes exist only with a manager); the check
	// loop marks an unreachable host, it never removes it.
	hostMgr, herr := hosts.NewManager(hosts.Config{Store: st, Domain: func() string { return mgr.Cfg().Domain }})
	if herr != nil {
		log.Fatalf("hosts: %v", herr)
	}
	srv.UseHosts(hostMgr)
	hostMgr.Start(nil)
	// The dashboard (phase D, spec 07): server-rendered pages behind the
	// session cookie, served by Caddy as ai-ploy.<domain>; it acts only
	// through the API (in-process for this host, over HTTPS for attached
	// hosts) with its own operator token `dashboard`. Empty
	// dashboard_listen switches it off.
	dashSrv, derr := dashboard.NewServer(dashboard.Config{
		Domain:   cfg.Domain,
		Accounts: accounts,
		API:      srv,
		Hosts:    hostMgr,
		Pending:  func() map[string]any { return set.Pending().Redacted() },
		Audit: func(action string, status int, ip string) {
			id := ""
			if full, terr := st.DashboardToken(); terr == nil {
				if tok, ok := st.TokenByFull(full); ok {
					id = tok.ID
				}
			}
			st.Audit(id, action, "dashboard", status, ip)
		},
	})
	if derr != nil {
		log.Fatalf("dashboard: %v", derr)
	}
	if cfg.DashboardListen != "" {
		dashHTTP := &http.Server{Addr: cfg.DashboardListen, Handler: dashSrv.Handler(),
			ReadTimeout: 30 * time.Second, WriteTimeout: 120 * time.Second}
		go func() {
			log.Printf("dashboard listener on %s (domain %s)", cfg.DashboardListen, cfg.Domain)
			if err := dashHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("warn: dashboard listener failed: %v", err)
			}
		}()
	}

	// The gate of the agent-UI (docs/plan/agent-ui.md §6.3): the sign-in
	// (password + TOTP) in front of the web UI of the OpenCode container.
	// It uses the operator account of the dashboard, but its own instance
	// with the scope "agentui": its own in-memory lockout (a brute-force
	// attack against the gate never locks the dashboard account) and its
	// own session population (a cookie of one side is not a session of the
	// other). An empty agent_ui_listen switches the whole agent-UI off.
	if cfg.AgentUIEnabled() {
		gate, gerr := agentui.New(agentui.Config{
			Domain:   cfg.Domain,
			Host:     cfg.AgentUIHostname(),
			Accounts: dashboard.NewScoped(st, store.SessionScopeAgentUI),
			Audit: func(action string, status int, ip string) {
				id := ""
				if full, terr := st.DashboardToken(); terr == nil {
					if tok, ok := st.TokenByFull(full); ok {
						id = tok.ID
					}
				}
				st.Audit(id, action, "agent_ui", status, ip)
			},
		})
		if gerr != nil {
			log.Fatalf("agent-ui gate: %v", gerr)
		}
		gateHTTP := &http.Server{Addr: cfg.AgentUIListen, Handler: gate.Handler(),
			ReadTimeout: 30 * time.Second, WriteTimeout: 120 * time.Second}
		go func() {
			log.Printf("agent-ui gate on %s (host %s, upstream %s)", cfg.AgentUIListen, cfg.AgentUIHostname(), cfg.AgentUIUpstream)
			if err := gateHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("warn: agent-ui gate failed: %v", err)
			}
		}()
	}

	// Expired client certificates and used/expired enrollment tokens are
	// pruned daily (phase C2) — also once at startup.
	prune := func() {
		if n, err := st.PruneClientCerts(); err != nil {
			log.Printf("warn: pruning expired client certificates failed: %v", err)
		} else if n > 0 {
			log.Printf("pruned %d expired client certificate(s)", n)
		}
		if n, err := st.PruneEnrollTokens(); err != nil {
			log.Printf("warn: pruning enrollment tokens failed: %v", err)
		} else if n > 0 {
			log.Printf("pruned %d enrollment token(s)", n)
		}
		// Dashboard sessions and setup codes (phase D).
		if err := accounts.Prune(); err != nil {
			log.Printf("warn: pruning dashboard sessions and setup codes failed: %v", err)
		}
	}
	prune()
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			prune()
		}
	}()

	// The enrollment listener (phase C2): a second loopback HTTP server
	// behind enroll.<domain>. Its mux registers exactly POST
	// /v1/mtls/enroll; every other path answers 404.
	enrollSrv := &http.Server{
		Addr:         cfg.EnrollListen,
		Handler:      srv.EnrollHandler(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 120 * time.Second,
	}
	go func() {
		log.Printf("enroll listener on %s (mTLS %s)", cfg.EnrollListen, cfg.MTLSMode)
		if err := enrollSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("warn: enroll listener failed: %v", err)
		}
	}()

	httpSrv := &http.Server{
		Addr:         cfg.Listen,
		Handler:      srv.Handler(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 120 * time.Second,
	}
	log.Printf("aiployd listening on %s (domain %s, state %s)", cfg.Listen, cfg.Domain, cfg.StateDir)
	log.Fatal(httpSrv.ListenAndServe())
}

// verifyOfflineCA runs pki.VerifyChain on the configured offline CA files
// before the first proxy reload and exits with a precise message (including
// the expiry warning) when the hierarchy is broken or expiring.
func verifyOfflineCA(cfg config.Config) {
	rootPEM, err := os.ReadFile(filepath.Join(cfg.CADir, "root.crt"))
	if err != nil {
		log.Fatalf("offline CA (%s): %v", cfg.CADir, err)
	}
	interPEM, err := os.ReadFile(filepath.Join(cfg.CADir, "intermediate.crt"))
	if err != nil {
		log.Fatalf("offline CA (%s): %v", cfg.CADir, err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(cfg.CADir, "intermediate.key"))
	if err != nil {
		log.Fatalf("offline CA (%s): %v", cfg.CADir, err)
	}
	rep, err := pki.VerifyChain(rootPEM, interPEM, keyPEM)
	if err != nil {
		log.Fatalf("offline CA (%s) is invalid: %v", cfg.CADir, err)
	}
	log.Printf("offline CA ok: root %s, intermediate %s valid until %s (%d day(s) left)",
		rep.RootFingerprint, rep.IntermediateFingerprint,
		rep.IntermediateNotAfter.UTC().Format(time.RFC3339), rep.DaysLeft)
	if rep.Warning != "" {
		log.Printf("warn: offline CA: %s", rep.Warning)
	}
}

// runBackupState: `aiployd backup-state <ziel>` sichert DB, Master-Key,
// configuration, deploy keys and CA files into a directory (phase 4).
// Treat the directory as confidential (it contains keys).
//
// The store is opened without migrating (store.OpenNoMigrate): a backup has
// to be a rollback point for the previous binary, so opening it must not
// change the schema. A database of a newer binary is refused.
func runBackupState(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: aiployd backup-state <target-directory> [--config path]")
		os.Exit(2)
	}
	target := args[0]
	configPath := "/etc/aiploy/config.yaml"
	for i := 1; i+1 < len(args); i++ {
		if args[i] == "--config" {
			configPath = args[i+1]
		}
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		if _, serr := os.Stat(configPath); serr == nil {
			log.Fatalf("config: %v", err)
		}
		cfg = config.Defaults()
		if d := os.Getenv("AIPLOY_DOMAIN"); d != "" {
			cfg.Domain = d
		}
		if d := os.Getenv("AIPLOY_STATE_DIR"); d != "" {
			cfg.StateDir = d
		}
	}
	if err := os.MkdirAll(target, 0o750); err != nil {
		log.Fatalf("create target: %v", err)
	}
	st, err := store.OpenNoMigrate(cfg.DBPath(), cfg.MasterKeyPath())
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()
	dbDest := filepath.Join(target, "aiploy.db")
	if err := st.BackupTo(dbDest); err != nil {
		log.Fatalf("db backup: %v", err)
	}
	// copyPreserving copies a file with the mode and ownership it needs on
	// the host: certificates 0644, intermediate.key 0640 root:caddy,
	// client-ca.key 0600 root. The backup must be restorable — a restore
	// that leaves every file 0600 root:root would leave Caddy unable to read
	// intermediate.key and client-ca.crt. The ownership of the source is
	// preserved (root:caddy in the field); on machines without the caddy
	// group the copy stays root:root.
	copyPreserving := func(src, dst string) {
		info, err := os.Stat(src)
		if err != nil {
			log.Printf("warn: skipping %s (%v)", src, err)
			return
		}
		data, err := os.ReadFile(src)
		if err != nil {
			log.Printf("warn: skipping %s (%v)", src, err)
			return
		}
		if err := os.WriteFile(dst, data, info.Mode().Perm()); err != nil {
			log.Fatalf("copy %s: %v", dst, err)
		}
		if err := os.Chmod(dst, info.Mode().Perm()); err != nil {
			log.Printf("warn: chmod %s: %v", dst, err)
		}
		if err := os.Chown(dst, int(info.Sys().(*syscall.Stat_t).Uid), int(info.Sys().(*syscall.Stat_t).Gid)); err != nil {
			// No permission (or no matching user/group): keep root ownership,
			// the runbook documents the manual chown after a restore.
			log.Printf("warn: chown %s: %v (the copy stays with the current owner)", dst, err)
		}
	}
	copyFile := func(src, dst string) {
		data, err := os.ReadFile(src)
		if err != nil {
			log.Printf("warn: skipping %s (%v)", src, err)
			return
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			log.Fatalf("copy %s: %v", dst, err)
		}
	}
	copyFile(cfg.MasterKeyPath(), filepath.Join(target, "master.key"))
	// The restic passphrase belongs to the backup (without it beta backups are unreadable).
	copyFile(cfg.BackupPassFile, filepath.Join(target, "restic-passphrase"))
	if data, err := os.ReadFile(configPath); err == nil {
		_ = os.WriteFile(filepath.Join(target, "config.yaml"), data, 0o640)
	}
	// The Caddyfile belongs to the backup: after a restore Caddy must start
	// with the configuration the platform rendered last.
	copyPreserving(cfg.CaddyConfigPath, filepath.Join(target, "Caddyfile"))
	// Deploy-Keys rekursiv kopieren
	_ = filepath.Walk(cfg.KeysDir(), func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(cfg.KeysDir(), p)
		dst := filepath.Join(target, "keys", rel)
		_ = os.MkdirAll(filepath.Dir(dst), 0o750)
		copyFile(p, dst)
		return nil
	})
	// PKI material — treat confidentially. The modes and ownership of the
	// files are preserved so the copy is directly restorable
	// (intermediate.key must stay 0640 root:caddy for the caddy user).
	// Both directories are always written, also when ca_dir and pki_dir are
	// the same (offline mode): a restore then maps ca/ -> ca_dir and pki/ ->
	// pki_dir without thinking about the mode of the host (found in the
	// restore drill on test-03).
	copyDirFlat := func(src, dst string, dirMode os.FileMode) {
		entries, err := os.ReadDir(src)
		if err != nil {
			return
		}
		_ = os.MkdirAll(dst, dirMode)
		for _, en := range entries {
			if !en.IsDir() {
				copyPreserving(filepath.Join(src, en.Name()), filepath.Join(dst, en.Name()))
			}
		}
	}
	copyDirFlat(cfg.CADir, filepath.Join(target, "ca"), 0o750)
	// The caddy user must be able to traverse pki_dir after a restore.
	copyDirFlat(cfg.PKIDir, filepath.Join(target, "pki"), 0o755)
	fmt.Printf("State-Backup geschrieben nach %s\n", target)
}
