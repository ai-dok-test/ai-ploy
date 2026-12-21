package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"aiploy/internal/api"
	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/pki"
	"aiploy/internal/proxy"
	"aiploy/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "backup-state" {
		runBackupState(os.Args[2:])
		return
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
			cfg = config.Defaults()
			if *domain != "" {
				cfg.Domain = *domain
			} else {
				cfg.Domain = os.Getenv("AIPLOY_DOMAIN")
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

	// Client CA for mTLS: created before the first proxy reload, atomically
	// and idempotently (concurrent starts serialize on a flock).
	if err := pki.EnsureClientCA(cfg.PKIDir); err != nil {
		log.Fatalf("client CA: %v", err)
	}

	st, err := store.Open(cfg.DBPath(), cfg.MasterKeyPath())
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()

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
	// Deployments of a previous process: running ones are marked failed
	// (interrupted), queued ones are started again. Before the loops.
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
	reconcileSecs := 120
	if v := os.Getenv("AIPLOY_RECONCILE_INTERVAL_SEC"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &reconcileSecs); err != nil || n != 1 || reconcileSecs < 5 {
			reconcileSecs = 120
		}
	}
	mgr.StartReconciler(time.Duration(reconcileSecs) * time.Second)
	mgr.StartLoops()
	srv := api.NewServer(cfg, st, mgr)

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
	}
	prune()
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			prune()
		}
	}()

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

	// Publish the root certificate before the first reload: the ca.<domain>
	// site serves ca_public_dir, never ca_dir (which holds key material in
	// offline mode). ReloadFromStore repeats this before every reload.
	if err := proxy.EnsurePublicRoot(cfg); err != nil {
		log.Printf("warn: publishing the CA root failed: %v", err)
	}

	// Load the Caddy configuration from the actual state (if Caddy is running).
	if err := proxy.ReloadFromStore(cfg, st); err != nil {
		log.Printf("warn: caddy reload on startup failed: %v", err)
	}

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
	// CA files (root/intermediate incl. keys) — treat confidentially.
	if entries, err := os.ReadDir(cfg.CADir); err == nil {
		caDir := filepath.Join(target, "ca")
		_ = os.MkdirAll(caDir, 0o750)
		for _, en := range entries {
			if !en.IsDir() {
				copyFile(filepath.Join(cfg.CADir, en.Name()), filepath.Join(caDir, en.Name()))
			}
		}
	}
	// Client CA (pki_dir) — only when it is not the ca_dir itself (offline
	// mode may share the directory, then everything is already copied).
	if cfg.PKIDir != cfg.CADir {
		if entries, err := os.ReadDir(cfg.PKIDir); err == nil {
			pkiDir := filepath.Join(target, "pki")
			_ = os.MkdirAll(pkiDir, 0o750)
			for _, en := range entries {
				if !en.IsDir() {
					copyFile(filepath.Join(cfg.PKIDir, en.Name()), filepath.Join(pkiDir, en.Name()))
				}
			}
		}
	}
	fmt.Printf("State-Backup geschrieben nach %s\n", target)
}
