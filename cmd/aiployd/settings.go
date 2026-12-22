package main

// `aiployd settings show` (phase D, spec 07 §9): every setting with its
// current value and its layer (default, file, database, environment). The
// installer prints this after a re-run so the operator sees which settings
// the database overrides.
//
// The command is strictly read-only: the store is opened WITHOUT
// migrating (store.OpenNoMigrate) — a newer binary's `show` must never
// migrate the schema under a running older daemon (the incident of
// 2026-12-22: a `show` migrated test-03 to a newer schema and the running
// daemon could not restart). A missing database is an error, nothing is
// created. The command starts no loops.

import (
	"encoding/json"
	"fmt"
	"os"

	"aiploy/internal/config"
	"aiploy/internal/settings"
	"aiploy/internal/store"
)

func runSettings(args []string) {
	if err := runSettingsE(args); err != nil {
		fmt.Fprintf(os.Stderr, "settings: %v\n", err)
		os.Exit(1)
	}
}

// runSettingsE is runSettings with an error instead of os.Exit (the tests
// call this form).
func runSettingsE(args []string) error {
	configPath := "/etc/aiploy/config.yaml"
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "show":
			// `aiployd settings show` (spec 07 §9); the word is optional.
		case "--json":
			asJSON = true
		case "--config":
			if i+1 >= len(args) {
				return fmt.Errorf("usage: aiployd settings show [--json] [--config path]")
			}
			i++
			configPath = args[i]
		default:
			return fmt.Errorf("unknown argument %q (usage: aiployd settings show [--json] [--config path])", args[i])
		}
	}

	// The configuration like the daemon: defaults + file + environment. A
	// missing file is fine (everything comes from defaults, database and
	// environment); a broken one is an error.
	file, err := config.ReadFile(configPath)
	if err != nil {
		if _, statErr := os.Stat(configPath); statErr != nil {
			file = config.File{Config: config.Defaults()}
		} else {
			return fmt.Errorf("config: %v", err)
		}
	}
	// The paths for the store: the environment overrides applied on a
	// copy — settings.New applies the environment itself and decides the
	// layer (a pre-applied value would look like the file layer).
	pathCfg := file.Config
	config.ApplyEnv(&pathCfg, os.Getenv)
	config.Normalize(&pathCfg)

	// Strictly read-only: no migration, no schema backup, no key
	// material, no database file. A database of a newer binary is
	// refused, an older one is answered as far as it goes (the settings
	// table may not exist yet).
	dbPath := pathCfg.DBPath()
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("database %s does not exist (settings show does not create one)", dbPath)
	}
	st, err := store.OpenNoMigrate(dbPath, pathCfg.MasterKeyPath())
	if err != nil {
		return err
	}
	defer st.Close()

	mgr, err := settings.New(file, st, os.Getenv)
	if err != nil {
		return err
	}
	list := mgr.Get().List()
	if asJSON {
		data, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	for _, s := range list {
		fmt.Printf("%s  %s  %s\n", s.Key, s.Value, s.Source)
	}
	return nil
}
