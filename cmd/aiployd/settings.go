package main

// `aiployd settings show` (phase D, spec 07 §9): every setting with its
// current value and its layer (default, file, database, environment). The
// installer prints this after a re-run so the operator sees which settings
// the database overrides. The command opens the store like the daemon
// (migrations included, short transactions under WAL — it runs while the
// daemon is up) but starts no loops.

import (
	"encoding/json"
	"fmt"
	"os"

	"aiploy/internal/config"
	"aiploy/internal/settings"
	"aiploy/internal/store"
)

func runSettings(args []string) {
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
				fmt.Fprintln(os.Stderr, "Usage: aiployd settings show [--json] [--config path]")
				os.Exit(2)
			}
			i++
			configPath = args[i]
		default:
			fmt.Fprintf(os.Stderr, "unknown argument %q\nUsage: aiployd settings show [--json] [--config path]\n", args[i])
			os.Exit(2)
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
			fmt.Fprintf(os.Stderr, "settings: %v\n", err)
			os.Exit(1)
		}
	}
	config.ApplyEnv(&file.Config, os.Getenv)
	config.Normalize(&file.Config)

	st, err := store.Open(file.Config.DBPath(), file.Config.MasterKeyPath())
	if err != nil {
		fmt.Fprintf(os.Stderr, "settings: %v\n", err)
		os.Exit(1)
	}
	defer st.Close()

	mgr, err := settings.New(file, st, os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "settings: %v\n", err)
		os.Exit(1)
	}
	list := mgr.Get().List()
	if asJSON {
		data, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "settings: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(data))
		return
	}
	for _, s := range list {
		fmt.Printf("%s  %s  %s\n", s.Key, s.Value, s.Source)
	}
}
