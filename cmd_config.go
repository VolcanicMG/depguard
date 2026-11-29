package main

import (
	"fmt"
	"os"
	"strings"

	"depguard/internal/config"
)

// ─── guard config ────────────────────────────────────────────────────────────

// cmdConfig shows the effective policy (get/list) or edits one key (set). Every
// set is validated against the same rules Load() enforces, so a command can't
// write a value a later run would reject.
func cmdConfig(args []string) error {
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	switch {
	case len(args) == 0, args[0] == "get", args[0] == "list":
		cfg, err := config.Load(dir)
		if err != nil {
			return err
		}
		printConfig(cfg)
		return nil
	case args[0] == "set":
		if len(args) < 3 {
			return fmt.Errorf("usage: guard config set <key> <value>")
		}
		key, value := args[1], strings.Join(args[2:], " ")
		canon, err := config.SetValue(dir, key, value)
		if err != nil {
			return err
		}
		fmt.Printf("guard: %s = %s  (saved to %s — commit it)\n", key, canon, config.FileName)
		return nil
	default:
		return fmt.Errorf("usage: guard config [get | set <key> <value>]")
	}
}

// printConfig prints the effective policy (defaults merged with .guardrc).
func printConfig(cfg config.Config) {
	fmt.Printf("cooldown:              %s\n", fmtCooldown(cfg.Cooldown))
	fmt.Printf("ignore-scripts:        %v\n", cfg.IgnoreScripts)
	fmt.Printf("no-container-fallback: %s\n", cfg.NoContainerFallback)
	fmt.Printf("registry:              %s\n", cfg.Registry)
	fmt.Printf("pypi:                  %s\n", cfg.PyPI)
	fmt.Printf("allow:                 %s\n", listOrNone(cfg.Allow))
	fmt.Printf("internal-scopes:       %s\n", listOrNone(cfg.InternalScopes))
	fmt.Printf("flag:                  %s\n", listOrNone(cfg.Flag))
	fmt.Printf("advisory-threshold:    %s\n", cfg.AdvisoryThreshold)
}
