package main

import (
	"fmt"

	"depguard/internal/box"
	"depguard/internal/ui"
)

// cmdPrewarm builds the sandbox (strace) image ahead of time so the FIRST boxed
// script run doesn't pay the one-time build. Needs a container runtime + network
// (the §9 box; pure-JS installs never touch it). Idempotent — a no-op if already
// built.
func cmdPrewarm(args []string) error {
	runtime := box.Runtime()
	if runtime == "" {
		return fmt.Errorf("no container runtime (docker/podman) found — install one first")
	}
	fmt.Println("guard: prewarming the sandbox image (one-time, needs network)...")
	if _, traced := box.EnsureObsImage(runtime); !traced {
		return fmt.Errorf("could not build the sandbox image %s (see output above)", box.ObsImageName())
	}
	fmt.Println(ui.OK(), "sandbox image ready:", box.ObsImageName())
	return nil
}
