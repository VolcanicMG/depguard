package main

import (
	"fmt"
	"os"

	"depguard/internal/box"
	"depguard/internal/ui"
)

// cmdClean reclaims depguard's footprint: the locally-built observation image
// (`depguard-box`) and any on-disk leftovers a HARD-KILLED box run left behind
// (pre-run backups, strace temp dirs, the seccomp temp file). OFFLINE and
// idempotent — it removes nothing a future run can't rebuild, so it is always
// safe to run.
func cmdClean(args []string) error {
	removeImage := false
	for _, a := range args {
		if a == "--image" {
			removeImage = true
		}
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	runtime := box.Runtime()

	// Routine cleanup keeps the (expensive-to-rebuild) image so the next boxed
	// run stays instant: sweep orphaned containers (the normal path --rm's them;
	// this catches a crashed run) + on-disk leftovers.
	containers := box.SweepContainers(runtime)
	swept := box.SweepArtifacts(dir)
	fmt.Printf("%s swept %d stray container(s) + %d artifact(s)\n", ui.OK(), containers, swept)
	cleanProvenanceCache()

	if !removeImage {
		fmt.Println(ui.Dim("  image kept — run `guard clean --image` to reclaim its ~1.6 GB"))
		return nil
	}

	// --image: also reclaim the observation image.
	removed, rmErr := box.RemoveObsImage(runtime)
	if rmErr != nil {
		fmt.Fprintln(os.Stderr, "guard:", rmErr)
	}
	switch {
	case runtime == "":
		fmt.Println(ui.Warn(), "no container runtime — could not remove the image")
	case removed:
		fmt.Println(ui.OK(), "removed observation image", box.ObsImageName())
	default:
		fmt.Println(ui.OK(), "observation image not present — nothing to remove")
	}
	return nil
}
