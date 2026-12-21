package deploy

import (
	"path/filepath"

	"aiploy/internal/config"
)

// The names and the paths of a deployment live in one place: the next
// feature (a second stack of the same environment, a different work
// directory, ...) extends this file and not the pipeline.
//
// A stack is a compose project. The base stack of an environment is
// "aiploy-<project>-<kind>", a blue-green slot adds the slot letter:
// "aiploy-<project>-<kind>-<slot>".

// baseProjectName is the name of the compose project of an environment.
func baseProjectName(project, kind string) string {
	return "aiploy-" + project + "-" + kind
}

// slotProjectName is the name of the compose project of a blue-green slot.
func slotProjectName(project, kind, slot string) string {
	return baseProjectName(project, kind) + "-" + slot
}

// slotOther returns the slot that is not the given one. The empty slot
// (an environment that runs in place) leads to the first slot.
func slotOther(slot string) string {
	if slot == "a" {
		return "b"
	}
	return "a"
}

// envWorkDir is the working directory of an environment: the checkout, the
// generated overrides and the temporary files of the deployment.
func envWorkDir(cfg config.Config, project, kind string) string {
	return filepath.Join(cfg.WorkDir(), project, kind)
}

// baseOverridePath is the path of the generated override of the base stack.
func baseOverridePath(cfg config.Config, project, kind string) string {
	return filepath.Join(envWorkDir(cfg, project, kind), "override.generated.yaml")
}

// slotOverridePath is the path of the generated override of a blue-green
// slot.
func slotOverridePath(cfg config.Config, project, kind, slot string) string {
	return filepath.Join(envWorkDir(cfg, project, kind), "override."+slot+".generated.yaml")
}
