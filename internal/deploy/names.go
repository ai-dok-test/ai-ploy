package deploy

import (
	"path/filepath"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// The names and the paths of a deployment live in one place: the next
// feature (a second stack of the same environment, a different work
// directory, ...) extends this file and not the pipeline.
//
// A stack is a compose project. The base stack of an environment is
// "aiploy-<project>-<kind>", a blue-green slot adds the slot letter:
// "aiploy-<project>-<kind>-<slot>".
//
// A branch environment has its own names: the branch is part of the identity
// of the environment, so its work directory, its compose project and its
// labels carry the slug of the branch. The marker "br-" keeps the branch
// projects and the slot projects apart: the branch "a" must not collide with
// the slot "a".

// baseProjectName is the name of the compose project of an environment.
func baseProjectName(project, kind, branch string) string {
	slug := store.BranchSlug(branch)
	if slug == "" {
		return "aiploy-" + project + "-" + kind
	}
	return "aiploy-" + project + "-" + kind + "-br-" + slug
}

// slotProjectName is the name of the compose project of a blue-green slot.
func slotProjectName(project, kind, branch, slot string) string {
	return baseProjectName(project, kind, branch) + "-" + slot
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
func envWorkDir(cfg config.Config, project, kind, branch string) string {
	dir := filepath.Join(cfg.WorkDir(), project, kind)
	if slug := store.BranchSlug(branch); slug != "" {
		dir = filepath.Join(dir, slug)
	}
	return dir
}

// baseOverridePath is the path of the generated override of the base stack.
func baseOverridePath(cfg config.Config, project, kind, branch string) string {
	return filepath.Join(envWorkDir(cfg, project, kind, branch), "override.generated.yaml")
}

// slotOverridePath is the path of the generated override of a blue-green
// slot.
func slotOverridePath(cfg config.Config, project, kind, branch, slot string) string {
	return filepath.Join(envWorkDir(cfg, project, kind, branch), "override."+slot+".generated.yaml")
}
