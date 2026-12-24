package deploy

import "testing"

// The names of the agent-UI stay reserved (docs/plan/agent-ui.md §6.2): a
// project must not shadow the web UI of the agent.
func TestAgentUINamesAreReserved(t *testing.T) {
	for _, name := range []string{"opencode", "agent-ui", "agentui"} {
		if !ReservedNames[name] {
			t.Errorf("the project name %q must be reserved", name)
		}
	}
	// The platform hosts of the earlier phases stay reserved as well.
	for _, name := range []string{"api", "ca", "enroll", "ai-ploy", "dashboard"} {
		if !ReservedNames[name] {
			t.Errorf("the project name %q must be reserved", name)
		}
	}
}
