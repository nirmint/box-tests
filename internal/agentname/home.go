package agentname

import (
	"os"
	"path/filepath"
)

// DefaultHome is the folder of this person's agent. The agent, the terminal and the piece that keeps the agent running
// all take it from here, so they never speak about two different agents.
func DefaultHome() string {
	for _, name := range []string{"NIRMINT_AGENT_HOME", "HARNESS_CORE_HOME"} {
		if h := os.Getenv(name); h != "" {
			return h
		}
	}
	person, err := os.UserHomeDir()
	if err != nil {
		person = "~"
	}
	current := filepath.Join(person, HomeFolder)
	if _, err := os.Stat(current); !os.IsNotExist(err) {
		return current
	}
	legacy := filepath.Join(person, LegacyHomeFolder)
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		return legacy
	}
	return current
}
