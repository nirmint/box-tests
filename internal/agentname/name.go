// Package agentname holds the names shared by the client, server and process guards.
package agentname

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	Name       = "nirmint agent"
	Command    = "nirmint-agent"
	Version    = "0.1.0"
	UserAgent  = Command + "/" + Version
	HomeFolder = ".nirmint-agent"

	legacyCommand    = "harness-core"
	LegacyHomeFolder = ".harness-core"
)

// The folders our own apps keep their key and the address of their agent in, inside the user's settings folder. Each
// app takes its name from here, or (the desktop app is not written in Go) is compared with it by a test.
const (
	DesktopAppFolder = "nirmint-desktop-app" // the desktop app
	DesktopFolder    = "nirmint-desktop"     // the small program that opens the web version in a window
	TerminalFolder   = "nirmint-terminal"    // the terminal
)

// The package of the desktop app holds its agent here and, after an update, the agent before. Only the system's
// administrator can change what is in there.
const (
	PackageFolder  = "/opt/nirmint-desktop/"
	PackageProgram = PackageFolder + "lib/app/resources/" + Command
	PackageBefore  = PackageFolder + "before/" + Command
)

// ProgramBefore is where the package keeps its agent of before the last update, for the case that the new one fails.
// Nobody keeps one of any other program ("").
func ProgramBefore(program string) string {
	if program == PackageProgram {
		return PackageBefore
	}
	return ""
}

// InApp says whether program is the agent inside a desktop app: its package and its plain folder keep it in the same
// place.
func InApp(program string) bool {
	return strings.HasSuffix(program, "/lib/app/resources/"+Command)
}

// MatchesProcess matches both program names, including versioned binaries and platform suffixes.
func MatchesProcess(name string) bool {
	name = strings.ToLower(name)
	return strings.Contains(name, Command) || strings.Contains(name, legacyCommand)
}

// StateFolderPrefixes are protected from tools, including backups and names used by older installs.
func StateFolderPrefixes() [3]string {
	return [3]string{HomeFolder, LegacyHomeFolder, ".harness-remote"}
}

// AppKeyFolders are the full paths of those folders: under home/.config, and under the settings folder the system or
// XDG_CONFIG_HOME names for this program. A link on the way adds the place it leads to. The box of a bot's command
// hides them and the file tools refuse them: who reads such a key can speak to the agent as that app.
func AppKeyFolders(home string) []string {
	var settings []string
	add := func(dir string) {
		if dir != "" && !slices.Contains(settings, dir) {
			settings = append(settings, dir)
		}
	}
	if home != "" {
		add(filepath.Join(home, ".config"))
	}
	if dir, err := os.UserConfigDir(); err == nil {
		add(filepath.Clean(dir))
	}
	for _, dir := range slices.Clone(settings) {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			add(real)
		}
	}
	var out []string
	for _, dir := range settings {
		for _, name := range []string{DesktopAppFolder, DesktopFolder, TerminalFolder} {
			out = append(out, filepath.Join(dir, name))
		}
	}
	return out
}
