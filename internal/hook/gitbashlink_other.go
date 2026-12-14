//go:build !windows

package hook

// gitBashLink is never true off Windows, where no Git Bash runs.
func gitBashLink(string, bool) bool { return false }

// globThroughGitBashLink is never true off Windows, where no Git Bash runs.
func globThroughGitBashLink(string) bool { return false }
