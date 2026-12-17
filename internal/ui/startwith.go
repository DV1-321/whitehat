package ui

import "os/user"

// startWith has the installed program register whitehat's own scheduled tasks
// for the folder this page shows ("whitehat tasks -register"), behind the
// Windows prompt. The account goes along: a prompt approved by another one
// would register the tasks for that account, and is refused there.
func (s *Server) startWith() error {
	args := []string{"tasks", "-register", "-env", s.Env, "-pause"}
	if u, err := user.Current(); err == nil {
		args = append(args, "-for", u.Username)
	}
	return s.elevate(args)
}
