package decide

import (
	"path/filepath"

	"whitehat/internal/turn"
)

// turnFile marks that one whitehat is writing the file of answers.
const turnFile = "decisions.lock"

// inTurn runs do while no other whitehat writes the answers of env.
func inTurn(env string, do func() error) error {
	return turn.Take(filepath.Join(env, Dir, turnFile), "the answers", do)
}
