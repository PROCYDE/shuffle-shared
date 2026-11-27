// Command shuffle-osindex manages Shuffle's OpenSearch indices; see
// osindex.Main. The Shuffle backend binary offers the same as
// "shuffle-backend osindex COMMAND".
package main

import (
	"os"

	"github.com/shuffle/shuffle-shared/osindex"
)

func main() {
	os.Exit(osindex.Main(os.Args[1:], os.Getenv, os.Stderr))
}
