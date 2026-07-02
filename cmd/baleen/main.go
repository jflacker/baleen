// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jackson Flacker

// Command baleen is a policy-enforcing PyPI package index proxy.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/jflacker/baleen/internal/cli"
)

func main() {
	if err := cli.New().ExecuteContext(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
