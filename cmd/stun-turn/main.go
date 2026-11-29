// Compatibility command. New builds use cmd/omnilink.
package main

import "stunturn/internal/cli"

var version = "dev"

func main() { cli.Main(version) }
