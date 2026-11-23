package web

import "embed"

//go:embed all:decoy
var Decoy embed.FS

//go:embed all:panel
var Panel embed.FS
