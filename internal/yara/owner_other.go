//go:build !unix

package yara

import "io/fs"

func ownerOf(fs.FileInfo) (uint32, bool) { return 0, false }
