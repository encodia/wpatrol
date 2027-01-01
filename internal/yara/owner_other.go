//go:build !unix

package yara

import "io/fs"

func ownerOf(fs.FileInfo) (uid uint32, ok bool) { return 0, false }
