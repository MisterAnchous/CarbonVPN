// SPDX-License-Identifier: GPL-3.0-only
package executor

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// The unprivileged supervisor opens temporary runtime configs with
// FILE_FLAG_DELETE_ON_CLOSE. Allow the owning handle to disappear during a
// crash, even if the owner is still holding its write handle.
func readCarbonConfig(path string) ([]byte, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()
	return io.ReadAll(file)
}
