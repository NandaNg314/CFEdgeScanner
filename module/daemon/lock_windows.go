//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// acquireFileLock 在 Windows 本机测试环境下使用 O_EXCL 模拟互斥文件锁。
func acquireFileLock(lockPath string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("lock busy: %w", err)
	}
	return f, nil
}

// releaseFileLock 关闭并删除临时锁文件。
func releaseFileLock(f *os.File) {
	if f == nil {
		return
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
}
