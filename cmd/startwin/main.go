// Command startwin is the Windows double-click launcher for 月落 YUELuo.
// It runs yueluo.exe from the same directory (which auto-starts the bundled
// portable PostgreSQL), forwards arguments, and pauses before exit so the
// console window stays readable when launched from Explorer.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func main() {
	exe, err := os.Executable()
	if err != nil {
		fmt.Println("定位启动器失败:", err)
		wait()
		return
	}
	dir := filepath.Dir(exe)
	artex := filepath.Join(dir, "yueluo.exe")
	if _, err := os.Stat(artex); err != nil {
		fmt.Println("找不到 yueluo.exe：", artex)
		wait()
		return
	}
	cmd := exec.Command(artex, os.Args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	if err := cmd.Run(); err != nil {
		fmt.Println("artex 退出:", err)
	}
	wait()
}

func wait() {
	fmt.Println()
	fmt.Println("按回车键关闭窗口...")
	fmt.Scanln()
}
