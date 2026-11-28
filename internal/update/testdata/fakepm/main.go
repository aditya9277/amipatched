// Command fakepm is a stand-in for a package manager in executor tests. It is
// built by TestMain and copied under the names of real managers (npm, volta,
// ...). It never touches the network or anything outside its working
// directory.
//
// Every run appends {argv, env, cwd} as one JSON line to
// <controlDir>/record.jsonl, then looks up an action for
// "<basename> <first arg>" (e.g. "npm install") in <controlDir>/script.json:
//
//	{"npm install": {"write": {"package-lock.json": "..."}, "exit": 0, "stdout": "..."}}
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var controlDir string // set with -ldflags "-X main.controlDir=..."

type action struct {
	Write       map[string]string `json:"write"`
	Exit        int               `json:"exit"`
	Stdout      string            `json:"stdout"`
	StdoutBytes int               `json:"stdout_bytes"`
}

func main() {
	cwd, _ := os.Getwd()
	rec, _ := json.Marshal(map[string]any{"argv": os.Args, "env": os.Environ(), "cwd": cwd})
	f, err := os.OpenFile(filepath.Join(controlDir, "record.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		f.Write(append(rec, '\n'))
		f.Close()
	}
	key := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") // npm.exe on Windows
	if len(os.Args) > 1 {
		key += " " + os.Args[1]
	}
	var script map[string]action
	if b, err := os.ReadFile(filepath.Join(controlDir, "script.json")); err == nil {
		json.Unmarshal(b, &script)
	}
	a := script[key]
	for rel, content := range a.Write {
		if !filepath.IsLocal(rel) {
			os.Exit(99)
		}
		os.WriteFile(filepath.Join(cwd, rel), []byte(content), 0o644)
	}
	fmt.Print(a.Stdout)
	if a.StdoutBytes > 0 {
		fmt.Print(strings.Repeat("x", a.StdoutBytes-1) + "E")
	}
	os.Exit(a.Exit)
}
