package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/moby/patternmatcher"
	"github.com/moby/patternmatcher/ignorefile"
)

type Input struct {
	Dockerignore string   `json:"dockerignore"`
	Paths        []string `json:"paths"`
}

func main() {
	var in Input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		fmt.Fprintf(os.Stderr, "decode error: %v\n", err)
		os.Exit(1)
	}
	patterns, err := ignorefile.ReadAll(strings.NewReader(in.Dockerignore))
	if err != nil {
		fmt.Fprintf(os.Stderr, "ignorefile.ReadAll error: %v\n", err)
		os.Exit(1)
	}
	pm, err := patternmatcher.New(patterns)
	if err != nil {
		fmt.Fprintf(os.Stderr, "patternmatcher.New error: %v\n", err)
		os.Exit(1)
	}
	out := make([]bool, len(in.Paths))
	for i, p := range in.Paths {
		matched, err := pm.MatchesOrParentMatches(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "MatchesOrParentMatches error: %v\n", err)
			os.Exit(1)
		}
		out[i] = matched
	}
	b, _ := json.Marshal(out)
	fmt.Print(string(b))
}
