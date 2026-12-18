package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/domehahn/skeval/pkg/generator"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	switch cmd {
	case "version":
		fmt.Printf("skeval version %s\n", version)
	case "gen":
		handleGen(os.Args[2:])
	case "spec", "keygen", "run", "verify":
		var err error
		switch cmd {
		case "spec":
			err = handleSpec(os.Args[2:])
		case "keygen":
			err = handleKeygen(os.Args[2:])
		case "run":
			err = handleRun(os.Args[2:])
		case "verify":
			err = handleVerify(os.Args[2:])
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`skeval — skill evaluation runner and independent verifier (pre-production); "gen" only generates candidate cases

Usage:
  skeval gen --skill <name> --tools <tool1,tool2>     (generates test CASES; nothing is executed or passed by this)
  skeval spec validate <spec.json>
  skeval run --spec ... --artifact-dir ... --authorization ... (runs the spec in skrun's sandbox, signs an Evaluation Record)
  skeval verify --record ... --spec ... --policy ...  (independent verifier; the only output that may feed evidence signing)
  skeval keygen --out <file> --purpose <p> --name <n>  (tests and key ceremonies)
  skeval version`)
}

func handleGen(args []string) {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	skillName := fs.String("skill", "sample-skill", "Skill name")
	toolsStr := fs.String("tools", "", "Comma-separated list of declared tools")
	_ = fs.Parse(args)

	var tools []string
	if *toolsStr != "" {
		for _, s := range strings.Split(*toolsStr, ",") {
			tools = append(tools, strings.TrimSpace(s))
		}
	}

	suite := generator.GenerateSuite(*skillName, tools)
	out, _ := json.MarshalIndent(suite, "", "  ")
	fmt.Println(string(out))
}
