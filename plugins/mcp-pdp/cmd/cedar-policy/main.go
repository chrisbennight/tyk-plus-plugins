// Command cedar-policy publishes and activates policy sets in a policy store.
// It validates with the same code the gateway uses, so a set it activates is
// one the gateway accepts.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/driftreview"
	"github.com/chrisbennight/tyk-plus-plugins/plugins/mcp-pdp/policy"
)

const usage = `Usage:
  cedar-policy promote -store DIR [-label TEXT] SOURCE_DIR
      Validate rules.cedar, approved_tools.json, approved_instructions.json
      (optional) and checks.json in SOURCE_DIR, store
      them as a set, and make that set active. A directory from an earlier
      build with tools.json instead of approved_tools.json is also accepted.
      A set keeps the label it was first published with.
  cedar-policy seed -store DIR [-label TEXT] SOURCE_DIR
      Give an empty store its first set from the policy files in SOURCE_DIR,
      laid out as for promote, and record it in the decision log. A store
      that already has an active set is left as it is. A store holding
      anything else is never overwritten. Run at every start, before the
      gateway, so a new deployment needs no other step. It always exits 0,
      so the gateway still starts: when the store cannot be seeded it says
      why, and the gateway denies every call until it is fixed.
  cedar-policy activate -store DIR SET
      Validate an existing set again and make it active, for example to roll
      back to the set the active pointer records as previous.
  cedar-policy show -store DIR
      Print the active pointer.
  cedar-policy bench (-store DIR | -synthetic) [options]
      Measure how long the active set, or a generated one, takes to compile
      and to decide tool calls. Run "cedar-policy bench -h" for options.
  cedar-policy drift COMMAND [options]
      Review upstream changes gateways queued in CEDAR_PENDING_DIR. Run
      "cedar-policy drift help" for the commands.
  cedar-policy health [options]
      Exit 0 when the gateway in this container is healthy, for container
      health checks. Run "cedar-policy health -h" for options.
`

func main() {
	if len(os.Args) < 2 {
		fail(fmt.Errorf("a command is required"))
	}
	if os.Args[1] == "drift" {
		if len(os.Args) > 2 && (os.Args[2] == "help" || os.Args[2] == "-h") {
			fmt.Print(driftUsage)
			return
		}
		if err := runDrift(os.Args[2:], os.Stdout, time.Now); err != nil {
			// Messages can name files and tools from the shared directory,
			// so hidden characters are written out.
			fmt.Fprintf(os.Stderr, "cedar-policy drift: %s\n\n%s", driftreview.ShownName(err.Error()), driftUsage)
			os.Exit(1)
		}
		return
	}
	if os.Args[1] == "health" {
		if err := runHealth(os.Args[2:], os.LookupEnv, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "cedar-policy health: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if os.Args[1] == "bench" {
		if err := runBench(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "cedar-policy: %v\n", err)
			os.Exit(1)
		}
		return
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	flags.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	store := flags.String("store", "", "policy store directory")
	label := flags.String("label", "", "human-readable label for the set")
	if err := flags.Parse(os.Args[2:]); err != nil {
		fail(err)
	}
	if *store == "" {
		fail(fmt.Errorf("-store is required"))
	}
	switch os.Args[1] {
	case "promote":
		requireArgs(flags, 1)
		set, err := policy.Promote(*store, flags.Arg(0), *label, time.Now)
		if err != nil {
			fail(err)
		}
		fmt.Println(set)
	case "seed":
		requireArgs(flags, 1)
		runSeed(*store, flags.Arg(0), *label, os.Stdout, os.Stderr)
	case "activate":
		requireArgs(flags, 1)
		if err := policy.Activate(*store, flags.Arg(0), time.Now); err != nil {
			fail(err)
		}
		fmt.Println(flags.Arg(0))
	case "show":
		requireArgs(flags, 0)
		if err := showActive(*store, os.Stdout); err != nil {
			fail(err)
		}
	default:
		fail(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}

// runSeed seeds a store and reports the outcome. It never fails the
// process, so a deployment that runs it before the gateway still starts the
// gateway, which then reports the missing policy itself.
func runSeed(store, source, label string, out, errOut io.Writer) {
	if label == "" {
		label = "seed"
	}
	set, seeded, err := policy.Seed(store, source, label, localActor(), time.Now)
	switch {
	case err != nil && seeded:
		fmt.Fprintf(errOut, "cedar-policy seed: the store was seeded with set %s, which gateways enforce, but: %s\n", set, driftreview.ShownName(err.Error()))
	case err != nil:
		fmt.Fprintf(errOut, "cedar-policy seed: the store was not seeded, so the gateway denies every call until it has an active set: %s\n", driftreview.ShownName(err.Error()))
		switch {
		case errors.Is(err, policy.ErrNotEmpty):
			fmt.Fprintln(errOut, "cedar-policy seed: the store holds something other than a policy store with an active set; move its contents aside, or mount an empty store, and start again")
		case errors.Is(err, os.ErrPermission):
			fmt.Fprintf(errOut, "cedar-policy seed: this user (uid %d) must be able to write the store and read the seed directory\n", os.Getuid())
		default:
			fmt.Fprintln(errOut, "cedar-policy seed: fix the cause above and start again")
		}
	case seeded:
		fmt.Fprintf(out, "seeded the store with set %s\n", set)
	default:
		fmt.Fprintf(out, "the store already has an active set, %s; nothing to do\n", set)
	}
}

func requireArgs(flags *flag.FlagSet, count int) {
	if flags.NArg() != count {
		fail(fmt.Errorf("%s expects %d argument(s)", flags.Name(), count))
	}
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "cedar-policy: %v\n\n%s", err, usage)
	os.Exit(1)
}
