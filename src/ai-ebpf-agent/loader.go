package main

import "fmt"

// LoadPlan describes, per loader, how the generated object is attached and
// removed on LoongFire. Commands are informational only; the agent never
// executes them against a firewall.
//
// LoongFire ships:
//   - xdp-tools 1.5.5.8  -> /usr/sbin/xdp-loader (from lfs/xdp-tools)
//   - iproute2 7.3.0     -> tc (from lfs/iproute2)
//
// xdp-loader is the default because it is the XDP loader shipped by the
// distribution; tc is available as an alternative for interfaces / hooks where
// clsact is preferred.
type LoadPlan struct {
	Loader         string   `json:"loader"`
	Section        string   `json:"section"`
	SetupCommands  []string `json:"setup_commands,omitempty"`
	LoadCommands   []string `json:"load_commands"`
	StatusCommand  string   `json:"status_command,omitempty"`
	UnloadCommands []string `json:"unload_commands"`
}

// loaderSpec returns the ELF program section that the given loader expects.
func loaderSpec(loader string) (section string, ok bool) {
	switch loader {
	case "xdp":
		return "xdp", true
	case "tc":
		return "tc", true
	}
	return "", false
}

func loaderPlan(loader string) (*LoadPlan, error) {
	switch loader {
	case "xdp":
		return &LoadPlan{
			Loader:  "xdp",
			Section: "xdp",
			LoadCommands: []string{
				"xdp-loader load -m skb <iface> filter.bpf.o",    // safe staging test (generic XDP)
				"xdp-loader load -m native <iface> filter.bpf.o", // production (driver XDP)
			},
			StatusCommand:  "xdp-loader status",
			UnloadCommands: []string{"xdp-loader unload <iface> --all"},
		}, nil
	case "tc":
		return &LoadPlan{
			Loader:        "tc",
			Section:       "tc",
			SetupCommands: []string{"tc qdisc add dev <iface> clsact"},
			LoadCommands: []string{
				"tc filter add dev <iface> ingress bpf da obj filter.bpf.o sec tc",
			},
			StatusCommand:  "tc filter show dev <iface> ingress",
			UnloadCommands: []string{"tc filter del dev <iface> ingress"},
		}, nil
	}
	return nil, fmt.Errorf("unsupported loader %q (supported: xdp, tc)", loader)
}

// loaderNotes returns the human-readable deployment hint stored in the manifest.
func loaderNotes(loader string) string {
	switch loader {
	case "tc":
		return "The program is NOT loaded automatically. Review generated sources, then copy " +
			"filter.bpf.o to the LoongFire firewall and load it manually with tc (direct-action, " +
			"section \"tc\"). Add the clsact qdisc once if it does not exist yet."
	default:
		return "The program is NOT loaded automatically. Review generated sources, then copy " +
			"filter.bpf.o to the LoongFire firewall and load it manually with xdp-loader " +
			"(start with -m skb, then switch to -m native)."
	}
}
