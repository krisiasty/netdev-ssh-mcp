package netdev

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RunPingInput defines the input parameters for the run_ping tool.
type RunPingInput struct {
	Host        string `json:"host"        jsonschema:"hostname or IP address of the network device to connect to"`
	Destination string `json:"destination" jsonschema:"IP address or hostname to ping"`
	Username    string `json:"username,omitempty" jsonschema:"SSH username; if omitted, falls back to the DEVICE_USERNAME environment variable"`
	Port        int    `json:"port,omitempty" jsonschema:"SSH port, defaults to 22"`
	Count       int    `json:"count,omitempty" jsonschema:"number of echo requests to send"`
	Timeout     int    `json:"timeout,omitempty" jsonschema:"per-probe timeout in seconds; supported on FortiOS, cumulus4x and cumulus5x"`
	Source      string `json:"source,omitempty" jsonschema:"source IP address or interface name; on cumulus4x and cumulus5x an address or interface, not combinable with vrf"`
	VRF         string `json:"vrf,omitempty" jsonschema:"VRF name; on cumulus4x and cumulus5x the VRF device, not combinable with source"`
	Size        int    `json:"size,omitempty" jsonschema:"packet size in bytes"`
	OutgoingIf  string `json:"outgoing_interface,omitempty" jsonschema:"outgoing interface; FortiOS only"`
	DeviceType  string `json:"device_type,omitempty" jsonschema:"device OS type: eos (Arista), ios (Cisco IOS/IOS-XE), nxos (Cisco NX-OS), junos (Juniper JunOS), fortios (FortiGate/FortiOS), cumulus4x (Cumulus Linux 4.x) or cumulus5x (Cumulus Linux 5.x); if omitted, the platform is auto-detected over SSH and reported in the result"`
	VDOM        string `json:"vdom,omitempty" jsonschema:"FortiOS only: the VDOM to run in, one of those fortigate_list_vdoms lists; if omitted, the command runs where the account's session starts: its VDOM for an account limited to VDOMs, the global context for an account with global scope (fortigate_list_vdoms tells which)"`
}

// RunPing executes a ping command on a network device.
func RunPing(ctx context.Context, req *mcp.CallToolRequest, args RunPingInput) (*mcp.CallToolResult, any, error) {
	if args.Host == "" {
		return nil, nil, fmt.Errorf("host is required")
	}
	if args.Destination == "" {
		return nil, nil, fmt.Errorf("destination is required")
	}
	if args.Username == "" {
		args.Username = os.Getenv("DEVICE_USERNAME")
	}
	if args.Username == "" {
		return nil, nil, fmt.Errorf("username is required: pass it as a parameter or set DEVICE_USERNAME")
	}
	if args.Count < 0 {
		return nil, nil, fmt.Errorf("count must be a positive integer")
	}
	if args.Timeout < 0 {
		return nil, nil, fmt.Errorf("timeout must be a positive integer")
	}
	if args.Size < 0 {
		return nil, nil, fmt.Errorf("size must be a positive integer")
	}
	// Reject unsafe arguments before detection opens a connection.
	if err := checkCommandArgs(args.Destination, args.Source, args.VRF, args.OutgoingIf); err != nil {
		return nil, nil, err
	}

	if err := checkVDOMName(args.VDOM); err != nil {
		return nil, nil, err
	}

	cfg, rt, err := resolveTarget(ctx, args.Host, args.Port, args.Username, args.DeviceType)
	if err != nil {
		return nil, nil, fmt.Errorf("run_ping: %w", err)
	}
	commands, err := buildPingCommands(args.Destination, rt.dt, args.Count, args.Size, args.Timeout, args.Source, args.VRF, args.OutgoingIf)
	if err != nil {
		return nil, nil, err
	}
	commandLog := strings.Join(commands, "\n")

	slog.Info("run_ping", "host", sanitizeLog(args.Host), "user", sanitizeLog(args.Username), "cmd", sanitizeLog(commandLog)) //nolint:gosec // G706: values are sanitized by sanitizeLog before logging

	cfg.CommandTimeout = longCommandTimeout
	out, err := runOn(ctx, cfg, rt, args.VDOM, commands)
	if err != nil {
		// Linux ping exits 1 when nothing answered; on Cumulus that output
		// is the result.
		if noReply, ok := cumulusPingNoReplyOutput(rt.dt, err); ok {
			out, err = noReply, nil
		}
	}
	if err != nil {
		logFailure(ctx, "run_ping", err, "host", args.Host, "destination", args.Destination)
		return nil, nil, runError(ctx, "run_ping", cfg, rt, cumulusNetError(rt.dt, err))
	}

	slog.Info("run_ping done", "host", args.Host, "bytes", len(out))
	return &mcp.CallToolResult{
		Content: slices.Concat([]mcp.Content{&mcp.TextContent{Text: out}}, vdomNotice(args.VDOM), afterRun(cfg, rt, out, nil)),
	}, nil, nil
}
