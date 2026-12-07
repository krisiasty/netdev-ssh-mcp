package netdev

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RunShowCommandInput defines the input parameters for the run_show_command tool.
type RunShowCommandInput struct {
	Host       string `json:"host"       jsonschema:"hostname or IP address of the network device"`
	Command    string `json:"command"    jsonschema:"command to execute: use 'show ...' on Arista/Cisco/JunOS, 'get ...' or 'show <path>' on FortiOS, 'net show ...' on Cumulus Linux 4.x or 'nv show ...' on Cumulus Linux 5.x"`
	Username   string `json:"username,omitempty" jsonschema:"SSH username; if omitted, falls back to the DEVICE_USERNAME environment variable"`
	Port       int    `json:"port,omitempty" jsonschema:"SSH port, defaults to 22"`
	DeviceType string `json:"device_type,omitempty" jsonschema:"device OS type: eos (Arista), ios (Cisco IOS/IOS-XE), nxos (Cisco NX-OS), junos (Juniper JunOS), fortios (FortiGate/FortiOS), cumulus4x (Cumulus Linux 4.x) or cumulus5x (Cumulus Linux 5.x); if omitted, the platform is auto-detected over SSH and reported in the result"`
	VDOM       string `json:"vdom,omitempty" jsonschema:"FortiOS only: the VDOM to run in, one of those fortigate_list_vdoms lists; if omitted, the command runs where the account's session starts: its VDOM for an account limited to VDOMs, the global context for an account with global scope (fortigate_list_vdoms tells which)"`
}

// RunShowCommand executes an arbitrary show command on a network device.
func RunShowCommand(ctx context.Context, req *mcp.CallToolRequest, args RunShowCommandInput) (*mcp.CallToolResult, any, error) {
	if args.Host == "" {
		return nil, nil, fmt.Errorf("host is required")
	}
	if args.Username == "" {
		args.Username = os.Getenv("DEVICE_USERNAME")
	}
	if args.Username == "" {
		return nil, nil, fmt.Errorf("username is required: pass it as a parameter or set DEVICE_USERNAME")
	}

	if err := checkVDOMName(args.VDOM); err != nil {
		return nil, nil, err
	}

	// Without device_type, detection would log in to the device first, so
	// reject a command that no platform accepts before it does. With one,
	// the platform's own check below gives the more specific message.
	if strings.TrimSpace(args.DeviceType) == "" {
		if err := checkCommandOnAnyPlatform(args.Command); err != nil {
			return nil, nil, err
		}
	}

	cfg, rt, err := resolveTarget(ctx, args.Host, args.Port, args.Username, args.DeviceType)
	if err != nil {
		return nil, nil, fmt.Errorf("run_show_command: %w", err)
	}
	command, err := normalizeOperationalCommand(args.Command, rt.dt)
	if err != nil {
		if rt.source != sourceExplicit {
			return nil, nil, fmt.Errorf("%w (device_type %s was auto-detected)", err, rt.dt)
		}
		return nil, nil, err
	}

	slog.Info("run_show_command", "host", sanitizeLog(args.Host), "user", sanitizeLog(args.Username), "command", sanitizeLog(command)) //nolint:gosec // G706: values are sanitized by sanitizeLog before logging

	out, err := runOn(ctx, cfg, rt, args.VDOM, []string{command})
	if err != nil {
		logFailure(ctx, "run_show_command", err, "host", args.Host, "command", command)
		return nil, nil, runError(ctx, "run_show_command", cfg, rt, cumulus5CommandError(rt.dt, err))
	}

	res, err := obfuscatedResult(rt.dt, out)
	if err != nil {
		return nil, nil, fmt.Errorf("run_show_command: %w", err)
	}
	res.Content = append(res.Content, vdomNotice(args.VDOM)...)
	res.Content = append(res.Content, afterRun(cfg, rt, out, nil)...)
	slog.Info("run_show_command done", "host", args.Host, "bytes", len(out))
	return res, nil, nil
}
