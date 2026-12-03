package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
)

// syncAnnotation marks commands that read accounts (pull first) or may write them (push after).
const syncAnnotation = "sync"

const (
	syncReads  = "read"
	syncWrites = "write"
	syncBoth   = "read,write"
)

func newSyncCmd(s *service.Service) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Push this device's changes and pull everyone else's, now",
		Long: "Encrypted sync between your own devices through a mailbox they share: a folder that Syncthing,\n" +
			"Dropbox or a shared disk moves between them. The mailbox holds only signed, sealed blobs and never\n" +
			"sees a token, an account or a provider. `addition sync` with no subcommand pushes and pulls now;\n" +
			"other commands do it on their own (push after a write, pull before reading accounts).\n\n" +
			"Setting up and changing membership needs a person at a terminal: sync init, invite, join, approve,\n" +
			"remove, primary, pick and rotate. Status, devices and conflicts print JSON.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report, err := s.SyncNow(cmd.Context())
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), report)
		},
	}
	cmd.AddCommand(newSyncInitCmd(s), newSyncInviteCmd(s), newSyncJoinCmd(s), newSyncApproveCmd(s), newSyncRemoveCmd(s),
		newSyncPrimaryCmd(s), newSyncStatusCmd(s), newSyncDevicesCmd(s), newSyncConflictsCmd(s), newSyncPickCmd(s), newSyncHomeCmd(s), newSyncRotateCmd(s))
	return cmd
}

func newSyncInitCmd(s *service.Service) *cobra.Command {
	var location string
	cmd := &cobra.Command{
		Use:   "init --mailbox <folder>",
		Short: "Turn sync on with this device as the primary; shows the recovery kit once (human only)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, err := s.SyncInit(cmd.Context(), location)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
	cmd.Flags().StringVar(&location, "mailbox", "", "a folder your machines share (Syncthing, Dropbox, a shared disk)")
	return cmd
}

func newSyncInviteCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "invite",
		Short: "Show a one-time invite code for a new device on the terminal (primary, human only)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, err := s.SyncInvite(cmd.Context())
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
}

func newSyncJoinCmd(s *service.Service) *cobra.Command {
	var o service.JoinOptions
	cmd := &cobra.Command{
		Use:   "join --mailbox <folder> [--recovery] [--key-file]",
		Short: "Join a sync group with an invite code, or take it back with the recovery kit (human only)",
		Long: "Asks for the invite code at the terminal, posts a join request, and waits for the primary's\n" +
			"`addition sync approve`; both screens then show the same words. Run it again to continue a join\n" +
			"that is still waiting. --recovery asks for the recovery kit instead, for when no device is left.\n" +
			"A machine with no vault gets one first, as `addition init` makes (--key-file likewise).",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, err := s.SyncJoin(cmd.Context(), o)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
	cmd.Flags().StringVar(&o.Mailbox, "mailbox", "", "this machine's path to the shared mailbox folder")
	cmd.Flags().BoolVar(&o.Recovery, "recovery", false, "take the group over with the recovery kit")
	cmd.Flags().BoolVar(&o.KeyFile, "key-file", false, "when this creates the vault, keep its master key in a 0600 file")
	return cmd
}

func newSyncApproveCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "approve [device]",
		Short: "Approve a device that asked to join, once the words match on both screens (primary, human only)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			device := ""
			if len(args) == 1 {
				device = args[0]
			}
			out, err := s.SyncApprove(cmd.Context(), device)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
}

func newSyncRemoveCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "remove <device>",
		Short: "Cut a device off and list what it could have read, with how to rotate each (primary, human only)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out, err := s.SyncRemove(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
}

func newSyncRotateCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "rotate",
		Short: "Walk through revoking and rotating what a removed device could have read (human only)",
		Long: "After `addition sync remove`, or when `addition sync status` lists rotation steps, this goes through\n" +
			"each one at the terminal: it revokes by API where the provider allows it (the whole grant where the\n" +
			"provider revokes grants), opens the provider's page where only a person can act, and reconnects.\n" +
			"Progress is kept on this device, so running it again resumes. It prints every item and its state as JSON.",
		Args:        noArgs,
		Annotations: map[string]string{syncAnnotation: syncWrites},
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, err := s.SyncRotate(cmd.Context())
			if out != nil { // every item, even when a revocation failed
				if werr := writeJSON(cmd.OutOrStdout(), out); werr != nil {
					return werr
				}
			}
			return err
		},
	}
}

func newSyncPrimaryCmd(s *service.Service) *cobra.Command {
	var take bool
	cmd := &cobra.Command{
		Use:   "primary <device> | --take",
		Short: "Hand the primary role to another device, or take it with the recovery key (human only)",
		Long: "On the primary, `addition sync primary <device>` hands the role over. On any device of the group,\n" +
			"--take asks for the recovery key and makes this device the primary and only member: every other\n" +
			"device is removed and must be invited again.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if take == (len(args) == 1) {
				return usageError("name the device to hand the role to, or pass --take")
			}
			device := ""
			if len(args) == 1 {
				device = args[0]
			}
			out, err := s.SyncPrimary(cmd.Context(), device, take)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
	cmd.Flags().BoolVar(&take, "take", false, "take the primary role with the recovery key")
	return cmd
}

func newSyncStatusCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show this device's sync group, role, unpushed changes and warnings as JSON",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, err := s.SyncStatus(cmd.Context())
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
}

func newSyncDevicesCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "devices",
		Short: "List the group's devices, their membership version and when each was last heard from",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, err := s.SyncDevices(cmd.Context())
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
}

func newSyncConflictsCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "conflicts",
		Short: "List aliases and OAuth clients two devices created while apart",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, err := s.SyncConflicts(cmd.Context())
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
}

func newSyncPickCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:         "pick <app:alias | identity-root> <record>",
		Short:       "Keep one of the records in a conflict; the others are removed on every device (human only)",
		Args:        cobra.ExactArgs(2),
		Annotations: map[string]string{syncAnnotation: syncWrites},
		RunE: func(cmd *cobra.Command, args []string) error {
			out, err := s.SyncPick(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
}

func newSyncHomeCmd(s *service.Service) *cobra.Command {
	var f service.ConnectOptions
	cmd := &cobra.Command{
		Use:         "home <app>:<alias> [--no-browser]",
		Short:       "Move a rotating account's refresh token to this device with a fresh consent here",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{syncAnnotation: syncWrites},
		RunE: func(cmd *cobra.Command, args []string) error {
			f.Notices = cmd.ErrOrStderr()
			out, err := s.SyncHome(cmd.Context(), args[0], f)
			if out.Pending != nil {
				return writeJSON(cmd.OutOrStdout(), out.Pending)
			}
			return printConnected(cmd, out.Result, err)
		},
	}
	cmd.Flags().BoolVar(&f.NoBrowser, "no-browser", false, "print the authorize URL and finish later with `addition connect --complete`")
	return cmd
}

// syncNotice says on stderr, as one JSON line, when a command's changes stayed on this device or the mailbox
// could not be reached; the command itself still succeeds.
func syncNotice(cmd *cobra.Command, s *service.Service) {
	if !annotated(cmd, syncWrites) {
		return
	}
	if code, message := s.SyncNotice(cmd.Context()); code != "" {
		_ = writeJSON(cmd.ErrOrStderr(), map[string]map[string]string{"notice": {"code": code, "message": message}})
	}
}

func annotated(cmd *cobra.Command, want string) bool {
	for c := cmd; c != nil; c = c.Parent() {
		if v, ok := c.Annotations[syncAnnotation]; ok {
			return v == want || v == syncBoth
		}
	}
	return false
}

// noArgs refuses any positional argument without repeating it: a mistyped token must not reach stderr.
func noArgs(_ *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usageError(fmt.Sprintf("this command takes no arguments, and %d were given", len(args)))
	}
	return nil
}
