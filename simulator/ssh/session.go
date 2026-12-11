package ssh

// The connection protocol (RFC 4254): session channels running a Shell.

import (
	"fmt"
	"slices"
	"strings"

	gossh "golang.org/x/crypto/ssh"
)

// Shell is a line-oriented command line. The server prints Banner and the
// prompt, echoes and edits what the user types, and calls Run for each line.
type Shell struct {
	Banner string
	// Prompt returns the prompt printed after the banner and after each
	// line's output. It may be empty, e.g. while output asks a question.
	Prompt func() string
	// Run returns line's output, and whether the session ends after it.
	// Output uses "\n" line endings.
	Run func(line string) (output string, exit bool)
}

const maxLine = 1024

type channel struct {
	peer   uint32
	pty    bool   // the client asked for a terminal: end lines with \r\n
	echo   bool   // echo input: a terminal without ECHO turned off
	shell  *Shell // set once a shell or exec request starts
	closed bool   // we sent CHANNEL_CLOSE
	line   []byte // the line being typed
	esc    int    // bytes of an escape sequence (e.g. an arrow key) still to skip
	lastCR bool
}

// sessions serves session channels until the client disconnects.
func (c *conn) sessions(sess Session) error {
	channels := map[uint32]*channel{}
	var nextID uint32
	for {
		p, err := c.read()
		if err != nil {
			return err
		}
		switch p[0] {
		case 80: // global request
			var m struct {
				Type      string `sshtype:"80"`
				WantReply bool
				Rest      []byte `ssh:"rest"`
			}
			if err := gossh.Unmarshal(p, &m); err == nil && m.WantReply {
				err = c.send([]byte{82}) // REQUEST_FAILURE
			}
			if err != nil {
				return err
			}
		case 90: // channel open
			var m struct {
				Type                    string `sshtype:"90"`
				Peer, Window, MaxPacket uint32
				Rest                    []byte `ssh:"rest"`
			}
			if err := gossh.Unmarshal(p, &m); err != nil {
				return err
			}
			if m.Type != "session" {
				err = c.write(struct {
					Peer          uint32 `sshtype:"92"`
					Reason        gossh.RejectionReason
					Message, Lang string
				}{m.Peer, gossh.UnknownChannelType, "only session channels are supported", ""})
			} else {
				channels[nextID] = &channel{peer: m.Peer}
				err = c.write(struct {
					Peer                  uint32 `sshtype:"91"`
					ID, Window, MaxPacket uint32
				}{m.Peer, nextID, 1 << 21, 1 << 15})
				nextID++
			}
			if err != nil {
				return err
			}
		case 94: // channel data
			var m struct {
				ID   uint32 `sshtype:"94"`
				Data []byte
			}
			if err := gossh.Unmarshal(p, &m); err != nil {
				return err
			}
			ch, ok := channels[m.ID]
			if !ok || ch.shell == nil || ch.closed {
				continue
			}
			// Give the window back as input is consumed, so typing never stalls.
			if err := c.write(struct {
				Peer uint32 `sshtype:"93"`
				N    uint32
			}{ch.peer, uint32(len(m.Data))}); err != nil {
				return err
			}
			if err := c.input(ch, m.Data); err != nil {
				return err
			}
		case 98: // channel request
			var m struct {
				ID        uint32 `sshtype:"98"`
				Request   string
				WantReply bool
				Payload   []byte `ssh:"rest"`
			}
			if err := gossh.Unmarshal(p, &m); err != nil {
				return err
			}
			ch, ok := channels[m.ID]
			if !ok {
				return fmt.Errorf("request for unknown channel %d", m.ID)
			}
			start := (m.Request == "shell" || m.Request == "exec") && ch.shell == nil && !ch.closed
			if m.Request == "pty-req" {
				ch.pty, ch.echo = true, ptyEcho(m.Payload)
			}
			if m.WantReply {
				reply := byte(100) // CHANNEL_FAILURE
				if start || slices.Contains([]string{"pty-req", "env", "window-change"}, m.Request) {
					reply = 99 // CHANNEL_SUCCESS
				}
				if err := c.send(append([]byte{reply}, gossh.Marshal(struct{ Peer uint32 }{ch.peer})...)); err != nil {
					return err
				}
			}
			if !start {
				continue
			}
			sh := c.srv.Shell(sess)
			ch.shell = &sh
			if m.Request == "shell" {
				err = c.output(ch, sh.Banner+sh.Prompt())
			} else {
				// Show the command as if typed at the prompt, then exit.
				var cmd struct{ Command string }
				gossh.Unmarshal(m.Payload, &cmd)
				prompt := sh.Prompt()
				out, _ := sh.Run(cmd.Command)
				if err = c.output(ch, prompt+cmd.Command+"\n"+out); err == nil {
					err = c.exit(ch)
				}
			}
			if err != nil {
				return err
			}
		case 97: // channel close
			var m struct {
				ID uint32 `sshtype:"97"`
			}
			if err := gossh.Unmarshal(p, &m); err != nil {
				return err
			}
			if ch, ok := channels[m.ID]; ok {
				if !ch.closed {
					if err := c.closeChannel(ch); err != nil {
						return err
					}
				}
				delete(channels, m.ID)
			}
		}
		// Window adjusts, EOF and anything else are ignored: the shell's
		// output is far smaller than any window.
	}
}

// input is the line discipline: it echoes typed characters (with a pty
// that hasn't turned ECHO off), handles backspace, skips escape sequences,
// and runs each complete line.
func (c *conn) input(ch *channel, data []byte) error {
	var out []byte
	echo := func(s string) {
		if ch.echo {
			out = append(out, s...)
		}
	}
	for _, b := range data {
		switch {
		case ch.esc > 0:
			ch.esc--
		case b == 0x1b: // ESC [ X or ESC O X
			ch.esc = 2
		case b == '\n' && ch.lastCR: // the \n of \r\n
		case b == '\r' || b == '\n':
			echo("\n")
			output, exit := ch.shell.Run(string(ch.line))
			ch.line = ch.line[:0]
			out = append(out, output...)
			if exit {
				if err := c.output(ch, string(out)); err != nil {
					return err
				}
				return c.exit(ch)
			}
			out = append(out, ch.shell.Prompt()...)
		case b == 0x7f || b == '\b':
			if len(ch.line) > 0 {
				ch.line = ch.line[:len(ch.line)-1]
				echo("\b \b")
			}
		case b >= 0x20 && b < 0x7f && len(ch.line) < maxLine:
			ch.line = append(ch.line, b)
			echo(string(b))
		}
		ch.lastCR = b == '\r'
	}
	return c.output(ch, string(out))
}

// output sends s to the client, with \r\n line endings for a terminal.
func (c *conn) output(ch *channel, s string) error {
	if s == "" {
		return nil
	}
	if ch.pty {
		s = strings.ReplaceAll(s, "\n", "\r\n")
	}
	return c.write(struct {
		Peer uint32 `sshtype:"94"`
		Data []byte
	}{ch.peer, []byte(s)})
}

// exit ends the session with status 0 and closes the channel.
func (c *conn) exit(ch *channel) error {
	for _, msg := range []any{
		struct {
			Peer      uint32 `sshtype:"98"`
			Request   string
			WantReply bool
			Status    uint32
		}{ch.peer, "exit-status", false, 0},
		struct {
			Peer uint32 `sshtype:"96"` // EOF
		}{ch.peer},
	} {
		if err := c.write(msg); err != nil {
			return err
		}
	}
	return c.closeChannel(ch)
}

func (c *conn) closeChannel(ch *channel) error {
	ch.closed = true
	return c.write(struct {
		Peer uint32 `sshtype:"97"`
	}{ch.peer})
}

// ptyEcho reports whether a pty-req (RFC 4254 §6.2) leaves echo on: its
// encoded terminal modes (§8) don't set ECHO (opcode 53) to 0.
func ptyEcho(payload []byte) bool {
	var req struct {
		Term             string
		Cols, Rows, W, H uint32
		Modes            string
	}
	if gossh.Unmarshal(payload, &req) != nil {
		return true
	}
	modes := []byte(req.Modes)
	for len(modes) >= 5 && modes[0] != 0 && modes[0] < 160 {
		op, value := modes[0], uint32(modes[1])<<24|uint32(modes[2])<<16|uint32(modes[3])<<8|uint32(modes[4])
		if op == 53 {
			return value != 0
		}
		modes = modes[5:]
	}
	return true
}
