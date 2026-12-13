package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// event is a mark of the writer, when it arrived.
type event struct {
	mark, text string
	at         time.Time
}

// patience is how long the writer may take from one mark to the next, also in a machine that is very
// busy: after it, something is wrong.
const patience = 3 * time.Minute

// process is a writer in progress, seen from the process that kills it.
type process struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stderr bytes.Buffer // read only after the end
	events chan event   // closed when the process ends
	last   event
	killed bool
	opened bool
	// asked: SQLite was asked to confirm the step in progress.
	asked    bool
	patience time.Duration
	// openedWith is the state of the checkpoint right after the start.
	openedWith checkpoint
	// since is when the last mark came, and checkpointAt when a checkpoint was seen, if it was.
	since, checkpointAt time.Time
	// ended is the result of cmd.Wait, after done.
	ended error
	done  bool
}

// startWriter starts a writer over the data folder dir.
func startWriter(ctx context.Context, newCommand func(context.Context, string) *exec.Cmd, dir string) (*process, error) {
	p := &process{cmd: newCommand(ctx, dir), events: make(chan event, 64), patience: patience}
	p.cmd.Stderr = &p.stderr
	var err error
	if p.stdin, err = p.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	stdout, err := p.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := p.cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		defer close(p.events)
		lines := bufio.NewScanner(stdout)
		for lines.Scan() {
			mark, text, _ := strings.Cut(lines.Text(), " ")
			p.events <- event{mark, text, time.Now()}
		}
	}()
	return p, nil
}

func (p *process) send(c command) error {
	err := json.NewEncoder(p.stdin).Encode(c)
	if errors.Is(err, syscall.EPIPE) {
		return nil // it ended: until says why
	}
	return err
}

// next waits for the next mark. It returns false when the process ended.
func (p *process) next() (bool, error) {
	limit := time.NewTimer(p.patience)
	defer limit.Stop()
	select {
	case e, ok := <-p.events:
		if ok {
			p.last = e
		}
		return ok, nil
	case <-limit.C:
		return false, p.silence()
	}
}

func (p *process) silence() error {
	return fmt.Errorf("no word from the writer for %v, after %s %s", p.patience, p.last.mark, p.last.text)
}

// until waits for a mark, and calls each for it and for the ones before it.
func (p *process) until(mark string, each func(event) error) error {
	for {
		ok, err := p.next()
		if err != nil {
			return err
		}
		if !ok {
			return p.unexpectedEnd(mark)
		}
		if err := each(p.last); err != nil {
			return err
		}
		if p.last.mark == mark {
			return nil
		}
	}
}

// kill sends SIGKILL and returns once the process is gone, with what it still said.
func (p *process) kill(each func(event) error) error {
	p.killed = true
	_ = p.cmd.Process.Kill() // the error is that it ended before
	return p.drain(each)
}

// drain reads what the process says until it ends.
func (p *process) drain(each func(event) error) error {
	for {
		ok, err := p.next()
		if err != nil {
			return err
		}
		if !ok {
			p.wait()
			return nil
		}
		if err := each(p.last); err != nil {
			return err
		}
	}
}

func (p *process) wait() {
	if !p.done {
		p.ended, p.done = p.cmd.Wait(), true
	}
}

// interrupted reports whether it was our signal that ended the process, and not the end of its work. Any
// other end is an error.
func (p *process) interrupted() (bool, error) {
	p.wait()
	if p.ended == nil {
		return false, nil
	}
	status, ok := p.cmd.ProcessState.Sys().(syscall.WaitStatus)
	if p.killed && ok && status.Signaled() && status.Signal() == syscall.SIGKILL {
		return true, nil
	}
	return false, p.unexpectedEnd("its end")
}

func (p *process) unexpectedEnd(waited string) error {
	p.wait()
	return fmt.Errorf("the writer ended before %s (%v), after %s %s:\n%s", waited, p.cmd.ProcessState, p.last.mark, p.last.text,
		strings.TrimSpace(p.stderr.String()))
}

// abandon ends the process, whatever it is doing. It does nothing when it ended already.
func (p *process) abandon() {
	if !p.done {
		_ = p.kill(func(event) error { return nil })
	}
}
