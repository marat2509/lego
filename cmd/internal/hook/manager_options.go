package hook

import (
	"time"

	"github.com/go-acme/lego/v5/cmd/internal/storage"
)

type Option func(m *Manager)

// Noop is a no-op option.
func Noop(m *Manager) {}

// WithPre sets the pre-hook.
func WithPre(cmd string, timeout time.Duration) Option {
	return func(m *Manager) {
		appendAction(&m.pre, cmd, timeout)
	}
}

// WithPrependedPre prepends the pre-hook.
func WithPrependedPre(cmd string, timeout time.Duration) Option {
	return func(m *Manager) {
		prependAction(&m.pre, cmd, timeout)
	}
}

// WithDeploy sets the deploy-hook.
func WithDeploy(cmd string, timeout time.Duration) Option {
	return func(m *Manager) {
		appendAction(&m.deploy, cmd, timeout)
	}
}

// WithPrependedDeploy prepends the deploy-hook.
func WithPrependedDeploy(cmd string, timeout time.Duration) Option {
	return func(m *Manager) {
		prependAction(&m.deploy, cmd, timeout)
	}
}

// WithPost sets the post-hook.
func WithPost(cmd string, timeout time.Duration) Option {
	return func(m *Manager) {
		appendAction(&m.post, cmd, timeout)
	}
}

// WithPrependedPost prepends the post-hook.
func WithPrependedPost(cmd string, timeout time.Duration) Option {
	return func(m *Manager) {
		prependAction(&m.post, cmd, timeout)
	}
}

// WithAccountMetadata initializes the metadata with the account data.
func WithAccountMetadata(account *storage.Account) Option {
	return func(m *Manager) {
		if account == nil {
			return
		}

		addAccountMetadata(m.metadata, account)
	}
}

func appendAction(actions *[]Action, cmd string, timeout time.Duration) {
	if cmd == "" {
		return
	}

	*actions = append(*actions, Action{
		Cmd:     cmd,
		Timeout: timeout,
	})
}

func prependAction(actions *[]Action, cmd string, timeout time.Duration) {
	if cmd == "" {
		return
	}

	*actions = append([]Action{{
		Cmd:     cmd,
		Timeout: timeout,
	}}, *actions...)
}
