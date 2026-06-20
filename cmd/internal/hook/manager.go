package hook

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/cmd/internal/storage"
	"github.com/go-acme/lego/v5/log"
)

// Action represents a hook action.
type Action struct {
	Cmd     string
	Timeout time.Duration
}

// Manager manages hooks.
type Manager struct {
	certsStorage *storage.CertificatesStorage

	metadata map[string]string

	pre    []Action
	deploy []Action
	post   []Action
}

// NewManager creates a new hook Manager.
func NewManager(certsStorage *storage.CertificatesStorage, options ...Option) *Manager {
	m := &Manager{
		certsStorage: certsStorage,
		metadata:     make(map[string]string),
	}

	for _, option := range options {
		option(m)
	}

	return m
}

// Clone creates a new hook Manager.
// The metadata is cloned too.
func (h *Manager) Clone() *Manager {
	return &Manager{
		certsStorage: h.certsStorage,
		metadata:     maps.Clone(h.metadata),
		pre:          slices.Clone(h.pre),
		deploy:       slices.Clone(h.deploy),
		post:         slices.Clone(h.post),
	}
}

// PreForDomains runs the pre-hook if defined.
func (h *Manager) PreForDomains(ctx context.Context, certID string, request certificate.ObtainRequest) error {
	if len(h.pre) == 0 {
		return nil
	}

	keyType, err := request.EffectiveKeyType()
	if err != nil {
		return err
	}

	return h.preLaunch(ctx, certID, request.Domains, keyType)
}

// PreForCSR runs the pre-hook if defined.
func (h *Manager) PreForCSR(ctx context.Context, certID string, request certificate.ObtainForCSRRequest) error {
	if len(h.pre) == 0 {
		return nil
	}

	keyType, err := request.EffectiveKeyType()
	if err != nil {
		return err
	}

	return h.preLaunch(ctx, certID, certcrypto.ExtractDomainsCSR(request.CSR), keyType)
}

// Deploy runs the deploy-hook if defined.
func (h *Manager) Deploy(ctx context.Context, certRes *certificate.Resource, options *storage.SaveOptions) error {
	if len(h.deploy) == 0 {
		return nil
	}

	addCertificateMetadata(h.metadata, certRes.ID, certRes.Domains, certRes.KeyType)
	addCertificatePathsMetadata(h.metadata, certRes, h.certsStorage, options)

	return h.launch(ctx, "Deploy", "deploy", h.deploy)
}

// Post runs the post-hook if defined.
// This must be called inside a defer statement to ensure the hook is always run.
func (h *Manager) Post(ctx context.Context) error {
	if len(h.post) == 0 {
		return nil
	}

	return h.launch(ctx, "Post", "post", h.post)
}

func (h *Manager) preLaunch(ctx context.Context, certID string, domains []string, keyType certcrypto.KeyType) error {
	addCertificateMetadata(h.metadata, certID, domains, keyType)

	return h.launch(ctx, "Pre", "pre", h.pre)
}

func (h *Manager) launch(ctx context.Context, logLabel, errLabel string, actions []Action) error {
	for _, action := range actions {
		err := Launch(ctx, action.Cmd, action.Timeout, h.metadata)
		if err != nil {
			log.Error(logLabel+" hook.", log.ErrorAttr(err))

			return fmt.Errorf("%s hook: %w", errLabel, err)
		}
	}

	return nil
}
