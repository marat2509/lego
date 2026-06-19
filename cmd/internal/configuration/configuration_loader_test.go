package configuration

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-acme/lego/v5/lego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFindDefaultConfigurationFile(t *testing.T) {
	t.Run("local configuration takes precedence over global configuration", func(t *testing.T) {
		cwd := t.TempDir()
		t.Chdir(cwd)

		global := filepath.Join(t.TempDir(), "etc", "lego", "lego.yaml")
		setDefaultConfigurationFiles(t, []string{
			".lego.yml",
			".lego.yaml",
			global,
		})

		createConfigFile(t, filepath.Join(cwd, ".lego.yaml"))
		createConfigFile(t, global)

		filename, err := FindDefaultConfigurationFile()
		require.NoError(t, err)

		assert.Equal(t, filepath.Join(cwd, ".lego.yaml"), filename)
	})

	t.Run("uses global yaml configuration when local configuration is missing", func(t *testing.T) {
		t.Chdir(t.TempDir())

		global := filepath.Join(t.TempDir(), "etc", "lego", "lego.yaml")
		setDefaultConfigurationFiles(t, []string{
			".lego.yml",
			".lego.yaml",
			global,
		})

		createConfigFile(t, global)

		filename, err := FindDefaultConfigurationFile()
		require.NoError(t, err)

		assert.Equal(t, global, filename)
	})

	t.Run("uses global yml configuration when global yaml is missing", func(t *testing.T) {
		t.Chdir(t.TempDir())

		globalYAML := filepath.Join(t.TempDir(), "etc", "lego", "lego.yaml")
		globalYML := filepath.Join(t.TempDir(), "etc", "lego", "lego.yml")
		setDefaultConfigurationFiles(t, []string{
			".lego.yml",
			".lego.yaml",
			globalYAML,
			globalYML,
		})

		createConfigFile(t, globalYML)

		filename, err := FindDefaultConfigurationFile()
		require.NoError(t, err)

		assert.Equal(t, globalYML, filename)
	})

	t.Run("returns file not found error when no default configuration exists", func(t *testing.T) {
		t.Chdir(t.TempDir())

		setDefaultConfigurationFiles(t, []string{
			".lego.yml",
			".lego.yaml",
			filepath.Join(t.TempDir(), "etc", "lego", "lego.yaml"),
			filepath.Join(t.TempDir(), "etc", "lego", "lego.yml"),
		})

		_, err := FindDefaultConfigurationFile()

		var fileNotFound *FileNotFoundError
		assert.True(t, errors.As(err, &fileNotFound))
	})
}

func TestGetServerConfig(t *testing.T) {
	testCases := []struct {
		desc     string
		cfg      *Configuration
		expected *Server
	}{
		{
			desc: "No server on account",
			cfg: &Configuration{
				Accounts: map[string]*Account{
					"acc01": {},
				},
			},
			expected: &Server{
				URL:                 lego.DirectoryURLLetsEncrypt,
				OverallRequestLimit: 18,
			},
		},
		{
			desc: "server shortcode on account",
			cfg: &Configuration{
				Accounts: map[string]*Account{
					"acc01": {
						Server: lego.CodeLetsEncryptStaging,
					},
				},
			},
			expected: &Server{
				URL:                 lego.DirectoryURLLetsEncryptStaging,
				OverallRequestLimit: 18,
			},
		},
		{
			desc: "server URL on account",
			cfg: &Configuration{
				Accounts: map[string]*Account{
					"acc01": {
						Server: "https://example.com/acme/directory",
					},
				},
			},
			expected: &Server{
				URL:                 "https://example.com/acme/directory",
				OverallRequestLimit: 18,
			},
		},
		{
			desc: "server configuration reference",
			cfg: &Configuration{
				Servers: map[string]*Server{
					"foo": {
						URL:                 "https://example.com/acme/directory",
						OverallRequestLimit: 6,
					},
				},
				Accounts: map[string]*Account{
					"acc01": {
						Server: "foo",
					},
				},
			},
			expected: &Server{
				URL:                 "https://example.com/acme/directory",
				OverallRequestLimit: 6,
			},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			srv := GetServerConfig(test.cfg, "acc01")

			assert.Equal(t, test.expected, srv)
		})
	}
}

func setDefaultConfigurationFiles(t *testing.T, filenames []string) {
	t.Helper()

	oldFilenames := defaultConfigurationFiles
	defaultConfigurationFiles = filenames

	t.Cleanup(func() {
		defaultConfigurationFiles = oldFilenames
	})
}

func createConfigFile(t *testing.T, filename string) {
	t.Helper()

	err := os.MkdirAll(filepath.Dir(filename), 0o755)
	require.NoError(t, err)

	err = os.WriteFile(filename, []byte("certificates: {}\n"), 0o644)
	require.NoError(t, err)
}
