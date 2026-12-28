package config

import (
	"time"

	"otc-auth/common"
)

const lockTimeout = 10 * time.Second

// WithFileLock runs fn while holding an exclusive lock next to the config file, so that
// otc-auth processes never read or replace the file while another one writes it.
// It is not reentrant: fn must not call another locked function of this package.
func WithFileLock(fn func() error) error {
	configPath, err := effectiveConfigPath()
	if err != nil {
		return err
	}
	return common.WithFileLock(configPath+".lock", lockTimeout, fn)
}

func mustWithFileLock(fn func()) {
	err := WithFileLock(func() error {
		fn()
		return nil
	})
	if err != nil {
		common.ThrowError(err)
	}
}

func LoadCloudConfig(domainName string) error {
	return WithFileLock(func() error { return loadCloudConfig(domainName) })
}

func GetActiveCloudConfig() (*Cloud, error) {
	var cloud *Cloud
	err := WithFileLock(func() error {
		var err error
		cloud, err = getActiveCloudConfig()
		return err
	})
	return cloud, err
}

func RemoveCloudConfig(domainName string) {
	mustWithFileLock(func() { removeCloudConfigIfExists(domainName) })
}

func UpdateClusters(clusters Clusters) {
	mustWithFileLock(func() { updateClusters(clusters) })
}

func UpdateProjects(projects Projects) {
	mustWithFileLock(func() { updateProjects(projects) })
}

func UpdateCloudConfig(updatedCloud Cloud) {
	mustWithFileLock(func() { updateCloudConfig(updatedCloud) })
}
