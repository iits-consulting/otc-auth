package test_test

import (
	"os"
	"testing"

	"otc-auth/common"
	"otc-auth/config"
)

const firstDomain = "firstDomain"

// Keeps the tests away from the developer's real ~/.otc-auth-config.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "otc-auth-test")
	if err != nil {
		panic(err)
	}
	config.SetCustomConfigFilePath(dir)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func TestLoadCloudConfig_init(t *testing.T) {
	err := config.LoadCloudConfig(firstDomain)
	if err != nil {
		t.Errorf("could not load cloud config: %v", err)
	}

	activeCloud, err := config.GetActiveCloudConfig()
	if err != nil {
		common.ThrowError(err)
	}
	result := activeCloud.Domain
	if result.Name != firstDomain {
		t.Errorf("Expected result to contain cloud: %s, but result contains: %s ", firstDomain, result.Name)
	}
}

func TestLoadCloudConfig_two_domains(t *testing.T) {
	secondDomain := "second"

	err := config.LoadCloudConfig(firstDomain)
	if err != nil {
		t.Errorf("Error loading first cloud: %s", err)
	}
	err = config.LoadCloudConfig(secondDomain)
	if err != nil {
		t.Errorf("Error loading second cloud: %s", err)
	}

	activeCloud, err := config.GetActiveCloudConfig()
	if err != nil {
		common.ThrowError(err)
	}
	result := activeCloud.Domain
	if result.Name != secondDomain {
		t.Errorf("Expected result to contain cloud: %s, but result contains: %s ", secondDomain, result.Name)
	}
}

func TestLoadCloudConfig_make_domain_twice_active(t *testing.T) {
	err := config.LoadCloudConfig(firstDomain)
	if err != nil {
		t.Errorf("Error loading first cloud: %s", err)
	}
	err = config.LoadCloudConfig(firstDomain)
	if err != nil {
		t.Errorf("Error loading second cloud: %s", err)
	}

	activeCloud, err := config.GetActiveCloudConfig()
	if err != nil {
		common.ThrowError(err)
	}

	result := activeCloud.Domain
	if result.Name != firstDomain {
		t.Errorf("Expected result to contain cloud: %s, but result contains: %s ", firstDomain, result.Name)
	}
}
