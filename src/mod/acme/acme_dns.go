package acme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"imuslab.com/zoraxy/mod/acme/acmedns"
)

// Preprocessor function to get DNS challenge provider by name
func GetDnsChallengeProviderByName(dnsProvider string, dnsCredentials string, ppgTimeout int) (challenge.Provider, error) {
	// Unpack the dnsCredentials (json string) to map
	var dnsCredentialsMap map[string]any
	err := json.Unmarshal([]byte(dnsCredentials), &dnsCredentialsMap)
	if err != nil {
		return nil, err
	}

	// PollingInterval and PropagationTimeout are provider-level challenge
	// settings. JSON numbers are decoded as float64, while older saved profiles
	// may still contain strings; accept both without panicking.
	userDefinedPollingInterval := dnsCredentialInt(dnsCredentialsMap["PollingInterval"], 2)
	delete(dnsCredentialsMap, "PollingInterval")

	userDefinedPropagationTimeout := ppgTimeout
	if value, exists := dnsCredentialsMap["PropagationTimeout"]; exists {
		userDefinedPropagationTimeout = dnsCredentialInt(value, ppgTimeout)
	}
	delete(dnsCredentialsMap, "PropagationTimeout")

	providerConfigStructure, err := acmedns.GetProviderConfigStructure(dnsProvider)
	if err != nil {
		return nil, err
	}

	var hostURL *url.URL = nil
	for configTitle, configDataType := range providerConfigStructure {
		if configDataType == "*url.URL" {
			// Extract the hostURL from dnsCredentialsMap and delete it from the map
			// Prevent Unmarshal error when try to unmarshal the json to provider config struct on *url.URL type (ex. powerdns Host field)
			urlStrRaw := dnsCredentialsMap[configTitle]
			if urlStrRaw == nil {
				// If the url field is not provided, check next *url.URL field
				continue
			}
			urlStr := urlStrRaw.(string)
			delete(dnsCredentialsMap, configTitle)
			hostURL, err = url.Parse(urlStr)
			if err != nil {
				return nil, err
			}
			// Select first field
			break
		}
	}

	// Restructure dnsCredentials string from map
	dnsCredentialsBytes, err := json.Marshal(dnsCredentialsMap)
	if err != nil {
		return nil, err
	}
	dnsCredentials = string(dnsCredentialsBytes)

	// Using acmedns CICD pipeline generated datatype to optain the DNS provider
	provider, err := acmedns.GetDNSProviderByJsonConfig(
		dnsProvider,
		dnsCredentials,
		int64(userDefinedPropagationTimeout),
		int64(userDefinedPollingInterval),
		hostURL,
	)
	if err != nil {
		return nil, err
	}

	// Lego may call CleanUp with the already-cancelled challenge context. Use a
	// short independent context for cleanup so cancellation/timeout does not
	// leave the TXT record behind. Also clean up best-effort if Present failed
	// after partially creating the record.
	safeProvider := &cleanupSafeDNSProvider{Provider: provider}
	if timeoutProvider, ok := provider.(challenge.ProviderTimeout); ok {
		return &cleanupSafeDNSProviderWithTimeout{
			cleanupSafeDNSProvider: safeProvider,
			timeoutProvider:        timeoutProvider,
		}, nil
	}
	return safeProvider, nil
}

func dnsCredentialInt(value interface{}, fallback int) int {
	switch v := value.(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	case json.Number:
		if parsed, err := v.Int64(); err == nil {
			return int(parsed)
		}
	case string:
		if parsed, err := strconv.Atoi(v); err == nil {
			return parsed
		}
	}
	return fallback
}

type cleanupSafeDNSProvider struct {
	challenge.Provider
}

func (p *cleanupSafeDNSProvider) Present(ctx context.Context, domain, token, keyAuth string) error {
	err := p.Provider.Present(ctx, domain, token, keyAuth)
	if err == nil {
		return nil
	}

	cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if cleanupErr := p.Provider.CleanUp(cleanupCtx, domain, token, keyAuth); cleanupErr != nil {
		return errors.Join(err, fmt.Errorf("DNS challenge cleanup after failed presentation: %w", cleanupErr))
	}
	return err
}

func (p *cleanupSafeDNSProvider) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	if ctx.Err() == nil {
		return p.Provider.CleanUp(ctx, domain, token, keyAuth)
	}

	cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return p.Provider.CleanUp(cleanupCtx, domain, token, keyAuth)
}

type cleanupSafeDNSProviderWithTimeout struct {
	*cleanupSafeDNSProvider
	timeoutProvider challenge.ProviderTimeout
}

func (p *cleanupSafeDNSProviderWithTimeout) Timeout() (time.Duration, time.Duration) {
	return p.timeoutProvider.Timeout()
}
