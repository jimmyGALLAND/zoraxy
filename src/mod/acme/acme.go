// Package acme handles the acme issuing process
package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/challenge/http01"
	"github.com/go-acme/lego/v5/lego"
	legolog "github.com/go-acme/lego/v5/log"
	"github.com/go-acme/lego/v5/registration"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/netutils"
	"imuslab.com/zoraxy/mod/utils"
)

var defaultNameservers = []string{
	"8.8.8.8:53", // Google DNS
	"8.8.4.4:53", // Google DNS
	"1.1.1.1:53", // Cloudflare DNS
	"1.0.0.1:53", // Cloudflare DNS
}

type CertificateInfoJSON struct {
	AcmeName                     string   `json:"acme_name"`                       // ACME provider name
	AcmeUrl                      string   `json:"acme_url"`                        // Custom ACME URL (if any)
	SkipTLS                      bool     `json:"skip_tls"`                        // Skip TLS verification of upstream
	UseDNS                       bool     `json:"dns"`                             // Use DNS challenge
	PropTimeout                  int      `json:"prop_time"`                       // Propagation timeout
	DNSServers                   []string `json:"dnsServers"`                      // DNS servers
	DisableRecursiveNssCheck     bool     `json:"disable_recursive_nss_check"`     // Disable Recursive NSs Propagation Check
	DisableAuthoritativeNssCheck bool     `json:"disable_authoritative_nss_check"` // Disable Authoritative NSs Propagation Check
}

type EABConfig struct {
	Kid     string `json:"kid"`
	HmacKey string `json:"HmacKey"`
}

// ACMEHandler handles ACME-related operations.
var legoCertificateOperationMu sync.Mutex

type acmeSlogWriter struct {
	mu sync.Mutex
	writeLine func(string)
}

func (w *acmeSlogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, line := range strings.Split(strings.TrimSpace(string(p)), "\n") {
		if line != "" && w.writeLine != nil {
			w.writeLine(line)
		}
	}
	return len(p), nil
}

type ACMEHandler struct {
	Port           string
	Database       *database.Database
	Logger         *logger.Logger
	TestMode       bool
	KeyFileMode    os.FileMode
	PublicFileMode os.FileMode
}

// NewACME creates a new ACMEHandler instance.
func NewACME(
	port string, database *database.Database,
	logger *logger.Logger, testMode bool, keyFileMode os.FileMode, publicFileMode os.FileMode,
) *ACMEHandler {
	return &ACMEHandler{
		Port:           port,
		Database:       database,
		Logger:         logger,
		TestMode:       testMode,
		KeyFileMode:    keyFileMode,
		PublicFileMode: publicFileMode,
	}
}

func (a *ACMEHandler) Logf(message string, err error) {
	a.Logger.PrintAndLog("ACME", message, err)
}

// Close closes the ACMEHandler.
// ACME Handler does not need to close anything
// Function defined for future compatibility
func (a *ACMEHandler) Close() error {
	return nil
}

func (a *ACMEHandler) writeFileWithMode(filename string, data []byte, mode os.FileMode) error {
	err := os.WriteFile(filename, data, mode)
	if err != nil {
		return err
	}

	return os.Chmod(filename, mode)
}

// ObtainCert obtains a certificate without a managed CA profile. It is kept for
// callers that predate profile-specific ACME account and EAB state.
func (a *ACMEHandler) ObtainCert(domains []string, certificateName string, email string, caName string, caUrl string, skipTLS bool, useDNS bool, propagationTimeout int, dnsServers string, disableRecursiveNssCheck bool, disableAuthoritativeNssCheck bool) (bool, error) {
	return a.ObtainCertWithProfile(domains, certificateName, email, caName, caUrl, skipTLS, useDNS, propagationTimeout, dnsServers,  disableRecursiveNssCheck, disableAuthoritativeNssCheck, "", "")
}

// ObtainCertWithProfile obtains a certificate using profile-specific ACME
// account and EAB state.
func (a *ACMEHandler) ObtainCertWithProfile(domains []string, certificateName string, email string, caName string, caUrl string, skipTLS bool, useDNS bool, propagationTimeout int, dnsServers string, disableRecursiveNssCheck bool, disableAuthoritativeNssCheck bool, caProfileID string, dnsProfileID string) (bool, error) {
	return a.ObtainCertWithProfileContext(context.Background(), domains, certificateName, email, caName, caUrl, skipTLS, useDNS, propagationTimeout, dnsServers, disableRecursiveNssCheck, disableAuthoritativeNssCheck, caProfileID, dnsProfileID)
}


type acmeLogCallbackKey struct{}

// ObtainCertWithProfileContext obtains a certificate using the lifetime of the
// caller's context. HTTP callers can therefore cancel the ACME operation by
// disconnecting or aborting the request.
func (a *ACMEHandler) ObtainCertWithProfileContext(ctx context.Context, domains []string, certificateName string, email string, caName string, caUrl string, skipTLS bool, useDNS bool, propagationTimeout int, dnsServers string, disableRecursiveNssCheck bool, disableAuthoritativeNssCheck bool, caProfileID string, dnsProfileID string) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
}

func (a *ACMEHandler) logWithContext(ctx context.Context, message string, err error) {
	a.Logf(message, err)
	if callback, ok := ctx.Value(acmeLogCallbackKey{}).(func(string)); ok {
		line := message
		if err != nil { line += ": " + err.Error() }
		callback(line)
	}
}

// ObtainCertWithProfileContext allows a request-scoped logger and cancellation.
func (a *ACMEHandler) ObtainCertWithProfileContext(ctx context.Context, domains []string, certificateName string, email string, caName string, caUrl string, skipTLS bool, useDNS bool, propagationTimeout int, dnsServers string, disableRecursiveNssCheck bool, disableAuthoritativeNssCheck bool, caProfileID string, dnsProfileID string) (bool, error) {
	// Lego v5 exposes its structured logger as a package default. Serialize
	// certificate operations so this request can safely capture its live output.
	legoCertificateOperationMu.Lock()
	defer legoCertificateOperationMu.Unlock()
	if callback, ok := ctx.Value(acmeLogCallbackKey{}).(func(string)); ok {
		previousLogger := legolog.Default()
		legolog.SetDefault(slog.New(slog.NewTextHandler(&acmeSlogWriter{writeLine: callback}, &slog.HandlerOptions{Level: slog.LevelDebug})))
		defer legolog.SetDefault(previousLogger)
	}

	a.logWithContext(ctx, "Obtaining certificate for: "+strings.Join(domains, ", "), nil)

	// Resolve the CA directory URL before creating an account or config,
	// so we can check for an existing account before generating a new key.
	//
	// Fallback to Let's Encrypt if it is not set
	if caName == "" {
		caName = "Let's Encrypt"
	}

	// setup the custom ACME url endpoint.
	if caName == "custom" {
		a.logWithContext(ctx, "Using Custom ACME "+caUrl+" for CA Directory URL", nil)
	} else if caUrl == "" {
		// if not custom ACME url, load it from ca.json
		caLinkOverwrite, err := loadCAApiServerFromName(caName, a.TestMode)
		if err == nil {
			caUrl = caLinkOverwrite
			a.logWithContext(ctx, "Using "+caLinkOverwrite+" for CA Directory URL", nil)
		} else {
			caUrl, _ = loadCAApiServerFromName("Let's Encrypt", a.TestMode)
			a.logWithContext(ctx, "Using Default ACME "+caUrl+" for CA Directory URL", nil)
		}
	} else {
		a.logWithContext(ctx, "Using "+caUrl+" for CA Directory URL", nil)
	}

	// Reuse a previously registered ACME account for this CA if one is stored
	// in the database. Only generate a new account key if no stored account
	// is found.
	var adminUser ACMEUser
	accountLoaded := false
	if loadedKey, loadedReg, ok := a.loadACMEAccount(caUrl, email, caProfileID); ok {
		adminUser = ACMEUser{
			Email:        email,
			key:          loadedKey,
			Registration: loadedReg,
		}
		accountLoaded = true
		a.logWithContext(ctx, "Reusing existing ACME account for "+caUrl, nil)
	} else {
		// generate private key
		privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			a.logWithContext(ctx, "Private key generation failed", err)
			return false, err
		}
		// create a admin user for our new generation
		adminUser = ACMEUser{
			Email: email,
			key:   privateKey,
		}
	}

	// create config
	config := lego.NewConfig(&adminUser)
	config.CADirURL = caUrl

	// skip TLS verify if need
	// Ref: https://github.com/go-acme/lego/blob/6af2c756ac73a9cb401621afca722d0f4112b1b8/lego/client_config.go#L74
	if skipTLS {
		a.logWithContext(ctx, "Ignoring TLS/SSL Verification Error for ACME Server", nil)
		config.HTTPClient.Transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   30 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		}
	}

	client, err := lego.NewClient(config)
	if err != nil {
		a.logWithContext(ctx, "Failed to spawn new ACME client from current config", err)
		return false, err
	}

	// Load certificate info from JSON file
	certInfo, err := LoadCertInfoJSON(fmt.Sprintf("./conf/certs/%s.json", certificateName))
	if err == nil {
		if dnsProfileID == "http" {
			useDNS = false
		} else if dnsProfileID != "" {
			useDNS = true
		} else {
			useDNS = certInfo.UseDNS
		}
		if dnsServers == "" && certInfo.DNSServers != nil && len(certInfo.DNSServers) > 0 {
			dnsServers = strings.Join(certInfo.DNSServers, ",")
		}
		if certInfo.PropTimeout > 0 {
			propagationTimeout = certInfo.PropTimeout
		}
		if certInfo.DisableRecursiveNssCheck {
			disableRecursiveNssCheck = certInfo.DisableRecursiveNssCheck
		}
		if certInfo.DisableAuthoritativeNssCheck {
			disableAuthoritativeNssCheck = certInfo.DisableAuthoritativeNssCheck
		}
	}

	// Ensure at least one NSs propagation check is enabled
	// When disabling authoritative NSs check, recursive NSs check must stay enabled
	if disableAuthoritativeNssCheck && disableRecursiveNssCheck {
		a.logWithContext(ctx, "DisableAuthoritativeNssCheck requires recursive NSs check to be enabled; forcing DisableRecursiveNssCheck = false", nil)
		disableRecursiveNssCheck = false
	}

	// Clean DNS servers
	dnsNameservers := strings.Split(dnsServers, ",")
	for i := range dnsNameservers {
		dnsNameservers[i] = strings.TrimSpace(dnsNameservers[i])
	}

	// setup how to receive challenge
	obtainCtx := ctx
	if useDNS {
		if !a.Database.TableExists("acme") {
			a.Database.NewTable("acme")
			return false, errors.New("DNS Provider and DNS Credential configuration required for ACME Provider (Error -1)")
		}

		var dnsCredentials string
		credentialKey := certificateName + "_dns_credentials"
		providerKey := certificateName + "_dns_provider"
		if dnsProfileID != "" && dnsProfileID != "http" {
			credentialKey = "dns_profile_" + dnsProfileID + "_credentials"
			providerKey = "dns_profile_" + dnsProfileID + "_provider"
		}
		if !a.Database.KeyExists("acme", providerKey) || !a.Database.KeyExists("acme", credentialKey) {
			return false, errors.New("DNS Provider and DNS Credential configuration required for the selected DNS Challenge profile")
		}
		err := a.Database.Read("acme", credentialKey, &dnsCredentials)
		if err != nil {
			a.logWithContext(ctx, "Read DNS credential failed", err)
			return false, err
		}

		var dnsProvider string
		err = a.Database.Read("acme", providerKey, &dnsProvider)
		if err != nil {
			a.logWithContext(ctx, "Read DNS Provider failed", err)
			return false, err
		}

		provider, err := GetDnsChallengeProviderByName(dnsProvider, dnsCredentials, propagationTimeout)
		if err != nil {
			a.logWithContext(ctx, "Unable to resolve DNS challenge provider", err)
			return false, err
		}

		// Lego's DNS propagation loop has its own ProviderTimeout, but its
		// polling loop does not observe context cancellation directly. Cancel
		// the operation at the same deadline and make each pre-check return
		// immediately when the request context is cancelled.
		dnsCtx, cancelDNS := context.WithCancel(ctx)
		defer cancelDNS()
		obtainCtx = dnsCtx
		var propagationTimer *time.Timer
		var propagationTimerOnce sync.Once
		defer func() {
			if propagationTimer != nil {
				propagationTimer.Stop()
			}
		}()

		propagationTimeoutDuration := dns01.DefaultPropagationTimeout
		if timeoutProvider, ok := provider.(challenge.ProviderTimeout); ok {
			if timeout, _ := timeoutProvider.Timeout(); timeout > 0 {
				propagationTimeoutDuration = timeout
			}
		}

		opts := &dns01.Options{}

		if len(dnsNameservers) > 0 && dnsNameservers[0] != "" {
			a.logWithContext(ctx, "Using DNS servers: "+strings.Join(dnsNameservers, ", "), nil)
			opts.RecursiveNameservers = dnsNameservers
		} else {
			// Use default DNS-01 nameservers if dnsServers is empty
			opts.RecursiveNameservers = defaultNameservers
		}

		dns01.SetDefaultClient(dns01.NewClient(opts))

		dnsOpts := []dns01.ChallengeOption{
			dns01.WrapPreCheck(func(checkCtx context.Context, domain, fqdn, value string, check dns01.PreCheckFunc) (bool, error) {
				propagationTimerOnce.Do(func() {
					propagationTimer = time.AfterFunc(propagationTimeoutDuration, cancelDNS)
				})
				if err := checkCtx.Err(); err != nil {
					return true, err
				}
				return check(checkCtx, fqdn, value)
			}),
		}
		if disableRecursiveNssCheck {
			dnsOpts = append(dnsOpts, dns01.DisableRecursiveNSsPropagationRequirement())
		}
		if disableAuthoritativeNssCheck {
			dnsOpts = append(dnsOpts, dns01.DisableAuthoritativeNssPropagationRequirement())
		}
		err = client.Challenge.SetDNS01Provider(provider, dnsOpts...)
		if err != nil {
			a.logWithContext(ctx, "Failed to resolve DNS01 Provider", err)
			return false, err
		}
	} else {
		err = client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", a.Port))
		if err != nil {
			a.logWithContext(ctx, "Failed to resolve HTTP01 Provider", err)
			return false, err
		}
	}

	// New users will need to register
	/*
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			log.Println(err)
			return false, err
		}
	*/
	var reg *acme.ExtendedAccount
	// New users will need to register. If we reused an account loaded from
	// disk, it is already registered - registering again would count against
	// the CA's "new registrations per IP" rate limit, so skip it entirely.
	if accountLoaded {
		reg = adminUser.Registration
	} else if client.GetServerMetadata().ExternalAccountRequired {
		a.logWithContext(ctx, "External Account Required for this ACME Provider", nil)
		a.logWithContext(ctx, "Registering ACME account with External Account Binding...", nil)
		// IF KID and HmacEncoded is overidden

		if !a.Database.TableExists("acme") {
			a.Database.NewTable("acme")
			return false, errors.New("kid and HmacEncoded configuration required for ACME Provider (Error -1)")
		}

		eabKeyPrefix := config.CADirURL
		if caProfileID != "" {
			eabKeyPrefix = eabProfileKeyPrefix(caProfileID)
		}

		if !a.Database.KeyExists("acme", eabKeyPrefix+"_kid") || !a.Database.KeyExists("acme", eabKeyPrefix+"_hmacEncoded") {
			return false, errors.New("kid and HmacEncoded configuration required for ACME Provider (Error -2)")
		}

		var kid string
		var hmacEncoded string
		err := a.Database.Read("acme", eabKeyPrefix+"_kid", &kid)
		if err != nil {
			a.logWithContext(ctx, "Failed to read kid from database", err)
			return false, err
		}

		err = a.Database.Read("acme", eabKeyPrefix+"_hmacEncoded", &hmacEncoded)
		if err != nil {
			a.logWithContext(ctx, "Failed to read HMAC from database", err)
			return false, err
		}

		a.logWithContext(ctx, "EAB Credential retrieved: "+kid+" / "+hmacEncoded, nil)
		if kid != "" && hmacEncoded != "" {
			reg, err = client.Registration.RegisterWithExternalAccountBinding(ctx, registration.RegisterEABOptions{
				TermsOfServiceAgreed: true,
				Kid:                  kid,
				HmacEncoded:          hmacEncoded,
			})
		}
		if err != nil {
			a.logWithContext(ctx, "Register with external account binder failed", err)
			return false, err
		}
		// return false, errors.New("External Account Required for this ACME Provider.")
	} else {
		a.logWithContext(ctx, "Registering ACME account with the certificate authority...", nil)
		reg, err = client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			a.logWithContext(ctx, "Unable to register client", err)
			return false, err
		}
	}
	adminUser.Registration = reg

	// Persist a freshly registered account so future certificate requests and
	// renewals reuse it instead of registering a brand new account each time.
	if !accountLoaded && reg != nil {
		if serr := a.saveACMEAccount(config.CADirURL, &adminUser, caProfileID); serr != nil {
			a.logWithContext(ctx, "Failed to persist ACME account (may hit account create limits, try a different IP)", serr)
		} else {
			a.logWithContext(ctx, "Persisted ACME account for reuse on "+config.CADirURL, nil)
		}
	}

	// obtain the certificate
	request := certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
		KeyType: certcrypto.RSA2048,
	}

	a.logWithContext(ctx, "Submitting certificate order to the ACME server for "+strings.Join(domains, ", "), nil)
	certificates, err := client.Certificate.Obtain(obtainCtx, request)


	if err != nil {
		a.logWithContext(ctx, "Obtain certificate failed", err)
		return false, err
	}

	// Each certificate comes back with the cert bytes, the bytes of the client's
	// private key, and a certificate URL.
	err = a.writeFileWithMode("./conf/certs/"+certificateName+".pem", certificates.Certificate, a.PublicFileMode)
	if err != nil {
		a.logWithContext(ctx, "Failed to write public key to disk", err)
		return false, err
	}
	err = a.writeFileWithMode("./conf/certs/"+certificateName+".key", certificates.PrivateKey, a.KeyFileMode)
	if err != nil {
		a.logWithContext(ctx, "Failed to write private key to disk", err)
		return false, err
	}

	// Save certificate's ACME info for renew usage
	certInfo = &CertificateInfoJSON{
		AcmeName:                     caName,
		AcmeUrl:                      caUrl,
		SkipTLS:                      skipTLS,
		UseDNS:                       useDNS,
		PropTimeout:                  propagationTimeout,
		DNSServers:                   dnsNameservers,
		DisableRecursiveNssCheck:     disableRecursiveNssCheck,
		DisableAuthoritativeNssCheck: disableAuthoritativeNssCheck,
	}

	certInfoBytes, err := json.Marshal(certInfo)
	if err != nil {
		a.logWithContext(ctx, "Marshal certificate renew config failed", err)
		return false, err
	}

	err = a.writeFileWithMode("./conf/certs/"+certificateName+".json", certInfoBytes, a.PublicFileMode)
	if err != nil {
		a.logWithContext(ctx, "Failed to write certificate renew config to file", err)
		return false, err
	}

	return true, nil
}

// CheckCertificate returns a list of domains that are in expired certificates.
// It will return all domains that is in expired certificates
// *** if there is a vaild certificate contains the domain and there is a expired certificate contains the same domain
// it will said expired as well!
func (a *ACMEHandler) CheckCertificate() []string {
	// read from dir
	filenames, err := os.ReadDir("./conf/certs/")

	expiredCerts := []string{}

	if err != nil {
		a.Logf("Failed to load certificate folder", err)
		return []string{}
	}

	for _, filename := range filenames {
		certFilepath := filepath.Join("./conf/certs/", filename.Name())

		certBytes, err := os.ReadFile(certFilepath)
		if err != nil {
			// Unable to load this file
			continue
		} else {
			// Cert loaded. Check its expiry time
			block, _ := pem.Decode(certBytes)
			if block != nil {
				cert, err := x509.ParseCertificate(block.Bytes)
				if err == nil {
					elapsed := time.Since(cert.NotAfter)
					if elapsed > 0 {
						// if it is expired then add it in
						// make sure it's uniqueless
						for _, dnsName := range cert.DNSNames {
							if !contains(expiredCerts, dnsName) {
								expiredCerts = append(expiredCerts, dnsName)
							}
						}
						if !contains(expiredCerts, cert.Subject.CommonName) {
							expiredCerts = append(expiredCerts, cert.Subject.CommonName)
						}
					}
				}
			}
		}
	}

	return expiredCerts
}

// return the current port number
func (a *ACMEHandler) Getport() string {
	return a.Port
}

// contains checks if a string is present in a slice.
func contains(slice []string, str string) bool {
	for _, s := range slice {
		if s == str {
			return true
		}
	}
	return false
}

// HandleGetExpiredDomains handles the HTTP GET request to retrieve the list of expired domains.
// It calls the CheckCertificate method to obtain the expired domains and sends a JSON response
// containing the list of expired domains.
func (a *ACMEHandler) HandleGetExpiredDomains(w http.ResponseWriter, r *http.Request) {
	type ExpiredDomains struct {
		Domain []string `json:"domain"`
	}

	info := ExpiredDomains{
		Domain: a.CheckCertificate(),
	}

	js, _ := json.MarshalIndent(info, "", " ")
	utils.SendJSONResponse(w, string(js))
}

// HandleRenewCertificate handles the HTTP GET request to renew a certificate for the provided domains.
// It retrieves the domains and filename parameters from the request, calls the ObtainCert method
// to renew the certificate, and sends a JSON response indicating the result of the renewal process.
func (a *ACMEHandler) HandleRenewCertificate(w http.ResponseWriter, r *http.Request) {
	domainPara, err := utils.PostPara(r, "domains")

	// Clean each domain
	cleanedDomains := []string{}
	if domainPara != "" {
		for _, d := range strings.Split(domainPara, ",") {
			// Apply normalization on each domain
			nd, err := netutils.NormalizeDomain(d)
			if err != nil {
				utils.SendErrorResponse(w, jsonEscape(err.Error()))
				return
			}
			cleanedDomains = append(cleanedDomains, nd)
		}
	}

	if err != nil {
		utils.SendErrorResponse(w, jsonEscape(err.Error()))
		return
	}

	filename, err := utils.PostPara(r, "filename")
	if err != nil {
		utils.SendErrorResponse(w, jsonEscape(err.Error()))
		return
	}
	// Make sure the wildcard * do not goes into the filename
	filename = strings.ReplaceAll(filename, "*", "_")

	email, err := utils.PostPara(r, "email")
	if err != nil {
		utils.SendErrorResponse(w, jsonEscape(err.Error()))
		return
	}

	var caUrl string

	ca, err := utils.PostPara(r, "ca")
	if err != nil {
		a.Logf("CA not set. Using default", nil)
		ca, caUrl = "", ""
	}

	if ca == "custom" {
		caUrl, err = utils.PostPara(r, "caURL")
		if err != nil {
			a.Logf("Custom CA set but no URL provide, Using default", nil)
			ca, caUrl = "", ""
		}
	}

	if ca == "" {
		// default. Use Let's Encrypt
		ca = "Let's Encrypt"
	}

	skipTLS, _ := utils.PostBool(r, "skipTLS")
	dns, _ := utils.PostBool(r, "dns")

	// Default propagation timeout is 600 seconds (10 minutes)
	propagationTimeout := 600
	if dns {
		ppgTimeout, err := utils.PostPara(r, "ppgTimeout")
		if err == nil {
			propagationTimeout, err = strconv.Atoi(ppgTimeout)
			if err != nil {
				utils.SendErrorResponse(w, "Invalid propagation timeout value")
				return
			}
			if propagationTimeout < 60 {
				// Minimum propagation timeout is 60 seconds
				propagationTimeout = 60
			}
		}
	}

	// Extract SANs from existing PEM to ensure all domains are included
	pemPath := fmt.Sprintf("./conf/certs/%s.pem", filename)
	sanDomains, err := ExtractDomainsFromPEM(pemPath)
	if err == nil {
		// Merge domainPara + SANs
		domainSet := map[string]struct{}{}
		for _, d := range cleanedDomains {
			domainSet[d] = struct{}{}
		}
		for _, d := range sanDomains {
			domainSet[d] = struct{}{}
		}

		// Rebuild cleanedDomains with all unique domains
		cleanedDomains = []string{}
		for d := range domainSet {
			cleanedDomains = append(cleanedDomains, d)
		}

		a.Logf("Renewal domains including SANs from PEM: "+strings.Join(cleanedDomains, ","), nil)
	} else {
		a.Logf("Could not extract SANs from PEM, using domainPara only", err)
	}

	// Extract DNS servers from the request
	var dnsServers []string
	dnsServersPara, err := utils.PostPara(r, "dnsServers")
	if err == nil && dnsServersPara != "" {
		dnsServers = strings.Split(dnsServersPara, ",")
		for i := range dnsServers {
			dnsServers[i] = strings.TrimSpace(dnsServers[i])
		}
	}

	// Convert DNS servers slice to a single string
	dnsServersString := strings.Join(dnsServers, ",")

	// PostBool returns false if the key is missing or not a valid bool
	disableRecursiveNssCheck, _ := utils.PostBool(r, "disable_recursive_nss_check")
	disableAuthoritativeNssCheck, _ := utils.PostBool(r, "disable_authoritative_nss_check")

	caProfileID, _ := utils.PostPara(r, "caProfile")
	dnsProfileID, _ := utils.PostPara(r, "dnsProfile")

	streamLogs := strings.Contains(r.Header.Get("Accept"), "text/event-stream")
	if streamLogs {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
	}
	var streamWriteMu sync.Mutex
	writeEvent := func(event, message string) {
		if !streamLogs { return }
		streamWriteMu.Lock()
		defer streamWriteMu.Unlock()
		message = strings.ReplaceAll(message, "\r", "")
		for _, line := range strings.Split(message, "\n") {
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, line)
		}
		if flusher, ok := w.(http.Flusher); ok { flusher.Flush() }
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	if streamLogs {
		ctx = context.WithValue(ctx, acmeLogCallbackKey{}, func(line string) { writeEvent("log", line) })
		writeEvent("log", "Starting Lego ACME certificate procedure...")
	}
	result, err :=  a.ObtainCertWithProfileContext(r.Context(), cleanedDomains, filename, email, ca, caUrl, skipTLS, dns || dnsProfileID != "", propagationTimeout, dnsServersString, disableRecursiveNssCheck, disableAuthoritativeNssCheck, caProfileID, dnsProfileID)
	if err != nil {
		if streamLogs {
			if errors.Is(err, context.Canceled) { writeEvent("cancelled", "Certificate request cancelled.") } else if errors.Is(err, context.DeadlineExceeded) { writeEvent("timeout", "The certificate procedure exceeded the 15-minute timeout.") } else { writeEvent("error", err.Error()) }
			return
		}
		utils.SendErrorResponse(w, jsonEscape(err.Error()))
		return
	}
	if streamLogs {
		if result { writeEvent("success", "Certificate installed successfully.") } else { writeEvent("error", "Lego did not return a certificate.") }
		return
	}
	utils.SendJSONResponse(w, strconv.FormatBool(result))
}

// Escape JSON string
func jsonEscape(i string) string {
	b, err := json.Marshal(i)
	if err != nil {
		// log.Println("Unable to escape json data: " + err.Error())
		return i
	}
	s := string(b)
	return s[1 : len(s)-1]
}

// Helper function to check if a port is in use
func IsPortInUse(port int) bool {
	address := fmt.Sprintf(":%d", port)
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return true // Port is in use
	}
	defer listener.Close()
	return false // Port is not in use
}

// Load cert information from json file
func LoadCertInfoJSON(filename string) (*CertificateInfoJSON, error) {
	certInfoBytes, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	certInfo := &CertificateInfoJSON{}
	if err = json.Unmarshal(certInfoBytes, certInfo); err != nil {
		return nil, err
	}

	// Clean DNS servers
	for i := range certInfo.DNSServers {
		certInfo.DNSServers[i] = strings.TrimSpace(certInfo.DNSServers[i])
	}

	return certInfo, nil
}
