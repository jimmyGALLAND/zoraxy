package main

import (
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"imuslab.com/zoraxy/mod/acme"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/utils"
)

/*
	acme.go

	This script handle special routing required for acme auto cert renew functions
*/

// acmeTokenRegex validates ACME HTTP-01 challenge tokens (RFC 8555).
// Token format: base64url encoded, characters [A-Za-z0-9_-].
var acmeTokenRegex = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Helper function to generate a random port above a specified value
func getRandomPort(minPort int) int {
	return rand.Intn(65535-minPort) + minPort
}

// init the new ACME instance	
func initACME() *acme.ACMEHandler {
	SystemWideLogger.Println("Starting ACME handler")
	rand.Seed(time.Now().UnixNano())
	// Generate a random port above 30000
	port := getRandomPort(30000)

	// Check if the port is already in use
	for acme.IsPortInUse(port) {
		port = getRandomPort(30000)
	}

	keyFileMode := parseACMEFileMode(*acmeKeyFileMode, 0o600, "acmekeymode")
	publicFileMode := parseACMEFileMode(*acmePublicFileMode, 0o644, "acmepublicmode")

	return acme.NewACME(strconv.Itoa(port), sysdb, SystemWideLogger, *acmeTestMode, keyFileMode, publicFileMode)
}

func parseACMEFileMode(raw string, fallback os.FileMode, flagName string) os.FileMode {
	parsed, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		SystemWideLogger.Println("Invalid " + flagName + " value " + raw + ", using fallback " + fmt.Sprintf("%#o", fallback))
		return fallback
	}

	return os.FileMode(parsed)
}

// Restart ACME handler and auto renewer
func restartACMEHandler() {
	SystemWideLogger.Println("Restarting ACME handler")
	// Close the current handler and auto renewer
	acmeHandler.Close()
	acmeAutoRenewer.Close()
	acmeDeregisterSpecialRoutingRule()

	// Reinit the handler with a new random port
	acmeHandler = initACME()

	acmeRegisterSpecialRoutingRule()
}

// create the special routing rule for ACME
func acmeRegisterSpecialRoutingRule() {
	SystemWideLogger.Println("Assigned temporary port:" + acmeHandler.Getport())

	err := dynamicProxyRouter.AddRoutingRules(&dynamicproxy.RoutingRule{
		ID: "acme-autorenew",
		MatchRule: func(r *http.Request) bool {
			// Use ParseRequestURI for strict RFC 3986 validation.
			parsedURL, err := url.ParseRequestURI(r.RequestURI)
			if err != nil {
				return false
			}
			return strings.HasPrefix(parsedURL.Path, "/.well-known/acme-challenge/")
		},
		RoutingHandler: func(w http.ResponseWriter, r *http.Request) {
			parsedURL, err := url.ParseRequestURI(r.RequestURI)
			if err != nil {
				http.Error(w, "Invalid request URI", http.StatusBadRequest)
				return
			}

			// HTTP-01 challenges (RFC 8555) use only the path, no query string.
			// Reject requests with query parameters as they are unexpected.
			if parsedURL.RawQuery != "" {
				http.Error(w, "Query string not allowed in ACME challenge", http.StatusBadRequest)
				return
			}

			// Whitelist: RFC 8555 token is base64url encoded [A-Za-z0-9_-].
			// Extract and validate the token part after the fixed prefix.
			prefix := "/.well-known/acme-challenge/"
			token := strings.TrimPrefix(parsedURL.Path, prefix)
			if len(token) == 0 || len(token) > 255 || !acmeTokenRegex.MatchString(token) {
				http.Error(w, "Invalid ACME challenge token", http.StatusBadRequest)
				return
			}

			// Build internal URL using only the validated path component,
			// preventing SSRF via userinfo injection in the raw URI.
			internalURL := "http://localhost:" + acmeHandler.Getport() + parsedURL.Path

			req, err := http.NewRequest(http.MethodGet, internalURL, nil)
			if err != nil {
				fmt.Printf("client: could not create request: %s\n", err)
				return
			}
			req.Host = r.Host

			res, err := http.DefaultClient.Do(req)
			if err != nil {
				fmt.Printf("client: error making http request: %s\n", err)
				return
			}
			defer res.Body.Close()

			resBody, err := io.ReadAll(res.Body)
			if err != nil {
				fmt.Printf("error reading: %s\n", err)
				return
			}
			w.Write(resBody)
		},
		Enabled:                true,
		UseSystemAccessControl: false,
	})
	if err != nil {
		SystemWideLogger.PrintAndLog("ACME", "Unable register temp port for DNS resolver", err)
	}
}

// remove the special routing rule for ACME
func acmeDeregisterSpecialRoutingRule() {
	SystemWideLogger.Println("Removing ACME routing rule")
	dynamicProxyRouter.RemoveRoutingRule("acme-autorenew")
}

// This function check if the renew setup is satisfied. If not, toggle them automatically
func AcmeCheckAndHandleRenewCertificate(w http.ResponseWriter, r *http.Request) {
	// Resolve both profile selections server-side. Existing certificates always
	// use their stored assignments; new certificates use the profile IDs chosen
	// in the ACME wizard.
	requestedFilename := ""
	existingCertificate := false
	if err := r.ParseForm(); err == nil && acmeAutoRenewer != nil {
		requestedFilename = strings.ReplaceAll(r.Form.Get("filename"), "*", "_")
		if requestedFilename != "" {
			_, pemErr := os.Stat("./conf/certs/" + requestedFilename + ".pem")
			_, keyErr := os.Stat("./conf/certs/" + requestedFilename + ".key")
			existingCertificate = pemErr == nil && keyErr == nil
		}
		if existingCertificate {
			authority := acmeAutoRenewer.CertificateAuthorityFor(requestedFilename)
			if authority.ID != "" {
				r.Form.Set("ca", authority.Type)
				r.Form.Set("caURL", authority.URL)
				r.Form.Set("skipTLS", strconv.FormatBool(authority.SkipTLS))
				r.Form.Set("email", authority.Email)
				r.Form.Set("caProfile", authority.ID)
			}
			r.Form.Set("dnsProfile", acmeAutoRenewer.RenewerConfig.DNSChallengeAssignments[requestedFilename])
		} else if caProfileID := r.Form.Get("caProfile"); caProfileID != "" {
			var selectedAuthority *acme.CertificateAuthority
			for i := range acmeAutoRenewer.RenewerConfig.CertificateAuthorities {
				profile := &acmeAutoRenewer.RenewerConfig.CertificateAuthorities[i]
				if profile.ID == caProfileID { selectedAuthority = profile; break }
			}
			if selectedAuthority == nil {
				utils.SendErrorResponse(w, "Certificate authority profile not found")
				return
			}
			r.Form.Set("ca", selectedAuthority.Type)
			r.Form.Set("caURL", selectedAuthority.URL)
			r.Form.Set("skipTLS", strconv.FormatBool(selectedAuthority.SkipTLS))
			r.Form.Set("email", selectedAuthority.Email)
		}
		dnsProfileID := r.Form.Get("dnsProfile")
		if dnsProfileID != "" && dnsProfileID != "http" {
			profile, ok := acmeAutoRenewer.DNSChallengeProfileFor(dnsProfileID)
			if !ok {
				utils.SendErrorResponse(w, "DNS challenge profile not found")
				return
			}
			r.Form.Set("dns", "true")
			r.Form.Set("dnsServers", profile.DNSServers)
		} else if dnsProfileID == "http" {
			r.Form.Set("dns", "false")
		} else if existingCertificate {
			// Preserve legacy per-certificate DNS settings when no profile
			// association exists yet.
			if info, err := acme.LoadCertInfoJSON("./conf/certs/" + requestedFilename + ".json"); err == nil && info.UseDNS {
				r.Form.Set("dns", "true")
			} else {
				r.Form.Set("dns", "false")
			}
		} else {
			r.Form.Set("dns", "false")
		}
	}
	requireRestoreHttpsRedirect := false
	requireRestorePort80 := false
	dnsPara, _ := utils.PostBool(r, "dns")
	if !dnsPara {
		// HTTP-01 challenge
		switch dynamicProxyRouter.Option.Port {
		case 443:
			// Check if port 80 is enabled
			if !dynamicProxyRouter.Option.ListenOnPort80 {
				// Enable port 80 temporarily
				SystemWideLogger.PrintAndLog("ACME", "Temporarily enabling port 80 listener to handle ACME request ", nil)
				dynamicProxyRouter.UpdatePort80ListenerState(true)
				requireRestorePort80 = true
				time.Sleep(2 * time.Second)
			}

			// Enable port 80 to 443 redirect
			if !dynamicProxyRouter.Option.ForceHttpsRedirect {
				SystemWideLogger.Println("Temporary enabling HTTP to HTTPS redirect for ACME certificate renew requests")
				dynamicProxyRouter.UpdateHttpToHttpsRedirectSetting(true)
				// Mark that we need to restore this setting after renewal
				requireRestoreHttpsRedirect = true
			}

		case 80:
			// Go ahead

		default:
			// This port do not support ACME
			utils.SendErrorResponse(w, "ACME renew only support web server listening on port 80 (http) or 443 (https)")
			return
		}
	}

	// Add a 2 second delay to make sure everything is settle down
	time.Sleep(2 * time.Second)

	// Pass over to the acmeHandler to deal with the communication
	acmeHandler.HandleRenewCertificate(w, r)

	// Store profile associations only after a new certificate keypair was
	// successfully written. This avoids dangling assignments on failed orders.
	if !existingCertificate && requestedFilename != "" && acmeAutoRenewer != nil {
		_, pemErr := os.Stat("./conf/certs/" + requestedFilename + ".pem")
		_, keyErr := os.Stat("./conf/certs/" + requestedFilename + ".key")
		if pemErr == nil && keyErr == nil {
			if err := acmeAutoRenewer.AssignCertificateProfiles(requestedFilename, r.Form.Get("caProfile"), r.Form.Get("dnsProfile")); err != nil {
				SystemWideLogger.PrintAndLog("ACME", "Failed to save certificate profile assignments", err)
			}
		}
	}

	// Update the TLS cert store buffer
	tlsCertManager.UpdateLoadedCertList()

	// Restore original settings only if they were changed
	if requireRestorePort80 {
		// Restore port 80 listener
		SystemWideLogger.PrintAndLog("ACME", "Restoring previous port 80 listener settings", nil)
		dynamicProxyRouter.UpdatePort80ListenerState(false)
	}
	if requireRestoreHttpsRedirect {
		// Restore HTTP to HTTPS redirect setting that was temporarily enabled
		SystemWideLogger.PrintAndLog("ACME", "Restoring HTTP to HTTPS redirect settings", nil)
		dynamicProxyRouter.UpdateHttpToHttpsRedirectSetting(false)
	}
}
