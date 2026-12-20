package zorxauth

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"net/http"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
	"imuslab.com/zoraxy/mod/utils"
)

//go:embed user.html
var userPortalHTML []byte

// handleUserPortal serves the user self-service portal page.
// The user must already hold a valid SSO gateway session cookie.
func (gs *GatewayServer) handleUserPortal(w http.ResponseWriter, r *http.Request) {
	if gs.ServeGatewayDisabled(w, r) {
		return
	}

	authenticated, _ := gs.router.RequestIsAuthenticatedInSSO(w, r)
	if !authenticated {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	gs.router.setCustomPageSecurityHeaders(w, r, "user.html")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write(gs.router.loadPageTemplate("user.html", userPortalHTML))
}

// handleUserPortalAPI dispatches /user/api/* requests.
func (gs *GatewayServer) handleUserPortalAPI(w http.ResponseWriter, r *http.Request) {
	if gs.ServeGatewayDisabled(w, r) {
		return
	}

	authenticated, username := gs.router.RequestIsAuthenticatedInSSO(w, r)
	if !authenticated {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"error": "Unauthorized",
		})
		return
	}

	sub := strings.TrimPrefix(r.URL.Path, "/user/api/")

	switch sub {
	case "info":
		gs.handleUserInfo(w, r, username)
	case "change-password":
		gs.handleChangePassword(w, r, username)
	case "2fa/setup":
		gs.handleSetupTOTP(w, r, username)
	case "2fa/enable":
		gs.handleEnableTOTP(w, r, username)
	case "2fa/disable":
		gs.handleDisableTOTP(w, r, username)
	case "passkey/register/begin":
		gs.handlePasskeyRegisterBegin(w, r, username)
	case "passkey/register/complete":
		gs.handlePasskeyRegisterComplete(w, r, username)
	case "passkey/list":
		gs.handlePasskeyList(w, r, username)
	case "passkey/remove":
		gs.handlePasskeyRemove(w, r, username)
	default:
		http.NotFound(w, r)
	}
}

// fullNameFromOIDCClaims returns the standard OIDC "name" claim when configured.
// The value is stored as JSON in OIDCCustomClaims.
func fullNameFromOIDCClaims(claims map[string]json.RawMessage) string {
	rawName, ok := claims["name"]
	if !ok {
		return ""
	}
	var fullName string
	if err := json.Unmarshal(rawName, &fullName); err != nil {
		return ""
	}
	return strings.TrimSpace(fullName)
}

// handleUserInfo returns the current user's non-sensitive profile.
func (gs *GatewayServer) handleUserInfo(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodGet {
		utils.SendErrorResponse(w, "method not allowed")
		return
	}

	u, err := gs.router.getUserByUsername(username)
	if err != nil {
		utils.SendErrorResponse(w, "user not found")
		return
	}

	js, _ := json.Marshal(map[string]interface{}{
		"username":     u.Username,
		"full_name":    fullNameFromOIDCClaims(u.OIDCCustomClaims),
		"email":        u.Email,
		"enable2fa":    u.Enable2FA,
		"passkeyCount": len(u.PasskeyCredentials),
	})
	utils.SendJSONResponse(w, string(js))
}

// handleChangePassword verifies the current password and stores the new hash.
func (gs *GatewayServer) handleChangePassword(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "method not allowed")
		return
	}

	currentPassword, err := utils.PostPara(r, "current_password")
	if err != nil {
		utils.SendErrorResponse(w, "current_password is required")
		return
	}

	newPassword, err := utils.PostPara(r, "new_password")
	if err != nil {
		utils.SendErrorResponse(w, "new_password is required")
		return
	}

	if len(newPassword) < 8 {
		utils.SendErrorResponse(w, "new password must be at least 8 characters")
		return
	}

	u, err := gs.router.updateUser(username, func(user *User) error {
		if user.PasswordHash == "" || user.PasswordHash != hashPassword(currentPassword) {
			return errors.New("current password is incorrect")
		}
		user.PasswordHash = hashPassword(newPassword)
		return nil
	})
	if err != nil {
		utils.SendErrorResponse(w, "failed to save new password: "+err.Error())
		return
	}

	// A password change revokes every existing session and pending authentication flow.
	gs.router.invalidateUserSessions(u.Username)
	utils.SendOK(w)
}

// handleSetupTOTP generates a new TOTP secret and returns the QR code.
// The secret is stored as pending until the user confirms it with handleEnableTOTP.
func (gs *GatewayServer) handleSetupTOTP(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "method not allowed")
		return
	}

	u, err := gs.router.getUserByUsername(username)
	if err != nil {
		utils.SendErrorResponse(w, "user not found")
		return
	}

	if u.Enable2FA {
		utils.SendErrorResponse(w, "2FA is already enabled; disable it first to re-enroll")
		return
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Zoraxy Auth",
		AccountName: username,
	})
	if err != nil {
		utils.SendErrorResponse(w, "failed to generate TOTP secret")
		return
	}

	gs.router.pendingTOTPSetup.Store(username, &PendingTOTPSetup{
		Secret: key.Secret(),
		Expiry: time.Now().Add(10 * time.Minute),
	})
	time.AfterFunc(10*time.Minute, func() {
		gs.router.pendingTOTPSetup.Delete(username)
	})

	// Render QR code PNG and base64-encode it for inline display
	var qrDataURL string
	if img, imgErr := key.Image(200, 200); imgErr == nil {
		var buf bytes.Buffer
		if encErr := png.Encode(&buf, img); encErr == nil {
			qrDataURL = "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
		}
	}

	js, _ := json.Marshal(map[string]interface{}{
		"secret":           key.Secret(),
		"provisioning_uri": key.URL(),
		"qr_image":         qrDataURL,
	})
	utils.SendJSONResponse(w, string(js))
}

// handleEnableTOTP validates the TOTP code against the pending secret and activates 2FA.
func (gs *GatewayServer) handleEnableTOTP(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "method not allowed")
		return
	}

	code, err := utils.PostPara(r, "totp_code")
	if err != nil {
		utils.SendErrorResponse(w, "totp_code is required")
		return
	}

	pendingObj, exists := gs.router.pendingTOTPSetup.Load(username)
	if !exists {
		utils.SendErrorResponse(w, "no pending 2FA setup found; please start setup again")
		return
	}

	pending, ok := pendingObj.(*PendingTOTPSetup)
	if !ok || pending == nil || time.Now().After(pending.Expiry) {
		gs.router.pendingTOTPSetup.Delete(username)
		utils.SendErrorResponse(w, "2FA setup session expired; please start setup again")
		return
	}

	if !totp.Validate(code, pending.Secret) {
		utils.SendErrorResponse(w, "invalid TOTP code; please try again")
		return
	}

	_, err = gs.router.updateUser(username, func(user *User) error {
		if user.Enable2FA {
			return errors.New("2FA is already enabled")
		}
		user.TOTPSecret = pending.Secret
		user.Enable2FA = true
		return nil
	})
	if err != nil {
		utils.SendErrorResponse(w, "failed to enable 2FA: "+err.Error())
		return
	}

	gs.router.pendingTOTPSetup.CompareAndDelete(username, pending)
	utils.SendOK(w)
}

// handleDisableTOTP verifies the current TOTP code and removes 2FA from the account.
func (gs *GatewayServer) handleDisableTOTP(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "method not allowed")
		return
	}

	code, err := utils.PostPara(r, "totp_code")
	if err != nil {
		utils.SendErrorResponse(w, "totp_code is required")
		return
	}

	_, err = gs.router.updateUser(username, func(user *User) error {
		if !user.Enable2FA {
			return errors.New("2FA is not currently enabled")
		}
		if !totp.Validate(code, user.TOTPSecret) {
			return errors.New("invalid TOTP code")
		}
		user.Enable2FA = false
		user.TOTPSecret = ""
		return nil
	})
	if err != nil {
		utils.SendErrorResponse(w, "failed to disable 2FA: "+err.Error())
		return
	}

	utils.SendOK(w)
}
