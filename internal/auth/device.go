package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"
)

// DeviceTTL is how long a browser that completed a local sign-in stays
// known to the lockout.
const DeviceTTL = 365 * 24 * time.Hour

// deviceState is what a known browser carries, sealed in a long-lived
// cookie: the account, a binder that changes with its password, and when
// it ends.
type deviceState struct {
	UserID  int64  `json:"u"`
	Binder  string `json:"b"`
	Expires int64  `json:"e"`
}

// deviceBinder ties a device token to the password it was issued under, so
// a new password (which also clears a lockout) ends the tokens of before.
// The password hash carries its own random salt, so the binder changes
// even when the same password is set again.
func deviceBinder(hash string) string {
	sum := sha256.Sum256([]byte("tlswatch device binder\x00" + hash))
	return hex.EncodeToString(sum[:16])
}

// SealDevice returns the token a browser keeps after a completed local
// sign-in. With it, a lockout of the account does not apply to that
// browser, from any address, so failures from elsewhere cannot keep the
// owner out of a browser they signed in from before. It returns "" for an
// account without a password.
func (s *Service) SealDevice(ctx context.Context, userID int64) (string, error) {
	u, hash, err := scanUser(s.DB.R.QueryRowContext(ctx, "SELECT "+userCols+" FROM users WHERE id = ?", userID))
	if err != nil {
		return "", err
	}
	if u.Method != MethodLocal || hash == "" {
		return "", nil
	}
	b, _ := json.Marshal(deviceState{UserID: userID, Binder: deviceBinder(hash), Expires: s.Now().Add(DeviceTTL).Unix()})
	return base64.RawURLEncoding.EncodeToString(s.Key.Seal("device.known", b)), nil
}

// knownDevice reports whether token is a device token of account id under
// its current password hash.
func (s *Service) knownDevice(token string, id int64, hash string) bool {
	if token == "" || hash == "" {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return false
	}
	b, err := s.Key.Open("device.known", raw)
	if err != nil {
		return false
	}
	var st deviceState
	if json.Unmarshal(b, &st) != nil || st.UserID != id || st.Expires < s.now() {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(st.Binder), []byte(deviceBinder(hash))) == 1
}
