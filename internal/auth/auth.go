// Package auth handles local passwords, TOTP, one-time links, server-side
// sessions and single sign-on through OpenID Connect (Google and any other
// provider).
package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/sjoerd305/tlswatch/internal/authz"
	"github.com/sjoerd305/tlswatch/internal/db"
	"github.com/sjoerd305/tlswatch/internal/secret"
	"github.com/sjoerd305/tlswatch/internal/usererr"
)

// Errors returned by the service. Login failures are deliberately neutral.
var (
	ErrInvalidCredentials = errors.New("invalid e-mail or password")
	ErrLocked             = errors.New("too many failed attempts; try again later")
	ErrDisabled           = errors.New("account disabled")
	ErrTokenInvalid       = errors.New("this link is invalid, used or expired")
	ErrNotAllowed         = errors.New("this account is not allowed to sign in here")
	ErrNotFound           = errors.New("user not found")
	ErrLastAdmin          = usererr.New("at least one enabled admin must remain")
	ErrExists             = usererr.New("a user with this e-mail already exists")
	ErrSetupDone          = usererr.New("setup is already complete")
	// ErrSecondFactor is returned by Login for the right password of an
	// account with TOTP: the sign-in goes on with a code (LoginCode).
	ErrSecondFactor = errors.New("a code from the authenticator app is needed")
	ErrInvalidCode  = errors.New("invalid code")
)

// Login methods.
const (
	MethodLocal  = "local"
	MethodGoogle = "google"
	MethodOIDC   = "oidc" // the generic OpenID Connect provider
)

const (
	maxFailures  = 5
	lockDuration = 15 * time.Minute
	// hardMaxFailures is the number of failures in a row from which the
	// lock holds even for the address of the last good sign-in.
	hardMaxFailures = 25
	ipMaxFailures   = 20
	ipWindow        = 15 * time.Minute
	defaultIdle     = 8 * time.Hour
	defaultMaxAge   = 7 * 24 * time.Hour // a session ends this long after sign-in, active or not
	sessionTouchMin = 60                 // seconds between last_seen updates
)

// User is a person who signs in.
type User struct {
	ID          int64
	Email       string
	Name        string
	Role        authz.Role
	Method      string
	Enabled     bool
	Theme       string
	LastLogin   int64
	CreatedAt   int64
	HasPassword bool
	// TOTPSince is when the user set up TOTP, or 0.
	TOTPSince int64
	// LockedUntil is set by ListUsers: the end of a lockout after too many
	// failed sign-ins, or 0.
	LockedUntil int64

	// pwStamp identifies the password hash the user was loaded with, so
	// a sign-in waiting for its code ends when the password changes.
	pwStamp string
}

// HasTOTP reports whether the user signs in with a TOTP code as well.
func (u User) HasTOTP() bool { return u.TOTPSince > 0 }

// Locked reports whether the account is locked out at the given time.
func (u User) Locked(now int64) bool { return u.LockedUntil > now }

// DisplayName is the name, or the e-mail when no name is set.
func (u User) DisplayName() string {
	if u.Name != "" {
		return u.Name
	}
	return u.Email
}

// Service is the authentication service.
type Service struct {
	DB          *db.DB
	Key         *secret.Key
	Now         func() time.Time
	IdleTimeout time.Duration
	MaxAge      time.Duration
	Breached    *Breached
	// HTTPClient reaches the OpenID Connect providers; nil is a client
	// with a 10-second timeout. AllowHTTP accepts plain HTTP endpoints,
	// for tests.
	HTTPClient *http.Client
	AllowHTTP  bool

	mu        sync.Mutex
	discovery map[string]cachedDiscovery // by issuer
	ipFails   map[string][]int64
	ipPending map[string]int         // sign-in attempts by address being checked now
	phantom   map[string]phantomLock // lockout of e-mail addresses without a local account

	attemptMu sync.Mutex
	attempts  map[int64]pendingAttempts // sign-in attempts by account being checked now
}

// pendingAttempts counts the sign-in attempts of an account whose password
// or code is being checked and whose failure is not counted yet; trusted
// are those from the address of the last good sign-in.
type pendingAttempts struct {
	all, trusted int
}

// phantomLock mirrors users.failed_count and locked_until for an address
// that has no local account, so the lockout does not reveal which
// addresses exist.
type phantomLock struct {
	failed      int
	lockedUntil int64
}

// Forget drops what the service keeps in memory about accounts (the
// last sign-in addresses, which are by user ID), after the database was
// replaced. The per-address limits stay.
func (s *Service) Forget() {
	s.mu.Lock()
	s.phantom = nil
	s.mu.Unlock()
}

// New returns a service with defaults.
func New(d *db.DB, k *secret.Key) *Service {
	return &Service{DB: d, Key: k, Now: time.Now, IdleTimeout: defaultIdle, MaxAge: defaultMaxAge, Breached: DefaultBreached()}
}

func (s *Service) now() int64 { return s.Now().Unix() }

const userCols = "id, email, name, role, method, password_hash, enabled, theme, last_login, created_at, totp_since"

type rowScanner interface{ Scan(...any) error }

// scanUser scans the userCols of a row, then any extra columns that follow
// them into extra. It returns the user and the password hash.
func scanUser(r rowScanner, extra ...any) (User, string, error) {
	var u User
	var hash, role string
	var enabled int
	dest := append([]any{&u.ID, &u.Email, &u.Name, &role, &u.Method, &hash, &enabled, &u.Theme, &u.LastLogin, &u.CreatedAt, &u.TOTPSince}, extra...)
	err := r.Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return u, "", ErrNotFound
	}
	u.Role = authz.Role(role)
	u.Enabled = enabled == 1
	u.HasPassword = hash != ""
	u.pwStamp = passwordStamp(hash)
	return u, hash, err
}

// passwordStamp is a short fingerprint of a password hash; a new password
// gives a new stamp.
func passwordStamp(hash string) string {
	if hash == "" {
		return ""
	}
	return hashToken("password\x00" + hash)[:32]
}

// NormalizeEmail validates and lowercases an e-mail address.
func NormalizeEmail(email string) (string, error) {
	email = strings.TrimSpace(email)
	a, err := mail.ParseAddress(email)
	if err != nil || a.Address != email || !strings.Contains(email, "@") {
		return "", usererr.New(fmt.Sprintf("%q is not a valid e-mail address", email))
	}
	return strings.ToLower(email), nil
}

func validMethod(m string) bool { return m == MethodLocal || m == MethodGoogle || m == MethodOIDC }

// CreateUser adds a user without a password.
func (s *Service) CreateUser(ctx context.Context, email, name string, role authz.Role, method string) (User, error) {
	email, err := NormalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	if _, err := authz.ParseRole(string(role)); err != nil {
		return User{}, err
	}
	if !validMethod(method) {
		return User{}, usererr.New(fmt.Sprintf("Unknown login method %q", method))
	}
	name = strings.TrimSpace(name)
	res, err := s.DB.W.ExecContext(ctx,
		`INSERT INTO users (email, name, role, method, created_at) VALUES (?, ?, ?, ?, ?)`,
		email, name, string(role), method, s.now())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return User{}, ErrExists
		}
		return User{}, err
	}
	id, _ := res.LastInsertId()
	return s.UserByID(ctx, id)
}

// UserByID loads a user.
func (s *Service) UserByID(ctx context.Context, id int64) (User, error) {
	u, _, err := scanUser(s.DB.R.QueryRowContext(ctx, "SELECT "+userCols+" FROM users WHERE id = ?", id))
	return u, err
}

// UserByEmail loads a user by e-mail, case-insensitively.
func (s *Service) UserByEmail(ctx context.Context, email string) (User, error) {
	u, _, err := scanUser(s.DB.R.QueryRowContext(ctx, "SELECT "+userCols+" FROM users WHERE email = ?", strings.TrimSpace(email)))
	return u, err
}

// ListUsers returns all users by name.
func (s *Service) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.DB.R.QueryContext(ctx, "SELECT "+userCols+", locked_until FROM users ORDER BY lower(name), email")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var locked int64
		u, _, err := scanUser(rows, &locked)
		if err != nil {
			return nil, err
		}
		u.LockedUntil = locked
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountUsers returns the number of users.
func (s *Service) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.DB.R.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&n)
	return n, err
}

// UpdateUser changes a user's name, role, method and status. Disabling a
// user ends their sessions and revokes their API tokens; switching the
// login method does the same, and switching to single sign-on (Google or
// OpenID Connect) also removes the password, TOTP and the password links. The last enabled admin can be neither demoted nor disabled.
func (s *Service) UpdateUser(ctx context.Context, id int64, name string, role authz.Role, method string, enabled bool) error {
	if _, err := authz.ParseRole(string(role)); err != nil {
		return err
	}
	if !validMethod(method) {
		return usererr.New(fmt.Sprintf("Unknown login method %q", method))
	}
	tx, err := s.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var curRole, curMethod string
	var curEnabled int
	if err := tx.QueryRowContext(ctx, "SELECT role, enabled, method FROM users WHERE id = ?", id).Scan(&curRole, &curEnabled, &curMethod); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if curRole == string(authz.Admin) && curEnabled == 1 && (role != authz.Admin || !enabled) {
		var admins int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM users WHERE role = 'admin' AND enabled = 1").Scan(&admins); err != nil {
			return err
		}
		if admins <= 1 {
			return ErrLastAdmin
		}
	}
	q := "UPDATE users SET name = ?, role = ?, method = ?, enabled = ? WHERE id = ?"
	if method != MethodLocal {
		q = "UPDATE users SET name = ?, role = ?, method = ?, enabled = ?, password_hash = '', totp_sealed = NULL, totp_since = 0 WHERE id = ?"
	}
	if _, err := tx.ExecContext(ctx, q, strings.TrimSpace(name), string(role), method, boolInt(enabled), id); err != nil {
		return err
	}
	// Switching to single sign-on, or between providers, ends what the
	// old method gave: the sessions signed in with it, the links to set a
	// password and the recovery codes.
	switched := method != curMethod
	if switched {
		// The account bound at the old provider is not the one to expect
		// at the new one: the next sign-in binds again.
		if _, err := tx.ExecContext(ctx, "UPDATE users SET oidc_issuer = '', oidc_subject = '' WHERE id = ?", id); err != nil {
			return err
		}
	}
	if !enabled || switched {
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", id); err != nil {
			return err
		}
	}
	// Disabling revokes the API tokens: enabling again does not bring
	// them back. So does switching the method: tokens made under the old
	// credentials must not outlast them.
	if !enabled || switched {
		if _, err := tx.ExecContext(ctx, "DELETE FROM api_tokens WHERE user_id = ?", id); err != nil {
			return err
		}
	}
	if method != MethodLocal {
		for _, q := range []string{"DELETE FROM tokens WHERE user_id = ? AND kind = 'invite'", "DELETE FROM recovery_codes WHERE user_id = ?"} {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// SetRole gives a user another role, as a provider's role claim does at
// sign-in. Unlike UpdateUser it leaves the name, method and status alone
// and only changes a user who is still enabled with the given login
// method, so a disable or method switch an admin made since the user was
// read is kept: such a user gives ErrNotFound. The last enabled admin
// cannot be demoted.
func (s *Service) SetRole(ctx context.Context, id int64, role authz.Role, method string) error {
	if _, err := authz.ParseRole(string(role)); err != nil {
		return err
	}
	tx, err := s.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var curRole string
	if err := tx.QueryRowContext(ctx, "SELECT role FROM users WHERE id = ? AND enabled = 1 AND method = ?", id, method).Scan(&curRole); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if curRole == string(authz.Admin) && role != authz.Admin {
		var admins int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM users WHERE role = 'admin' AND enabled = 1").Scan(&admins); err != nil {
			return err
		}
		if admins <= 1 {
			return ErrLastAdmin
		}
	}
	res, err := tx.ExecContext(ctx, "UPDATE users SET role = ? WHERE id = ? AND enabled = 1 AND method = ?", string(role), id, method)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// Unlock ends a lockout after too many failed sign-ins.
func (s *Service) Unlock(ctx context.Context, id int64) error {
	res, err := s.DB.W.ExecContext(ctx, "UPDATE users SET failed_count = 0, locked_until = 0, trusted_failed = 0 WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteUser removes a user with their sessions, one-time links and API
// tokens. The audit log keeps their e-mail address. The last enabled admin
// cannot be deleted.
func (s *Service) DeleteUser(ctx context.Context, id int64) error {
	tx, err := s.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var role string
	var enabled int
	if err := tx.QueryRowContext(ctx, "SELECT role, enabled FROM users WHERE id = ?", id).Scan(&role, &enabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if role == string(authz.Admin) && enabled == 1 {
		var admins int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM users WHERE role = 'admin' AND enabled = 1").Scan(&admins); err != nil {
			return err
		}
		if admins <= 1 {
			return ErrLastAdmin
		}
	}
	for _, q := range []string{"DELETE FROM sessions WHERE user_id = ?", "DELETE FROM tokens WHERE user_id = ?", "DELETE FROM recovery_codes WHERE user_id = ?", "DELETE FROM api_tokens WHERE user_id = ?", "DELETE FROM users WHERE id = ?"} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetPassword checks the policy and stores a new password hash. It also
// clears a lockout.
func (s *Service) SetPassword(ctx context.Context, id int64, pw string) error {
	u, err := s.UserByID(ctx, id)
	if err != nil {
		return err
	}
	if u.Method != MethodLocal {
		return usererr.New("This account signs in with single sign-on and has no password")
	}
	if err := s.CheckPasswordPolicy(pw, u.Email); err != nil {
		return err
	}
	h, err := HashPassword(pw)
	if err != nil {
		return err
	}
	_, err = s.DB.W.ExecContext(ctx, "UPDATE users SET password_hash = ?, failed_count = 0, locked_until = 0, trusted_failed = 0 WHERE id = ?", h, id)
	return err
}

// SetTheme stores the user's theme choice.
func (s *Service) SetTheme(ctx context.Context, id int64, theme string) error {
	switch theme {
	case "system", "light", "dark":
	default:
		return usererr.New(fmt.Sprintf("Unknown theme %q", theme))
	}
	_, err := s.DB.W.ExecContext(ctx, "UPDATE users SET theme = ? WHERE id = ?", theme, id)
	return err
}

// SetName changes the user's display name.
func (s *Service) SetName(ctx context.Context, id int64, name string) error {
	_, err := s.DB.W.ExecContext(ctx, "UPDATE users SET name = ? WHERE id = ?", strings.TrimSpace(name), id)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Login checks a local e-mail and password. Every failure that could reveal
// whether the account exists returns ErrInvalidCredentials.
func (s *Service) Login(ctx context.Context, email, pw, ip string) (User, error) {
	return s.LoginDevice(ctx, email, pw, ip, "")
}

// LoginDevice is Login from a browser that presents device, the token
// SealDevice gave it after an earlier sign-in, or "".
func (s *Service) LoginDevice(ctx context.Context, email, pw, ip, device string) (User, error) {
	now := s.now()
	releaseIP, ok := s.reserveIP(ip, now)
	if !ok {
		return User{}, ErrLocked
	}
	defer releaseIP()
	// Addresses are stored lower-cased; the sign-in form may not be.
	email = strings.ToLower(strings.TrimSpace(email))
	row := s.DB.R.QueryRowContext(ctx, "SELECT "+userCols+" FROM users WHERE email = ?", email)
	u, hash, err := scanUser(row)
	if errors.Is(err, ErrNotFound) || (err == nil && (u.Method != MethodLocal || hash == "")) {
		VerifyPassword(dummyHash(), pw)
		s.ipFail(ip, now)
		return User{}, s.phantomFail(email, now)
	}
	if err != nil {
		return User{}, err
	}
	known := s.knownDevice(device, u.ID, hash)
	release, err := s.reserveAttempt(ctx, u.ID, ip, known, now)
	if errors.Is(err, ErrLocked) {
		VerifyPassword(dummyHash(), pw)
	}
	if errors.Is(err, ErrNotFound) {
		VerifyPassword(dummyHash(), pw)
		return User{}, ErrInvalidCredentials
	}
	if err != nil {
		return User{}, err
	}
	defer release()
	if !VerifyPassword(hash, pw) {
		s.ipFail(ip, now)
		return User{}, s.countFailure(ctx, u.ID, ip, known, now, ErrInvalidCredentials)
	}
	if !u.Enabled {
		return User{}, ErrInvalidCredentials
	}
	// The failure count stays until the code is right too, so the
	// password does not buy fresh guesses at the code.
	if u.HasTOTP() {
		return u, ErrSecondFactor
	}
	if err := s.signedIn(ctx, u.ID, ip); err != nil {
		return User{}, err
	}
	return u, nil
}

// lockState is what the lockout reads of an account.
type lockState struct {
	lockedUntil   int64
	lastGoodIP    string // the address of the last good sign-in
	trustedFailed int    // failures in a row from a spared source
	knownDevice   bool   // the attempt comes from a browser SealDevice vouched for
}

// trusted reports whether the attempt comes from a source the lockout
// spares: the address of the last good sign-in, or a browser that signed
// in to the account before (a device token, from any address).
func (l lockState) trusted(ip string) bool {
	return l.knownDevice || ip != "" && ip == l.lastGoodIP
}

// spares reports whether a lock does not apply to an attempt from ip:
// failures from elsewhere, however many, cannot lock the owner out of a
// trusted source, until the failures in a row from trusted sources
// themselves reach hardMaxFailures.
func (l lockState) spares(ip string) bool {
	return l.trusted(ip) && l.trustedFailed < hardMaxFailures
}

// reserveAttempt claims one attempt of an account before its password or
// code is checked, and returns ErrLocked when the account is locked for ip
// or when the attempts already being checked would use up what is left
// before the next lock. Without it, requests sent at the same time would
// all read the lock before any of their failures was counted. release
// must be called once the attempt's failure is counted, or it succeeded.
// known says the attempt comes from a known device (see SealDevice).
func (s *Service) reserveAttempt(ctx context.Context, id int64, ip string, known bool, now int64) (release func(), err error) {
	s.attemptMu.Lock()
	defer s.attemptMu.Unlock()
	var failed int
	lk := lockState{knownDevice: known}
	if err := s.DB.R.QueryRowContext(ctx, "SELECT failed_count, locked_until, last_good_ip, trusted_failed FROM users WHERE id = ?", id).
		Scan(&failed, &lk.lockedUntil, &lk.lastGoodIP, &lk.trustedFailed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	p := s.attempts[id]
	trusted := lk.trusted(ip)
	// A trusted source (the last good address or a known device) is spared
	// as far as the trusted failures, those being checked included, stay
	// under the hard cap; past it, and from any other source, the lock
	// applies and the attempts being checked count as failures already.
	spared := trusted && lk.trustedFailed+p.trusted < hardMaxFailures
	if !spared && (lk.lockedUntil > now || p.all >= maxFailures-failed%maxFailures) {
		return nil, ErrLocked
	}
	p.all++
	if trusted {
		p.trusted++
	}
	if s.attempts == nil {
		s.attempts = map[int64]pendingAttempts{}
	}
	s.attempts[id] = p
	return func() {
		s.attemptMu.Lock()
		defer s.attemptMu.Unlock()
		p := s.attempts[id]
		p.all--
		if trusted {
			p.trusted--
		}
		if p.all <= 0 {
			delete(s.attempts, id)
		} else {
			s.attempts[id] = p
		}
	}, nil
}

// countFailure counts a failed sign-in of an account, password or code
// alike, and returns ErrLocked when it locks the account for ip (and a
// known device, when known), otherwise wrong.
func (s *Service) countFailure(ctx context.Context, id int64, ip string, known bool, now int64, wrong error) error {
	var failed int
	lk := lockState{knownDevice: known}
	// Counted in one statement, so attempts in parallel all count; a
	// failure from a trusted source also counts towards their own cap.
	// The count keeps running through the lock: every further maxFailures
	// locks again. The lock is written in the same statement, so
	// reserveAttempt never reads a count that calls for a lock before the
	// lock itself.
	if err := s.DB.W.QueryRowContext(ctx, `UPDATE users SET failed_count = failed_count + 1,
		trusted_failed = trusted_failed + (? OR (? != '' AND last_good_ip = ?)),
		locked_until = CASE WHEN (failed_count + 1) % ? = 0 THEN ? ELSE locked_until END
		WHERE id = ? RETURNING failed_count, last_good_ip, trusted_failed`,
		boolInt(known), ip, ip, maxFailures, now+int64(lockDuration/time.Second), id).Scan(&failed, &lk.lastGoodIP, &lk.trustedFailed); err != nil {
		return err
	}
	if failed%maxFailures == 0 && !lk.spares(ip) {
		return ErrLocked
	}
	if lk.trustedFailed >= hardMaxFailures && lk.trusted(ip) {
		return ErrLocked
	}
	return wrong
}

// signedIn clears the failure counts of a completed sign-in and remembers
// the address it came from.
func (s *Service) signedIn(ctx context.Context, id int64, ip string) error {
	_, err := s.DB.W.ExecContext(ctx, "UPDATE users SET failed_count = 0, locked_until = 0, trusted_failed = 0, last_good_ip = ? WHERE id = ?", ip, id)
	return err
}

// phantomFail counts a failed sign-in for an address without a local
// account exactly as Login does for an account, and returns the error an
// account would get.
func (s *Service) phantomFail(email string, now int64) error {
	key := strings.ToLower(strings.TrimSpace(email))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phantom == nil {
		s.phantom = map[string]phantomLock{}
	}
	p := s.phantom[key]
	if p.lockedUntil > now {
		return ErrLocked
	}
	p.failed++
	if p.failed >= maxFailures {
		p = phantomLock{lockedUntil: now + int64(lockDuration/time.Second)}
	}
	s.phantom[key] = p
	if len(s.phantom) > 10000 { // bound memory under a spray of addresses
		for k, v := range s.phantom {
			if v.lockedUntil <= now {
				delete(s.phantom, k)
			}
		}
	}
	if p.lockedUntil > now {
		return ErrLocked
	}
	return ErrInvalidCredentials
}

// reserveIP claims one sign-in attempt for ip before the password or code
// is checked, and reports false when the failures in the window and the
// attempts being checked now reach the limit. release must be called once
// the attempt's failure is counted, or it succeeded.
func (s *Service) reserveIP(ip string, now int64) (release func(), ok bool) {
	if ip == "" {
		return func() {}, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pruneIP(ip, now))+s.ipPending[ip] >= ipMaxFailures {
		return nil, false
	}
	if s.ipPending == nil {
		s.ipPending = map[string]int{}
	}
	s.ipPending[ip]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.ipPending[ip]--; s.ipPending[ip] <= 0 {
			delete(s.ipPending, ip)
		}
	}, true
}

func (s *Service) ipFail(ip string, now int64) {
	if ip == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ipFails == nil {
		s.ipFails = map[string][]int64{}
	}
	s.ipFails[ip] = append(s.pruneIP(ip, now), now)
	if len(s.ipFails) > 10000 { // bound memory under a spray of addresses
		for k := range s.ipFails {
			if len(s.pruneIP(k, now)) == 0 {
				delete(s.ipFails, k)
			}
		}
	}
}

// pruneIP drops failures older than the window; s.mu must be held.
func (s *Service) pruneIP(ip string, now int64) []int64 {
	cut := now - int64(ipWindow/time.Second)
	fails := s.ipFails[ip]
	i := 0
	for i < len(fails) && fails[i] <= cut {
		i++
	}
	fails = fails[i:]
	if s.ipFails != nil {
		if len(fails) == 0 {
			delete(s.ipFails, ip)
		} else {
			s.ipFails[ip] = fails
		}
	}
	return fails
}
