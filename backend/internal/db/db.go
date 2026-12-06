package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"yas-web-backend/internal/models"

	_ "modernc.org/sqlite"
)

var DB *sql.DB

var ErrNotFound = errors.New("record not found")
var ErrConflict = errors.New("record already exists")

func buildSQLiteDSN(dbPath string) string {
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "foreign_keys(ON)")
	if strings.HasPrefix(dbPath, "file:") {
		sep := "?"
		if strings.Contains(dbPath, "?") {
			sep = "&"
		}
		return dbPath + sep + q.Encode()
	}
	return dbPath + "?" + q.Encode()
}

func Connect(dbPath string) error {
	if dbPath == "" {
		return errors.New("missing database path")
	}

	dir := filepath.Dir(dbPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create database directory: %w", err)
		}
	}

	conn, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
	if err != nil {
		return fmt.Errorf("failed to open sqlite database: %w", err)
	}

	conn.SetMaxOpenConns(1)
	conn.SetMaxIdleConns(1)

	if err := conn.Ping(); err != nil {
		_ = conn.Close()
		return fmt.Errorf("failed to ping sqlite database: %w", err)
	}

	if err := migrate(conn); err != nil {
		return fmt.Errorf("failed to migrate database schema: %w", err)
	}

	DB = conn
	log.Printf("Connected to SQLite (%s)", dbPath)
	return nil
}

func migrate(conn *sql.DB) error {
	schema := `
	CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		auth_salt TEXT NOT NULL,
		r0_salt TEXT NOT NULL,
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);

	CREATE TABLE IF NOT EXISTS webauthn_credentials (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		name TEXT NOT NULL DEFAULT '',
		public_key TEXT NOT NULL,
		counter INTEGER NOT NULL DEFAULT 0,
		transports TEXT NOT NULL DEFAULT '[]',
		encrypted_master_key TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user_id ON webauthn_credentials(user_id);

	CREATE TABLE IF NOT EXISTS webauthn_challenges (
		id TEXT PRIMARY KEY,
		challenge TEXT NOT NULL,
		user_id TEXT NOT NULL DEFAULT '',
		purpose TEXT NOT NULL,
		expires_at DATETIME NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires_at ON webauthn_challenges(expires_at);

	CREATE TABLE IF NOT EXISTS keys (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE REFERENCES users(username) ON DELETE CASCADE,
		public_key TEXT NOT NULL,
		encrypted_private_key TEXT NOT NULL,
		kdf TEXT NOT NULL,
		notes TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_keys_username ON keys(username);

	CREATE TABLE IF NOT EXISTS contacts (
		id TEXT PRIMARY KEY,
		owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		owner_username TEXT NOT NULL,
		contact_username TEXT NOT NULL,
		public_key TEXT NOT NULL,
		label TEXT NOT NULL DEFAULT '',
		notes TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL,
		UNIQUE(owner_id, contact_username)
	);
	CREATE INDEX IF NOT EXISTS idx_contacts_owner_id ON contacts(owner_id);
	`
	if _, err := conn.Exec(schema); err != nil {
		return err
	}
	return nil
}

// ==================== User Operations ====================

func NewR0Salt() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func CreateUser(username, authSalt, passwordHash string) (*models.User, error) {
	now := time.Now().UTC()
	user := &models.User{
		ID:           models.NewID(),
		Username:     username,
		PasswordHash: passwordHash,
		AuthSalt:     authSalt,
		R0Salt:       NewR0Salt(),
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	res, err := DB.Exec(
		`INSERT INTO users (id, username, password_hash, auth_salt, r0_salt, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(username) DO NOTHING`,
		user.ID, user.Username, user.PasswordHash, user.AuthSalt, user.R0Salt, user.CreatedAt, user.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, ErrConflict
	}
	return user, nil
}

func GetUserByUsername(username string) (*models.User, error) {
	row := DB.QueryRow(
		`SELECT id, username, password_hash, auth_salt, r0_salt, created_at, updated_at
		 FROM users WHERE username = ?`,
		username,
	)
	return scanUser(row)
}

func GetUserByID(id string) (*models.User, error) {
	row := DB.QueryRow(
		`SELECT id, username, password_hash, auth_salt, r0_salt, created_at, updated_at
		 FROM users WHERE id = ?`,
		id,
	)
	return scanUser(row)
}

func DeleteUserAndData(userID, username string) error {
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DELETE FROM webauthn_challenges WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM webauthn_credentials WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM contacts WHERE owner_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM keys WHERE username = ?`, username); err != nil {
		return err
	}
	res, err := tx.Exec(`DELETE FROM users WHERE id = ?`, userID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

func scanUser(row *sql.Row) (*models.User, error) {
	var u models.User
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.AuthSalt, &u.R0Salt, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &u, nil
}

// ==================== WebAuthn Operations ====================

func CreateWebAuthnChallenge(purpose, userID, challenge string, ttl time.Duration) (string, error) {
	now := time.Now().UTC()
	_, _ = DB.Exec(`DELETE FROM webauthn_challenges WHERE expires_at < ?`, now)

	id := models.NewID()
	expiresAt := now.Add(ttl)
	_, err := DB.Exec(
		`INSERT INTO webauthn_challenges (id, challenge, user_id, purpose, expires_at) VALUES (?, ?, ?, ?, ?)`,
		id, challenge, userID, purpose, expiresAt,
	)
	if err != nil {
		return "", err
	}
	return id, nil
}

func ConsumeWebAuthnChallenge(id, expectedPurpose, expectedUserID string) (string, error) {
	var ch models.WebAuthnChallenge
	err := DB.QueryRow(
		`DELETE FROM webauthn_challenges WHERE id = ? RETURNING challenge, user_id, purpose, expires_at`,
		id,
	).Scan(&ch.Challenge, &ch.UserID, &ch.Purpose, &ch.ExpiresAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}

	if time.Now().UTC().After(ch.ExpiresAt) {
		return "", errors.New("challenge expired")
	}
	if ch.Purpose != expectedPurpose {
		return "", errors.New("challenge purpose mismatch")
	}
	if expectedUserID != "" && ch.UserID != expectedUserID {
		return "", errors.New("challenge user mismatch")
	}
	return ch.Challenge, nil
}

func ListWebAuthnCredentialsByUserID(userID string) ([]models.WebAuthnCredential, error) {
	rows, err := DB.Query(
		`SELECT id, user_id, name, public_key, counter, transports, encrypted_master_key, created_at
		 FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at ASC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	creds := []models.WebAuthnCredential{}
	for rows.Next() {
		c, err := scanWebAuthnCredential(rows)
		if err != nil {
			return nil, err
		}
		creds = append(creds, *c)
	}
	return creds, rows.Err()
}

func GetPasskeySummary(userID string) (hasPasskey bool, hasMasterKeyPasskey bool, err error) {
	var total, withMasterKey int
	err = DB.QueryRow(
		`SELECT COUNT(1), COALESCE(SUM(CASE WHEN encrypted_master_key != '' THEN 1 ELSE 0 END), 0)
		 FROM webauthn_credentials WHERE user_id = ?`,
		userID,
	).Scan(&total, &withMasterKey)
	if err != nil {
		return false, false, err
	}
	return total > 0, withMasterKey > 0, nil
}

func GetWebAuthnCredentialByID(credID string) (*models.WebAuthnCredential, error) {
	row := DB.QueryRow(
		`SELECT id, user_id, name, public_key, counter, transports, encrypted_master_key, created_at
		 FROM webauthn_credentials WHERE id = ?`,
		credID,
	)
	return scanWebAuthnCredential(row)
}

func CreateWebAuthnCredential(cred models.WebAuthnCredential) error {
	if cred.Transports == nil {
		cred.Transports = []string{}
	}
	transportsJSON, err := json.Marshal(cred.Transports)
	if err != nil {
		return err
	}
	encMasterJSON := ""
	if cred.EncryptedMasterKey != nil {
		b, err := json.Marshal(cred.EncryptedMasterKey)
		if err != nil {
			return err
		}
		encMasterJSON = string(b)
	}
	res, err := DB.Exec(
		`INSERT INTO webauthn_credentials (id, user_id, name, public_key, counter, transports, encrypted_master_key, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO NOTHING`,
		cred.ID, cred.UserID, cred.Name, cred.PublicKey, cred.Counter, string(transportsJSON), encMasterJSON, cred.CreatedAt,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrConflict
	}
	return nil
}

func UpdateWebAuthnCredentialCounter(credID string, counter int) error {
	res, err := DB.Exec(`UPDATE webauthn_credentials SET counter = ? WHERE id = ?`, counter, credID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func UpdateWebAuthnCredentialMasterKey(credID, userID string, wrapped *models.WrappedMasterKey) error {
	b, err := json.Marshal(wrapped)
	if err != nil {
		return err
	}
	res, err := DB.Exec(
		`UPDATE webauthn_credentials SET encrypted_master_key = ? WHERE id = ? AND user_id = ?`,
		string(b), credID, userID,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func DeleteWebAuthnCredential(credID, userID string) error {
	res, err := DB.Exec(`DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`, credID, userID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanWebAuthnCredential(scanner rowScanner) (*models.WebAuthnCredential, error) {
	var c models.WebAuthnCredential
	var transportsRaw, encMasterRaw string
	err := scanner.Scan(&c.ID, &c.UserID, &c.Name, &c.PublicKey, &c.Counter, &transportsRaw, &encMasterRaw, &c.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if transportsRaw != "" {
		_ = json.Unmarshal([]byte(transportsRaw), &c.Transports)
	}
	if encMasterRaw != "" {
		var w models.WrappedMasterKey
		if err := json.Unmarshal([]byte(encMasterRaw), &w); err == nil && w.CipherText != "" {
			c.EncryptedMasterKey = &w
		}
	}
	return &c, nil
}

// ==================== Account (Keys) Operations ====================

func UpsertAccount(payload models.AccountPayload) (*models.Account, bool, error) {
	encKeyJSON, err := json.Marshal(payload.EncryptedPrivateKey)
	if err != nil {
		return nil, false, err
	}
	kdfJSON, err := json.Marshal(payload.Kdf)
	if err != nil {
		return nil, false, err
	}

	tx, err := DB.Begin()
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRow(
		`SELECT id, username, public_key, encrypted_private_key, kdf, notes, created_at, updated_at
		 FROM keys WHERE username = ?`,
		payload.Username,
	)
	existing, err := scanAccount(row)
	now := time.Now().UTC()

	if errors.Is(err, ErrNotFound) {
		acc := &models.Account{
			ID:                  models.NewID(),
			Username:            payload.Username,
			PublicKey:           payload.PublicKey,
			EncryptedPrivateKey: payload.EncryptedPrivateKey,
			Kdf:                 payload.Kdf,
			Notes:               payload.Notes,
			CreatedAt:           now,
			UpdatedAt:           now,
		}
		_, err = tx.Exec(
			`INSERT INTO keys (id, username, public_key, encrypted_private_key, kdf, notes, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			acc.ID, acc.Username, acc.PublicKey, string(encKeyJSON), string(kdfJSON), acc.Notes, acc.CreatedAt, acc.UpdatedAt,
		)
		if err != nil {
			return nil, false, err
		}
		if err := tx.Commit(); err != nil {
			return nil, false, err
		}
		return acc, true, nil
	} else if err != nil {
		return nil, false, err
	}

	if !now.After(existing.CreatedAt) {
		now = existing.CreatedAt.Add(time.Millisecond)
	}

	existing.PublicKey = payload.PublicKey
	existing.EncryptedPrivateKey = payload.EncryptedPrivateKey
	existing.Kdf = payload.Kdf
	existing.Notes = payload.Notes
	existing.UpdatedAt = now

	_, err = tx.Exec(
		`UPDATE keys SET public_key = ?, encrypted_private_key = ?, kdf = ?, notes = ?, updated_at = ?
		 WHERE username = ?`,
		existing.PublicKey, string(encKeyJSON), string(kdfJSON), existing.Notes, existing.UpdatedAt, existing.Username,
	)
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return existing, false, nil
}

func GetAccountByUsername(username string) (*models.Account, error) {
	row := DB.QueryRow(
		`SELECT id, username, public_key, encrypted_private_key, kdf, notes, created_at, updated_at
		 FROM keys WHERE username = ?`,
		username,
	)
	return scanAccount(row)
}

func scanAccount(row *sql.Row) (*models.Account, error) {
	var a models.Account
	var encKeyRaw, kdfRaw string
	err := row.Scan(&a.ID, &a.Username, &a.PublicKey, &encKeyRaw, &kdfRaw, &a.Notes, &a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(encKeyRaw), &a.EncryptedPrivateKey)
	_ = json.Unmarshal([]byte(kdfRaw), &a.Kdf)
	return &a, nil
}

// ==================== Contact Operations ====================

func ListContactsByOwner(ownerID string) ([]models.Contact, error) {
	rows, err := DB.Query(
		`SELECT c.id, c.owner_id, c.owner_username, c.contact_username,
		        COALESCE(NULLIF(k.public_key, ''), c.public_key) AS public_key,
		        c.label, c.notes, c.created_at, c.updated_at
		 FROM contacts c
		 LEFT JOIN keys k ON k.username = c.contact_username
		 WHERE c.owner_id = ?
		 ORDER BY c.created_at DESC`,
		ownerID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	contacts := []models.Contact{}
	for rows.Next() {
		var c models.Contact
		if err := rows.Scan(&c.ID, &c.OwnerID, &c.OwnerUsername, &c.ContactUsername, &c.PublicKey, &c.Label, &c.Notes, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		contacts = append(contacts, c)
	}
	return contacts, rows.Err()
}

func UpsertContact(ownerID, ownerUsername, contactUsername, publicKey, label, notes string) (*models.Contact, bool, error) {
	tx, err := DB.Begin()
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var existing models.Contact
	err = tx.QueryRow(
		`SELECT id, owner_id, owner_username, contact_username, public_key, label, notes, created_at, updated_at
		 FROM contacts WHERE owner_id = ? AND contact_username = ?`,
		ownerID, contactUsername,
	).Scan(&existing.ID, &existing.OwnerID, &existing.OwnerUsername, &existing.ContactUsername, &existing.PublicKey, &existing.Label, &existing.Notes, &existing.CreatedAt, &existing.UpdatedAt)

	now := time.Now().UTC()
	if errors.Is(err, sql.ErrNoRows) {
		c := &models.Contact{
			ID:              models.NewID(),
			OwnerID:         ownerID,
			OwnerUsername:   ownerUsername,
			ContactUsername: contactUsername,
			PublicKey:       publicKey,
			Label:           label,
			Notes:           notes,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		_, err = tx.Exec(
			`INSERT INTO contacts (id, owner_id, owner_username, contact_username, public_key, label, notes, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ID, c.OwnerID, c.OwnerUsername, c.ContactUsername, c.PublicKey, c.Label, c.Notes, c.CreatedAt, c.UpdatedAt,
		)
		if err != nil {
			return nil, false, err
		}
		if err := tx.Commit(); err != nil {
			return nil, false, err
		}
		return c, true, nil
	} else if err != nil {
		return nil, false, err
	}

	if !now.After(existing.CreatedAt) {
		now = existing.CreatedAt.Add(time.Millisecond)
	}
	existing.OwnerUsername = ownerUsername
	existing.PublicKey = publicKey
	existing.Label = label
	existing.Notes = notes
	existing.UpdatedAt = now

	_, err = tx.Exec(
		`UPDATE contacts SET owner_username = ?, public_key = ?, label = ?, notes = ?, updated_at = ?
		 WHERE id = ?`,
		existing.OwnerUsername, existing.PublicKey, existing.Label, existing.Notes, existing.UpdatedAt, existing.ID,
	)
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return &existing, false, nil
}

func DeleteContact(id, ownerID string) error {
	res, err := DB.Exec(`DELETE FROM contacts WHERE id = ? AND owner_id = ?`, id, ownerID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}
