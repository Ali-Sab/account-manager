package keys

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DefaultKID is the key id of the first generated key, kept for backward
// compatibility with tokens issued before key ids existed.
const DefaultKID = "account-manager-key"

// PublicKey is a public verification key with its key id.
type PublicKey struct {
	KID string
	Key *rsa.PublicKey
}

type KeyPair struct {
	KID     string
	Private *rsa.PrivateKey
	Public  *rsa.PublicKey
	// Retired holds public keys from earlier rotations; they verify old
	// tokens during the overlap window and are published in JWKS.
	Retired []PublicKey
	// Dir is the DATA_DIR the key was loaded from. When set, ReloadIfChanged
	// can pick up key files written by a separate rotate-keys process.
	Dir   string
	stamp string
}

// ActiveKID is the key id of the active signing key.
func (kp *KeyPair) ActiveKID() string {
	if kp.KID != "" {
		return kp.KID
	}
	return DefaultKID
}

// PublicKeys returns the active key first, then every retired key.
func (kp *KeyPair) PublicKeys() []PublicKey {
	out := make([]PublicKey, 0, 1+len(kp.Retired))
	out = append(out, PublicKey{KID: kp.ActiveKID(), Key: kp.Public})
	for _, r := range kp.Retired {
		out = append(out, PublicKey{KID: r.KID, Key: r.Key})
	}
	return out
}

func keysDir(dataDir string) string {
	return filepath.Join(dataDir, "keys")
}

func Load(dataDir string) (*KeyPair, error) {
	dir := keysDir(dataDir)
	privPath := filepath.Join(dir, "private.pem")
	pubPath := filepath.Join(dir, "public.pem")

	privBytes, err := os.ReadFile(privPath)
	if err != nil {
		return nil, fmt.Errorf("private key not found at %s — run setup first: %w", privPath, err)
	}
	pubBytes, err := os.ReadFile(pubPath)
	if err != nil {
		return nil, fmt.Errorf("public key not found at %s — run setup first: %w", pubPath, err)
	}

	privBlock, _ := pem.Decode(privBytes)
	if privBlock == nil {
		return nil, fmt.Errorf("failed to decode private key PEM")
	}
	privKey, err := x509.ParsePKCS8PrivateKey(privBlock.Bytes)
	if err != nil {
		// fall back to PKCS1
		privKey, err = x509.ParsePKCS1PrivateKey(privBlock.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse private key: %w", err)
		}
	}
	rsaPriv, ok := privKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is not RSA")
	}

	rsaPub, err := parsePublicPEM(pubBytes)
	if err != nil {
		return nil, err
	}

	kidBytes, err := os.ReadFile(filepath.Join(dir, "kid"))
	kid := DefaultKID
	if err == nil {
		if v := strings.TrimSpace(string(kidBytes)); v != "" {
			kid = v
		}
	}

	kp := &KeyPair{KID: kid, Private: rsaPriv, Public: rsaPub, Dir: dataDir}

	retiredDir := filepath.Join(dir, "retired")
	entries, err := os.ReadDir(retiredDir)
	if err != nil {
		if os.IsNotExist(err) {
			kp.stamp = keyStamp(dataDir)
			return kp, nil
		}
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pem") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		retiredKID := strings.TrimSuffix(name, ".pem")
		// A stale retired file for the active kid would publish it twice.
		if retiredKID == kp.ActiveKID() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(retiredDir, name))
		if err != nil {
			return nil, err
		}
		pub, err := parsePublicPEM(raw)
		if err != nil {
			return nil, fmt.Errorf("retired key %s: %w", name, err)
		}
		kp.Retired = append(kp.Retired, PublicKey{
			KID: retiredKID,
			Key: pub,
		})
	}
	kp.stamp = keyStamp(dataDir)
	return kp, nil
}

// keyStamp fingerprints the key directory so a live process can ignore
// unchanged files without parsing RSA keys on every request.
func keyStamp(dataDir string) string {
	dir := keysDir(dataDir)
	h := sha256.New()
	for _, name := range []string{"private.pem", "public.pem", "kid"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return ""
		}
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write(b)
		h.Write([]byte{0})
	}
	retiredDir := filepath.Join(dir, "retired")
	if entries, err := os.ReadDir(retiredDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".pem") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(retiredDir, e.Name()))
			if err != nil {
				return ""
			}
			h.Write([]byte(e.Name()))
			h.Write([]byte{0})
			h.Write(b)
			h.Write([]byte{0})
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ReloadIfChanged returns a fresh KeyPair when the files in Dir changed since
// this one was loaded (for example after rotate-keys runs in another process).
// It returns the receiver unchanged when Dir is unset or nothing changed.
func (kp *KeyPair) ReloadIfChanged() (*KeyPair, bool) {
	if kp == nil || kp.Dir == "" {
		return kp, false
	}
	stamp := keyStamp(kp.Dir)
	if stamp == "" || stamp == kp.stamp {
		return kp, false
	}
	fresh, err := Load(kp.Dir)
	if err != nil {
		return kp, false
	}
	return fresh, true
}

func parsePublicPEM(pubBytes []byte) (*rsa.PublicKey, error) {
	pubBlock, _ := pem.Decode(pubBytes)
	if pubBlock == nil {
		return nil, fmt.Errorf("failed to decode public key PEM")
	}
	pubKey, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}
	rsaPub, ok := pubKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not RSA")
	}
	return rsaPub, nil
}

func publicPEM(pub *rsa.PublicKey) ([]byte, error) {
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), nil
}

// writeFileAtomic writes data to path via a temp file, explicit mode, fsync
// and rename, so readers never see a partial key or a widened mode.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func writeActive(dataDir, kid string, priv *rsa.PrivateKey) error {
	dir := keysDir(dataDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	if err := writeFileAtomic(filepath.Join(dir, "private.pem"), privPEM, 0600); err != nil {
		return err
	}
	pubPEM, err := publicPEM(&priv.PublicKey)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, "public.pem"), pubPEM, 0644); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, "kid"), []byte(kid+"\n"), 0644); err != nil {
		return err
	}
	// Never leave a retired file with the active kid (for example when
	// Generate reuses the default kid on an older key directory).
	if err := os.Remove(filepath.Join(dir, "retired", kid+".pem")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Generate creates a new RSA-2048 keypair and writes PEM files to DATA_DIR/keys/.
func Generate(dataDir string) (*KeyPair, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	if err := writeActive(dataDir, DefaultKID, priv); err != nil {
		return nil, err
	}
	return Load(dataDir)
}

// Rotate generates a new active RSA key with a new kid. Because JWT signing-key
// verification is the global kill switch, the old key is dropped unless
// keepOld is true. With keepOld the old public key moves to keys/retired/<kid>.pem
// so tokens issued before rotation stay verifiable during the overlap; the old
// private key is discarded either way. The caller is also responsible for
// clearing sessions and refresh tokens (cmd/server rotate-keys does both).
func Rotate(dataDir string, keepOld bool) (*KeyPair, error) {
	old, err := Load(dataDir)
	if err != nil {
		return nil, err
	}
	newPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	newKID, err := generateKID()
	if err != nil {
		return nil, err
	}

	retiredDir := filepath.Join(keysDir(dataDir), "retired")
	if !keepOld {
		if err := DropRetired(dataDir); err != nil {
			return nil, err
		}
	}
	if err := writeActive(dataDir, newKID, newPriv); err != nil {
		return nil, err
	}
	// Retire the old public key only after the new active key is complete,
	// so a reload never sees a stale kid colliding with retired/<kid>.pem.
	if keepOld && old.ActiveKID() != newKID {
		if err := os.MkdirAll(retiredDir, 0700); err != nil {
			return nil, err
		}
		pubPEM, err := publicPEM(old.Public)
		if err != nil {
			return nil, err
		}
		if err := writeFileAtomic(filepath.Join(retiredDir, old.ActiveKID()+".pem"), pubPEM, 0644); err != nil {
			return nil, err
		}
	}
	return Load(dataDir)
}

// DropRetired deletes every retired public key, so tokens signed by earlier
// keys stop verifying.
func DropRetired(dataDir string) error {
	retiredDir := filepath.Join(keysDir(dataDir), "retired")
	entries, err := os.ReadDir(retiredDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := os.Remove(filepath.Join(retiredDir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func generateKID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmt.Sprintf("am-%s-%s", time.Now().UTC().Format("20060102T150405Z"), hex.EncodeToString(b)), nil
}

func jwk(kid string, pub *rsa.PublicKey) map[string]any {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n":   n,
		"e":   e,
	}
}

// JWKS returns the JSON Web Key Set representation of the active and retired
// public keys.
func (kp *KeyPair) JWKS() map[string]any {
	pubs := kp.PublicKeys()
	keys := make([]map[string]any, 0, len(pubs))
	for _, p := range pubs {
		keys = append(keys, jwk(p.KID, p.Key))
	}
	return map[string]any{"keys": keys}
}
