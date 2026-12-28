package helper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"regexp"
	"strings"

	"xzit.de/maddy-xzitgui/internal/bcrypt"
	"xzit.de/maddy-xzitgui/internal/util"
)

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// dummy has the cost maddy uses, so an unknown mailbox takes as long as a
// known one.
var dummy = []byte("$2a$10$IOzZJxuvfopkJ44psbL09eo7oc277sW6EIjJP1MMCbTtf4XiQSLQW")

// authHash reads the stored password hash of a mailbox, "" if it has none.
func (h *Helper) authHash(ctx context.Context, addr string) (string, error) {
	in, err := h.info()
	if err != nil {
		return "", err
	}
	if in.AuthDriver != "sqlite3" || in.AuthDSN == "" || !identRe.MatchString(in.AuthTable) || !identRe.MatchString(in.AuthKey) || !identRe.MatchString(in.AuthValue) {
		return "", fail("box_unsupported", errors.New(in.AuthDriver))
	}
	if !util.ValidAddr(addr) {
		return "", nil
	}
	sql := `SELECT "` + in.AuthValue + `" FROM "` + in.AuthTable + `" WHERE "` + in.AuthKey + `"='` + strings.ReplaceAll(util.MaddyName(addr), "'", "''") + `';`
	// As the maddy user, like all access to its databases.
	out, err := h.run(ctx, runOpts{asMaddy: true, dir: in.StateDir}, h.c.SQLite, "-readonly", "-cmd", ".timeout 3000", in.AuthDSN, sql)
	if err != nil {
		return "", fail("maddy_failed", err)
	}
	return strings.TrimSpace(out), nil
}

func printOf(hash string) string {
	if hash == "" {
		return ""
	}
	s := sha256.Sum256([]byte(hash))
	return hex.EncodeToString(s[:16])
}

// accountVerify checks the password of a mailbox. App passwords do not count:
// a lost device must not be able to take over the mailbox.
func (h *Helper) accountVerify(ctx context.Context, r AccountReq) (any, error) {
	hash, err := h.authHash(ctx, util.NormAddr(r.Address))
	if err != nil {
		return nil, err
	}
	alg, val, _ := strings.Cut(hash, ":")
	if hash != "" && alg != "bcrypt" {
		log.Printf("helper: the password of %s is stored as %s, signing in to the interface needs bcrypt", r.Address, alg)
	}
	if alg != "bcrypt" {
		bcrypt.CompareHashAndPassword(dummy, []byte(r.Password))
		return AccountPrint{}, nil
	}
	if bcrypt.CompareHashAndPassword([]byte(val), []byte(r.Password)) != nil {
		return AccountPrint{}, nil
	}
	return AccountPrint{OK: true, Print: printOf(hash)}, nil
}

// accountPrint returns a fingerprint that changes with the password.
func (h *Helper) accountPrint(ctx context.Context, r AccountReq) (any, error) {
	hash, err := h.authHash(ctx, util.NormAddr(r.Address))
	return AccountPrint{Print: printOf(hash)}, err
}
