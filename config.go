package userkit

import (
	"errors"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	defaultTokenTTL = 24 * time.Hour
	minJWTSecretLen = 16
)

// Config is supplied by the host application. userkit intentionally does not
// read environment variables so callers can keep configuration ownership.
type Config struct {
	JWTSecret   string
	JWTIssuer   string
	JWTAudience string
	TokenTTL    time.Duration
	BCryptCost  int

	Clock func() time.Time
}

func (c Config) normalized() (Config, error) {
	if c.JWTSecret == "" {
		return Config{}, errors.New("userkit: JWTSecret is required")
	}
	if len(c.JWTSecret) < minJWTSecretLen {
		return Config{}, errors.New("userkit: JWTSecret is too short")
	}
	if c.TokenTTL == 0 {
		c.TokenTTL = defaultTokenTTL
	}
	if c.TokenTTL < 0 {
		return Config{}, errors.New("userkit: TokenTTL must be positive")
	}
	if c.BCryptCost == 0 {
		c.BCryptCost = bcrypt.DefaultCost
	}
	if c.BCryptCost < bcrypt.MinCost || c.BCryptCost > bcrypt.MaxCost {
		return Config{}, errors.New("userkit: BCryptCost is out of range")
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	return c, nil
}
