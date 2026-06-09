package userkit

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type tokenClaims struct {
	jwt.RegisteredClaims
}

func (s *Service) issueToken(user User) (string, time.Time, error) {
	now := s.config.Clock().UTC()
	expiresAt := now.Add(s.config.TokenTTL)

	claims := tokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   user.ID,
			Issuer:    s.config.JWTIssuer,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}
	if s.config.JWTAudience != "" {
		claims.Audience = jwt.ClaimStrings{s.config.JWTAudience}
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(s.config.JWTSecret))
	if err != nil {
		return "", time.Time{}, err
	}
	return signed, expiresAt, nil
}

func (s *Service) subjectFromToken(rawToken string) (string, error) {
	if rawToken == "" {
		return "", ErrUnauthorized
	}

	claims := &tokenClaims{}
	options := []jwt.ParserOption{
		jwt.WithIssuer(s.config.JWTIssuer),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(func() time.Time {
			return s.config.Clock().UTC()
		}),
	}
	if s.config.JWTAudience != "" {
		options = append(options, jwt.WithAudience(s.config.JWTAudience))
	}

	token, err := jwt.ParseWithClaims(rawToken, claims, func(token *jwt.Token) (interface{}, error) {
		if token.Method != jwt.SigningMethodHS256 {
			return nil, fmt.Errorf("%w: unexpected signing method", ErrUnauthorized)
		}
		return []byte(s.config.JWTSecret), nil
	}, options...)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	if !token.Valid || claims.Subject == "" {
		return "", ErrUnauthorized
	}
	return claims.Subject, nil
}
