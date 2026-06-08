package userkit

import "errors"

var (
	ErrInvalidInput       = errors.New("userkit: invalid input")
	ErrInvalidCredentials = errors.New("userkit: invalid credentials")
	ErrUnauthorized       = errors.New("userkit: unauthorized")
	ErrForbidden          = errors.New("userkit: forbidden")
	ErrDisabledUser       = errors.New("userkit: user disabled")
	ErrNotFound           = errors.New("userkit: not found")
	ErrConflict           = errors.New("userkit: conflict")
)
