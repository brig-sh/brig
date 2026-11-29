// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"errors"
	"os"
	"regexp"
)

// EnvHostName is the environment variable that sets the host name brig login
// enrolls with, in place of the OS host name.
const EnvHostName = "BRIG_HOST_NAME"

// ErrInvalidHostName is the error of a BRIG_HOST_NAME that breaks the rule. Its
// text names the variable and the rule and never echoes the value.
var ErrInvalidHostName = errors.New(EnvHostName + " is not a valid host name: use 1 to 253 ASCII letters, digits, dots, dashes or underscores, starting with a letter or a digit")

// hostNamePattern is the rule the deployment applies to a host name.
var hostNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// CheckHostNameEnv returns nil when BRIG_HOST_NAME is unset, empty or a valid
// host name, and ErrInvalidHostName otherwise. It reads no host and sends
// nothing.
func CheckHostNameEnv() error {
	v := os.Getenv(EnvHostName)
	if v != "" && !hostNamePattern.MatchString(v) {
		return ErrInvalidHostName
	}
	return nil
}

// HostName is the name this host enrolls with: BRIG_HOST_NAME when set, else the
// OS host name. A BRIG_HOST_NAME that breaks the rule is an error, never a
// fallback to the OS name, so a typo does not enroll the host under a name
// nobody chose.
func HostName() (string, error) {
	if err := CheckHostNameEnv(); err != nil {
		return "", err
	}
	if v := os.Getenv(EnvHostName); v != "" {
		return v, nil
	}
	return os.Hostname()
}
