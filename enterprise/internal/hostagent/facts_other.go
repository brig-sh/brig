// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

//go:build !linux && !darwin

package hostagent

func physicalMemory() uint64 { return 0 }

func osVersion() string { return "" }
