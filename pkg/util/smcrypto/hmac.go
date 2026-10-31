// Copyright 2026 PingCAP, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package smcrypto provides commercial cryptography helpers backed by either
// the configured hardware card or a software implementation.
package smcrypto

import (
	"crypto/hmac"
	"fmt"
	"sync"

	"github.com/emmansun/gmsm/sm3"
	sdfapi "github.com/pingcap/tidb/cryptographic-card/lib"
	"github.com/pingcap/tidb/pkg/config"
	encryptionselfcheck "github.com/pingcap/tidb/pkg/util/encryption-self-check"
)

// The card's HMAC API is stateful and does not reliably support concurrent
// calls, so serialize hardware operations. Software HMAC does not take this
// lock.
var hardwareMu sync.Mutex

// HMACSM3 returns the HMAC-SM3 digest of data under key.
//
// When security.sm-crypto is enabled the digest is computed by the configured
// crypto card; otherwise a software implementation is used. Keys longer than
// the SM3 block size are hashed first, as required by HMAC (RFC 2104).
func HMACSM3(key, data []byte) ([]byte, error) {
	if !config.GetGlobalConfig().Security.SMCrypto.Enabled {
		return softwareHMACSM3(key, data), nil
	}
	if len(key) > sdfapi.HMACSM3BlockSize {
		hashedKey := sm3.Sum(key)
		key = hashedKey[:]
	}
	return hardwareHMACSM3(key, data)
}

func softwareHMACSM3(key, data []byte) []byte {
	mac := hmac.New(sm3.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func hardwareHMACSM3(key, data []byte) ([]byte, error) {
	hardwareMu.Lock()
	defer hardwareMu.Unlock()

	if err := encryptionselfcheck.LoadSMCrypto(); err != nil {
		return nil, err
	}
	device, err := sdfapi.OpenCpCDev()
	if err != nil {
		return nil, fmt.Errorf("open crypto card: %w", err)
	}
	digest, digestErr := sdfapi.FMCPCHMACSM3(device, key, data)
	closeErr := sdfapi.CloseCpCDev(device)
	if digestErr != nil {
		return nil, digestErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(digest) != sm3.Size {
		return nil, fmt.Errorf("crypto card returned HMAC-SM3 digest of %d bytes, want %d", len(digest), sm3.Size)
	}
	return digest, nil
}
