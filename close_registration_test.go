// SPDX-FileCopyrightText: 2026 The crypto11 Contributors
// SPDX-License-Identifier: MIT

package crypto11

import (
	"runtime"
	"sync"
	"testing"
	"time"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/require"
)

func TestCloseSweepsOperationRegisteredDuringShutdown(t *testing.T) {
	ctx := &Context{activeOps: 2, closing: true}
	ctx.opsCond = sync.NewCond(&ctx.opsMu)
	sweeping := make(chan struct{})
	registered := make(chan struct{})
	block := &blockModeCloser{}
	mac := &hmacImplementation{}
	ctx.heldHMACs.end = func(*hmacImplementation) {
		ctx.endOp()
	}
	ctx.heldBlockModes.end = func(*blockModeCloser) {
		close(sweeping)
		<-registered
		ctx.heldBlockModes.remove(block.heldRef)
		ctx.endOp()
	}
	block.heldRef = ctx.heldBlockModes.add(ctx, block)

	done := make(chan struct{})
	go func() {
		ctx.waitForOps()
		close(done)
	}()

	select {
	case <-sweeping:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not reach the CBC sweep")
	}

	ctx.heldHMACs.add(ctx, mac)
	close(registered)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not sweep the HMAC registered after the first sweep")
	}

	runtime.KeepAlive(mac)
}

func TestAbandonedBlockModesReleaseSessions(t *testing.T) {
	ctx := testContext(t)
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_AES_CBC)
	key, err := ctx.GenerateSecretKey(randomBytes(), 128, CipherAES)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, key.Delete()) })
	iv := make([]byte, key.Cipher.BlockSize)

	for _, closer := range []bool{false, true} {
		dropCBCMode(t, key, iv, closer)
		require.Eventually(t, func() bool {
			runtime.GC()
			ctx.heldBlockModes.mu.Lock()
			defer ctx.heldBlockModes.mu.Unlock()

			return ctx.PoolStats().InUse == 0 && len(ctx.heldBlockModes.objects) == 0
		}, 5*time.Second, 10*time.Millisecond)
	}
}

//go:noinline
func dropCBCMode(t *testing.T, key *SecretKey, iv []byte, closer bool) {
	t.Helper()
	if closer {
		_, err := key.NewCBCEncrypterCloser(iv)
		require.NoError(t, err)
		return
	}

	_, err := key.NewCBCEncrypter(iv)
	require.NoError(t, err)
}
