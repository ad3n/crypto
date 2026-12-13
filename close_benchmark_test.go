// SPDX-FileCopyrightText: 2026 The crypto11 Contributors
// SPDX-License-Identifier: MIT

package crypto11

import (
	"os"
	"sync"
	"testing"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/require"
)

func BenchmarkCBCSession(b *testing.B) {
	config := os.Getenv("CRYPTO11_BENCH_CONFIG")
	if config == "" {
		b.Skip("CRYPTO11_BENCH_CONFIG is not set")
	}

	ctx, err := ConfigureFromFile(config)
	require.NoError(b, err)
	b.Cleanup(func() { require.NoError(b, ctx.Close()) })
	if !ctx.mechanismAvailable(pkcs11.CKM_AES_CBC) {
		b.Skip("token does not support AES-CBC")
	}

	key, err := ctx.GenerateSecretKey(randomBytes(), 128, CipherAES)
	require.NoError(b, err)
	b.Cleanup(func() { require.NoError(b, key.Delete()) })
	iv := make([]byte, key.Cipher.BlockSize)
	payload := make([]byte, 4096)
	output := make([]byte, len(payload))

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		mode, err := key.NewCBCEncrypterCloser(iv)
		if err != nil {
			b.Fatal(err)
		}

		mode.CryptBlocks(output, payload)
		mode.Close()
	}
}

func BenchmarkCBCSessionContended(b *testing.B) {
	config := os.Getenv("CRYPTO11_BENCH_CONFIG")
	if config == "" {
		b.Skip("CRYPTO11_BENCH_CONFIG is not set")
	}

	cfg, err := loadConfigFromFile(config)
	require.NoError(b, err)
	cfg.MaxSessions = 2
	ctx, err := Configure(cfg)
	require.NoError(b, err)
	b.Cleanup(func() { require.NoError(b, ctx.Close()) })
	if !ctx.mechanismAvailable(pkcs11.CKM_AES_CBC) {
		b.Skip("token does not support AES-CBC")
	}

	key, err := ctx.GenerateSecretKey(randomBytes(), 128, CipherAES)
	require.NoError(b, err)
	b.Cleanup(func() { require.NoError(b, key.Delete()) })

	const workers = 4
	const payloadSize = 4096

	b.ReportAllocs()
	b.SetBytes(workers * payloadSize)
	for b.Loop() {
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				iv := make([]byte, key.Cipher.BlockSize)
				mode, err := key.NewCBCEncrypterCloser(iv)
				if err != nil {
					b.Error(err)
					return
				}

				var data [payloadSize]byte
				mode.CryptBlocks(data[:], data[:])
				mode.Close()
			})
		}

		wg.Wait()
	}
}

func BenchmarkSessionBorrow(b *testing.B) {
	config := os.Getenv("CRYPTO11_BENCH_CONFIG")
	if config == "" {
		b.Skip("CRYPTO11_BENCH_CONFIG is not set")
	}

	ctx, err := ConfigureFromFile(config)
	require.NoError(b, err)
	b.Cleanup(func() { require.NoError(b, ctx.Close()) })
	useSession := func(*pkcs11Session) error { return nil }
	require.NoError(b, ctx.withSession(useSession))

	b.ReportAllocs()
	for b.Loop() {
		if err := ctx.withSession(useSession); err != nil {
			b.Fatal(err)
		}
	}
}
