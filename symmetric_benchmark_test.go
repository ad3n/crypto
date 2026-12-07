package crypto11

import (
	"encoding/binary"
	"os"
	"testing"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/require"
)

func BenchmarkSymmetricOperations(b *testing.B) {
	config := os.Getenv("CRYPTO11_BENCH_CONFIG")
	if config == "" {
		b.Skip("CRYPTO11_BENCH_CONFIG is not set")
	}

	ctx, err := ConfigureFromFile(config)
	require.NoError(b, err)
	b.Cleanup(func() { require.NoError(b, ctx.Close()) })

	payload := make([]byte, 4096)
	b.Run("AESGCM", func(b *testing.B) {
		if !ctx.mechanismAvailable(pkcs11.CKM_AES_GCM) {
			b.Skip("token does not support AES-GCM")
		}

		key, err := ctx.GenerateSecretKey(randomBytes(), 128, CipherAES)
		require.NoError(b, err)
		b.Cleanup(func() { require.NoError(b, key.Delete()) })
		aead, err := key.NewGCM()
		require.NoError(b, err)
		nonce := make([]byte, aead.NonceSize())
		var sequence uint64

		b.ReportAllocs()
		b.SetBytes(int64(len(payload)))
		for b.Loop() {
			binary.BigEndian.PutUint64(nonce, sequence)
			sequence++
			sealed := aead.Seal(nil, nonce, payload, nil)
			_, err := aead.Open(nil, nonce, sealed, nil)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("HMACSHA256", func(b *testing.B) {
		if !ctx.mechanismAvailable(pkcs11.CKM_SHA256_HMAC) {
			b.Skip("token does not support HMAC-SHA-256")
		}

		key, err := ctx.GenerateSecretKey(randomBytes(), 256, CipherHMACSHA256)
		require.NoError(b, err)
		b.Cleanup(func() { require.NoError(b, key.Delete()) })

		b.ReportAllocs()
		b.SetBytes(int64(len(payload)))
		for b.Loop() {
			mac, err := key.NewHMAC(pkcs11.CKM_SHA256_HMAC, 0)
			if err != nil {
				b.Fatal(err)
			}

			if _, err := mac.Write(payload); err != nil {
				b.Fatal(err)
			}

			if output := mac.Sum(nil); len(output) != 32 {
				b.Fatalf("HMAC length = %d, want 32", len(output))
			}
		}
	})
}
