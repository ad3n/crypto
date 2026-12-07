package crypto11

import (
	"crypto"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"os"
	"testing"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/require"
)

func BenchmarkCurveSigning(b *testing.B) {
	config := os.Getenv("CRYPTO11_BENCH_CONFIG")
	if config == "" {
		b.Skip("CRYPTO11_BENCH_CONFIG is not set")
	}

	ctx, err := ConfigureFromFile(config)
	require.NoError(b, err)
	b.Cleanup(func() { require.NoError(b, ctx.Close()) })

	message := make([]byte, 1024)
	sha256Digest := sha256.Sum256(message)
	sha512Digest := sha512.Sum512(message)

	for _, curve := range []struct {
		curve  elliptic.Curve
		digest []byte
		opts   crypto.SignerOpts
	}{
		{elliptic.P256(), sha256Digest[:], crypto.SHA256},
		{elliptic.P521(), sha512Digest[:], crypto.SHA512},
	} {
		b.Run(curve.curve.Params().Name, func(b *testing.B) {
			if !ctx.mechanismAvailable(pkcs11.CKM_ECDSA) || !ctx.mechanismAvailable(pkcs11.CKM_ECDSA_KEY_PAIR_GEN) {
				b.Skip("token does not support ECDSA signing and key generation")
			}

			key, err := ctx.GenerateECDSAKeyPair(randomBytes(), curve.curve)
			require.NoError(b, err)
			b.Cleanup(func() { require.NoError(b, key.Delete()) })

			b.ReportAllocs()
			for b.Loop() {
				if _, err := key.Sign(nil, curve.digest, curve.opts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}

	b.Run("Ed25519", func(b *testing.B) {
		if !ctx.mechanismAvailable(pkcs11.CKM_EDDSA) || !ctx.mechanismAvailable(pkcs11.CKM_EC_EDWARDS_KEY_PAIR_GEN) {
			b.Skip("token does not support Ed25519 signing and key generation")
		}

		key, err := ctx.GenerateEd25519KeyPair(randomBytes())
		require.NoError(b, err)
		b.Cleanup(func() { require.NoError(b, key.Delete()) })

		b.ReportAllocs()
		for b.Loop() {
			if _, err := key.Sign(nil, message, crypto.Hash(0)); err != nil {
				b.Fatal(err)
			}
		}
	})
}
