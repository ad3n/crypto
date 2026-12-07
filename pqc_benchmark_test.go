//go:build go1.27

package crypto11

import (
	"crypto"
	"crypto/mldsa"
	"os"
	"testing"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/require"
)

func BenchmarkPQC(b *testing.B) {
	config := os.Getenv("CRYPTO11_BENCH_CONFIG")
	if config == "" {
		b.Skip("CRYPTO11_BENCH_CONFIG is not set")
	}

	ctx, err := ConfigureFromFile(config)
	require.NoError(b, err)
	b.Cleanup(func() { require.NoError(b, ctx.Close()) })

	b.Run("MLDSA65", func(b *testing.B) {
		if !ctx.mechanismAvailable(pkcs11.CKM_ML_DSA) || !ctx.mechanismAvailable(pkcs11.CKM_ML_DSA_KEY_PAIR_GEN) {
			b.Skip("token does not support ML-DSA signing and key generation")
		}

		key, err := ctx.GenerateMLDSAKeyPair(randomBytes(), mldsa.MLDSA65())
		require.NoError(b, err)
		b.Cleanup(func() { require.NoError(b, key.Delete()) })
		message := make([]byte, 1024)
		for _, tc := range []struct {
			name string
			opts crypto.SignerOpts
		}{
			{name: "Sign"},
			{name: "SignWithContext", opts: &mldsa.Options{Context: "crypto11 benchmark"}},
		} {
			b.Run(tc.name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, err := key.Sign(nil, message, tc.opts); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	})

	b.Run("MLKEM768", func(b *testing.B) {
		if !ctx.mechanismAvailable(pkcs11.CKM_ML_KEM) || !ctx.mechanismAvailable(pkcs11.CKM_ML_KEM_KEY_PAIR_GEN) {
			b.Skip("token does not support ML-KEM encapsulation and key generation")
		}

		key, err := ctx.GenerateMLKEMKeyPair(randomBytes(), MLKEM768)
		require.NoError(b, err)
		b.Cleanup(func() { require.NoError(b, key.Delete()) })
		attrs := NewAttributeSet()
		require.NoError(b, attrs.Set(CkaClass, pkcs11.CKO_SECRET_KEY))
		require.NoError(b, attrs.Set(CkaKeyType, pkcs11.CKK_AES))
		require.NoError(b, attrs.Set(CkaValueLen, 32))
		require.NoError(b, attrs.Set(CkaToken, false))

		b.Run("Encapsulate", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_, secret, err := key.Encapsulate(attrs)
				if err != nil {
					b.Fatal(err)
				}

				if err := secret.Delete(); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("PublicEncapsulate", func(b *testing.B) {
			public := key.Encapsulator()
			b.ReportAllocs()
			for b.Loop() {
				_, secret, err := public.Encapsulate(attrs)
				if err != nil {
					b.Fatal(err)
				}

				if err := secret.Delete(); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("Decapsulate", func(b *testing.B) {
			ciphertext, secret, err := key.Encapsulate(attrs)
			require.NoError(b, err)
			require.NoError(b, secret.Delete())

			b.ReportAllocs()
			for b.Loop() {
				secret, err := key.Decapsulate(ciphertext, attrs)
				if err != nil {
					b.Fatal(err)
				}

				if err := secret.Delete(); err != nil {
					b.Fatal(err)
				}
			}
		})
	})
}
