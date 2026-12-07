package crypto11

import (
	"fmt"
	"os"
	"testing"
)

// BenchmarkFindOne measures a unique lookup and full enumeration on a
// populated token.
// It requires an isolated writable PKCS#11 token because setup creates keys:
//
//	CRYPTO11_BENCH_CONFIG=/path/to/config go test -run '^$' -bench BenchmarkFindOne -benchmem
func BenchmarkFindOne(b *testing.B) {
	config := os.Getenv("CRYPTO11_BENCH_CONFIG")
	if config == "" {
		b.Skip("CRYPTO11_BENCH_CONFIG is not set")
	}

	ctx, err := ConfigureFromFile(config)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = ctx.Close() })

	const objectCount = 1000
	keys := make([]*SecretKey, 0, objectCount)
	b.Cleanup(func() {
		for _, key := range keys {
			if err := key.Delete(); err != nil {
				b.Error(err)
			}
		}
	})
	for i := range objectCount {
		key, err := ctx.GenerateSecretKeyWithLabel(
			[]byte(fmt.Sprintf("benchmark-find-one-id-%03d", i)),
			[]byte(fmt.Sprintf("benchmark-find-one-label-%03d", i)),
			128,
			CipherAES,
		)
		if err != nil {
			b.Fatal(err)
		}
		keys = append(keys, key)
	}

	attributes := NewAttributeSet()
	if err := attributes.Set(CkaId, []byte("benchmark-find-one-id-500")); err != nil {
		b.Fatal(err)
	}

	b.Run("Unique", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			key, err := ctx.FindKeyWithAttributes(attributes)
			if err != nil || key == nil {
				b.Fatalf("lookup: %v", err)
			}
		}
	})

	b.Run("Enumerate", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			keys, err := ctx.FindAllKeys()
			if err != nil {
				b.Fatal(err)
			}
			if len(keys) == 0 {
				b.Fatal("no key found")
			}
		}
	})
}
