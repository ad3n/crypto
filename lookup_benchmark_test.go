package crypto11

import (
	"fmt"
	"os"
	"sync"
	"testing"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
)

func BenchmarkLookupAttributes(b *testing.B) {
	config := os.Getenv("CRYPTO11_BENCH_CONFIG")
	if config == "" {
		b.Skip("CRYPTO11_BENCH_CONFIG is not set")
	}

	ctx, err := ConfigureFromFile(config)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := ctx.Close(); err != nil {
			b.Error(err)
		}
	})

	var keys []*SecretKey
	b.Cleanup(func() {
		for _, key := range keys {
			if err := key.Delete(); err != nil {
				b.Error(err)
			}
		}
	})

	for i := range 128 {
		id := []byte(fmt.Sprintf("lookup-attributes-%032d", i))
		key, err := ctx.GenerateSecretKeyWithLabel(id, id, 128, CipherAES)
		if err != nil {
			b.Fatal(err)
		}

		keys = append(keys, key)
	}

	id := []byte(fmt.Sprintf("lookup-attributes-%032d", 64))
	attributes := NewAttributeSet()
	for kind, value := range map[AttributeType]any{
		CkaId:      id,
		CkaLabel:   id,
		CkaKeyType: uint(pkcs11.CKK_AES),
		CkaToken:   true,
	} {
		if err := attributes.Set(kind, value); err != nil {
			b.Fatal(err)
		}
	}

	b.Run("Singular", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			key, err := ctx.FindKeyWithAttributes(attributes)
			if err != nil || key == nil {
				b.Fatalf("lookup: %v", err)
			}
		}
	})
	b.Run("Plural", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			keys, err := ctx.FindKeysWithAttributes(attributes)
			if err != nil || len(keys) != 1 {
				b.Fatalf("lookup: %v, count %d", err, len(keys))
			}
		}
	})
	b.Run("ByID", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			key, err := ctx.FindKey(id, nil)
			if err != nil || key == nil {
				b.Fatalf("lookup: %v", err)
			}
		}
	})
	b.Run("ByIDLabel", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			key, err := ctx.FindKey(id, id)
			if err != nil || key == nil {
				b.Fatalf("lookup: %v", err)
			}
		}
	})
	b.Run("Contended", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			var workers sync.WaitGroup
			for range 4 {
				workers.Go(func() {
					key, err := ctx.FindKeyWithAttributes(attributes)
					if err != nil || key == nil {
						b.Errorf("lookup: %v", err)
					}
				})
			}

			workers.Wait()
		}
	})
}

func BenchmarkSecretKeyTemplate(b *testing.B) {
	id := make([]byte, 50)
	attrs := AttributeSet{
		CkaId:      pkcs11.NewAttribute(CkaId, id),
		CkaLabel:   pkcs11.NewAttribute(CkaLabel, id),
		CkaKeyType: pkcs11.NewAttribute(CkaKeyType, pkcs11.CKK_AES),
		CkaToken:   pkcs11.NewAttribute(CkaToken, true),
	}
	var session pkcs11Session
	var scratch [8]*Attribute
	session.secretKeyTemplate(scratch[:0], attrs, true)

	b.ReportAllocs()
	for b.Loop() {
		if len(session.secretKeyTemplate(scratch[:0], attrs, true)) != 6 {
			b.Fatal("incomplete template")
		}
	}
}
