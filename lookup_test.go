package crypto11

import (
	"fmt"
	"sync"
	"testing"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/require"
)

func TestLookupSharedAttributes(t *testing.T) {
	ctx := testContext(t)
	id := randomBytes()
	key, err := ctx.GenerateSecretKeyWithLabel(id, id, 128, CipherAES)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, key.Delete()) })

	attributes := NewAttributeSet()
	for kind, value := range map[AttributeType]any{
		CkaId: id, CkaLabel: id, CkaKeyType: uint(pkcs11.CKK_AES), CkaToken: true,
	} {
		require.NoError(t, attributes.Set(kind, value))
	}

	original := attributes.Copy()
	var workers sync.WaitGroup
	errors := make(chan error, 4)
	for range 4 {
		workers.Go(func() {
			for range 5 {
				found, err := ctx.FindKeyWithAttributes(attributes)
				if err != nil || found == nil {
					errors <- fmt.Errorf("singular lookup: %v", err)
					return
				}

				all, err := ctx.FindKeysWithAttributes(attributes)
				if err != nil || len(all) != 1 {
					errors <- fmt.Errorf("plural lookup: %v, count %d", err, len(all))
					return
				}
			}

			errors <- nil
		})
	}

	workers.Wait()
	close(errors)
	for err := range errors {
		require.NoError(t, err)
	}

	for _, template := range []AttributeSet{nil, NewAttributeSet()} {
		found, err := ctx.FindKeyWithAttributes(template)
		require.NoError(t, err)
		require.NotNil(t, found)
		all, err := ctx.FindKeysWithAttributes(template)
		require.NoError(t, err)
		containsKey := false
		for _, candidate := range all {
			containsKey = containsKey || candidate.handle == key.handle
		}

		require.True(t, containsKey)
		require.Empty(t, template)
	}

	require.Equal(t, original, attributes)
	require.Zero(t, ctx.PoolStats().InUse)
}

func TestLookupAllocationBudgets(t *testing.T) {
	const maxLookupAllocations = 33

	ctx := testContext(t)
	id := make([]byte, 50)
	copy(id, randomBytes())
	key, err := ctx.GenerateSecretKeyWithLabel(id, id, 128, CipherAES)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, key.Delete()) })

	attributes := NewAttributeSet()
	for kind, value := range map[AttributeType]any{
		CkaId: id, CkaLabel: id, CkaKeyType: uint(pkcs11.CKK_AES), CkaToken: true,
	} {
		require.NoError(t, attributes.Set(kind, value))
	}

	singular := testing.AllocsPerRun(100, func() {
		found, err := ctx.FindKeyWithAttributes(attributes)
		if err != nil || found == nil {
			t.Fatalf("singular: %v", err)
		}
	})
	plural := testing.AllocsPerRun(100, func() {
		found, err := ctx.FindKeysWithAttributes(attributes)
		if err != nil || len(found) != 1 {
			t.Fatalf("plural: %v", err)
		}
	})
	require.LessOrEqual(t, singular, float64(maxLookupAllocations), "singular lookup allocations")
	require.LessOrEqual(t, plural, float64(maxLookupAllocations), "plural lookup allocations")
}

func TestLookupUsesAttributeType(t *testing.T) {
	ctx := testContext(t)
	id := randomBytes()
	key, err := ctx.GenerateSecretKey(id, 128, CipherAES)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, key.Delete()) })

	attribute := pkcs11.NewAttribute(pkcs11.CKA_ID, id)
	attributes := AttributeSet{CkaLabel: attribute}
	found, err := ctx.FindKeyWithAttributes(attributes)
	require.NoError(t, err)
	require.Equal(t, key.handle, found.handle)
	matches, err := ctx.FindKeysWithAttributes(attributes)
	require.NoError(t, err)
	require.Len(t, matches, 1)
	require.Equal(t, key.handle, matches[0].handle)
	require.Same(t, attribute, attributes[CkaLabel])
	require.Len(t, attributes, 1)
	require.Equal(t, id, attribute.Value)
	require.Zero(t, ctx.PoolStats().InUse)
}

func TestSecretKeyTemplateReuse(t *testing.T) {
	var session pkcs11Session
	var scratch [8]*Attribute
	attrs := AttributeSet{
		CkaId:      pkcs11.NewAttribute(CkaId, []byte("id")),
		CkaLabel:   pkcs11.NewAttribute(CkaLabel, []byte("label")),
		CkaToken:   pkcs11.NewAttribute(CkaToken, true),
		CkaKeyType: pkcs11.NewAttribute(CkaKeyType, pkcs11.CKK_AES),
	}
	original := attrs.Copy()
	first := session.secretKeyTemplate(scratch[:0], attrs, true)
	require.Len(t, first, 6)
	class, private := session.secretClass, session.privateTrue
	require.Equal(t, pkcs11.NewAttribute(CkaClass, pkcs11.CKO_SECRET_KEY), class)
	require.Equal(t, pkcs11.NewAttribute(CkaPrivate, true), private)

	allocs := testing.AllocsPerRun(1000, func() {
		var local [8]*Attribute
		if len(session.secretKeyTemplate(local[:0], attrs, true)) != 6 {
			t.Fatal("incomplete template")
		}
	})
	require.Zero(t, allocs)
	require.Equal(t, original, attrs)
	require.Same(t, class, session.secretClass)
	require.Same(t, private, session.privateTrue)

	explicit := pkcs11.NewAttribute(CkaPrivate, false)
	override := AttributeSet{CkaLabel: explicit, CkaId: pkcs11.NewAttribute(CkaClass, pkcs11.CKO_PUBLIC_KEY)}
	require.ElementsMatch(t, []*Attribute{class, explicit}, session.secretKeyTemplate(scratch[:0], override, true))
	require.Equal(t, []*Attribute{class}, session.secretKeyTemplate(scratch[:0], nil, false))
	require.ElementsMatch(t, []*Attribute{class, private}, session.secretKeyTemplate(scratch[:0], nil, true))
	require.Equal(t, pkcs11.NewAttribute(CkaPrivate, true), private)

	for i := range 32 {
		kind := uint(pkcs11.CKA_VENDOR_DEFINED) + uint(i)
		attrs[kind] = pkcs11.NewAttribute(kind, true)
	}

	large := session.secretKeyTemplate(scratch[:0], attrs, true)
	require.Len(t, large, len(attrs)+2)
	for _, attr := range attrs {
		require.Contains(t, large, attr)
	}
}

func TestLookupAcrossBatches(t *testing.T) {
	ctx := testContext(t)
	label := randomBytes()
	original := append([]byte(nil), label...)
	var want []pkcs11.ObjectHandle
	for range maxHandlePerFind + 1 {
		key, err := ctx.GenerateSecretKeyWithLabel(randomBytes(), label, 128, CipherAES)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, key.Delete()) })
		want = append(want, key.handle)
	}

	one, err := ctx.FindKey(nil, label)
	require.ErrorIs(t, err, errAmbiguousKey)
	require.Nil(t, one)
	keys, err := ctx.FindKeys(nil, label)
	require.NoError(t, err)
	require.Equal(t, original, label)

	missing, err := ctx.FindKeys(randomBytes(), label)
	require.NoError(t, err)
	require.Nil(t, missing)
	_, err = ctx.FindKeysWithAttributes(AttributeSet{CkaClass: nil})
	require.EqualError(t, err, "key attribute set must not contain CkaClass")
	clear(label)
	var got []pkcs11.ObjectHandle
	for _, key := range keys {
		got = append(got, key.handle)
	}

	require.ElementsMatch(t, want, got)
	require.Zero(t, ctx.PoolStats().InUse)
}
