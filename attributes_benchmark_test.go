package crypto11

import (
	"fmt"
	"strings"
	"testing"
)

var benchmarkAttributeString string

func BenchmarkAttributeSetString(b *testing.B) {
	for _, size := range []int{32, 64, 256, 1024, 1952} {
		b.Run(fmt.Sprintf("Payload%d", size), func(b *testing.B) {
			attributes := AttributeSet{
				CkaPublicKeyInfo: {Type: CkaPublicKeyInfo, Value: []byte(strings.Repeat("a", size))},
				CkaId:            {Type: CkaId, Value: []byte(strings.Repeat("b", 32))},
				CkaValue:         {Type: CkaValue, Value: []byte(strings.Repeat("s", size))},
			}
			b.ReportAllocs()
			for b.Loop() {
				benchmarkAttributeString = attributes.String()
			}
		})
	}
}

func BenchmarkAttributeSetStringID(b *testing.B) {
	for _, size := range []int{31, 32, 33, 47, 48, 63, 64} {
		b.Run(fmt.Sprintf("ID%d", size), func(b *testing.B) {
			attrs := AttributeSet{CkaId: {Type: CkaId, Value: []byte(strings.Repeat("i", size))}}
			b.ReportAllocs()
			for b.Loop() {
				benchmarkAttributeString = attrs.String()
			}
		})
	}
}
