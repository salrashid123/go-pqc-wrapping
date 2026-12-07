package pqcwrap

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

const ()

func TestWrapperType(t *testing.T) {

	w := NewWrapper()
	ctx := context.Background()
	tp, err := w.Type(ctx)
	require.NoError(t, err)

	require.Equal(t, tp, WrapperTypePQC)
}
