// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
)

type testCtxKey struct{}

func setUdmRequestTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	original := udmRequestTimeout
	udmRequestTimeout = d
	t.Cleanup(func() { udmRequestTimeout = original })
}

func TestUdmWriteContext_IgnoresParentCancellationButHasDeadline(t *testing.T) {
	setUdmRequestTimeout(t, time.Minute)
	parent, cancelParent := context.WithCancel(context.WithValue(t.Context(), testCtxKey{}, "kept"))
	cancelParent()

	ctx, cancel := udmWriteContext(parent)
	defer cancel()

	if err := ctx.Err(); err != nil {
		t.Fatalf("write context inherited the parent's cancellation: %v", err)
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("write context has no deadline")
	}
	if remaining := time.Until(deadline); remaining <= 0 || remaining > time.Minute {
		t.Fatalf("deadline %v away, want within udmRequestTimeout", remaining)
	}
	if got := ctx.Value(testCtxKey{}); got != "kept" {
		t.Fatalf("write context lost the parent's values: got %v", got)
	}
}

func TestUeAuthPostRequestProcedure_UdmTimeoutIsUpstreamError(t *testing.T) {
	initProducerTestContext(t)
	setUdmRequestTimeout(t, 50*time.Millisecond)
	originalResolveUdmURL := resolveUdmURL
	t.Cleanup(func() { resolveUdmURL = originalResolveUdmURL })

	// The UDM never answers. The server does not always see the client give up, so the handler is released
	// explicitly before Close, which waits for it.
	release := make(chan struct{})
	udm := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer udm.Close()
	defer close(release)
	resolveUdmURL = func(context.Context, string) string { return udm.URL }

	start := time.Now()
	response, _, problemDetails := UeAuthPostRequestProcedure(t.Context(), models.AuthenticationInfo{
		ServingNetworkName: testServingNetwork,
		SupiOrSuci:         "imsi-001010000000060",
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("request took %v, want it bounded by udmRequestTimeout", elapsed)
	}
	if response != nil || problemDetails == nil {
		t.Fatalf("expected problem details only, got response=%+v problem=%+v", response, problemDetails)
	}
	if problemDetails.GetStatus() != http.StatusGatewayTimeout || problemDetails.GetCause() != UPSTREAM_SERVER_ERROR {
		t.Fatalf("got status %d cause %q, want %d %q", problemDetails.GetStatus(), problemDetails.GetCause(),
			http.StatusGatewayTimeout, UPSTREAM_SERVER_ERROR)
	}
}

func TestSendAuthResultToUDM_CompletesAfterRequestCancelled(t *testing.T) {
	initProducerTestContext(t)
	setUdmRequestTimeout(t, 5*time.Second)

	called := false
	udm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte(`{"nfInstanceId":"ausf","success":true,"timeStamp":"2026-01-01T00:00:00Z",` +
			`"authType":"5G_AKA","servingNetworkName":"` + testServingNetwork + `"}`)); err != nil {
			t.Errorf("write UDM response: %v", err)
		}
	}))
	defer udm.Close()

	// The AMF's request is already gone; the UDM must still learn the result the AUSF recorded.
	requestCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := sendAuthResultToUDM(requestCtx, "imsi-001010000000061", models.AUTHTYPE__5_G_AKA, true,
		testServingNetwork, udm.URL); err != nil {
		t.Fatalf("sendAuthResultToUDM: %v", err)
	}
	if !called {
		t.Fatal("UDM was not called")
	}
}
