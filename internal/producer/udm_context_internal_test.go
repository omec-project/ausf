// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omec-project/ausf/internal/consumer"
	ausf_context "github.com/omec-project/ausf/internal/context"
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

	tests := []struct {
		name        string
		sendHeaders bool // the UDM sends 200 and its headers, then stalls the body
	}{
		{name: "no response"},
		{name: "headers sent, body stalled", sendHeaders: true},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The server does not always see the client give up, so the handler is released explicitly before
			// Close, which waits for it.
			release := make(chan struct{})
			udm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.sendHeaders {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					if _, err := w.Write([]byte(`{"authType":`)); err != nil {
						t.Errorf("write UDM response: %v", err)
					}
					if err := http.NewResponseController(w).Flush(); err != nil {
						t.Errorf("flush UDM headers: %v", err)
					}
				}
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
				SupiOrSuci:         fmt.Sprintf("imsi-00101000000006%d", i),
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
		})
	}
}

func TestSendAuthResultToUDM_CompletesAfterRequestCancelled(t *testing.T) {
	initProducerTestContext(t)
	setUdmRequestTimeout(t, 5*time.Second)

	var called atomic.Bool // set on the server goroutine
	udm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called.Store(true)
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
	if !called.Load() {
		t.Fatal("UDM was not called")
	}
}

func TestGetUdmUrl_DiscoverySharesBoundedDeadline(t *testing.T) {
	initProducerTestContext(t)
	original := nrfRequestTimeout
	nrfRequestTimeout = 50 * time.Millisecond
	originalSearch := consumer.SendSearchNFInstances
	originalDirect := consumer.SendNfDiscoveryToNrf
	invalidateUdmCache()
	t.Cleanup(func() {
		nrfRequestTimeout = original
		consumer.SendSearchNFInstances = originalSearch
		consumer.SendNfDiscoveryToNrf = originalDirect
		invalidateUdmCache()
	})

	// A stalled NRF: both lookups block until their context ends.
	var deadlines []time.Time
	stalledNrf := func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Error("NRF discovery called without a deadline")
			return context.DeadlineExceeded
		}
		deadlines = append(deadlines, deadline)
		<-ctx.Done()
		return ctx.Err()
	}
	consumer.SendSearchNFInstances = func(ctx context.Context, _ string, _, _ models.NFType,
		_ consumer.SearchNFInstancesRequestConfigurer,
	) (*models.SearchResult, error) {
		return nil, stalledNrf(ctx)
	}
	consumer.SendNfDiscoveryToNrf = func(ctx context.Context, _ string, _, _ models.NFType,
		_ consumer.SearchNFInstancesRequestConfigurer,
	) (*models.SearchResult, error) {
		return nil, stalledNrf(ctx)
	}

	start := time.Now()
	got := GetUdmUrl(t.Context(), "https://nrf.example")
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("discovery took %v, want it bounded by nrfRequestTimeout", elapsed)
	}
	if got != "https://localhost:29503" {
		t.Fatalf("got UDM URL %q, want the default after failed discovery", got)
	}
	if len(deadlines) != 2 || !deadlines[0].Equal(deadlines[1]) {
		t.Fatalf("cache lookup and direct search must share one deadline, got %v", deadlines)
	}
}

func TestNfSubscriptionStatusNotifyProcedure_BoundsRemoveSubscription(t *testing.T) {
	initProducerTestContext(t)
	originalRemove := consumer.SendRemoveSubscription
	t.Cleanup(func() { consumer.SendRemoveSubscription = originalRemove })

	const nfInstanceID = "udm-instance-deadline"
	subscriptions := &ausf_context.GetSelf().NfStatusSubscriptions
	subscriptions.Store(nfInstanceID, "subscription-deadline")
	t.Cleanup(func() { subscriptions.Delete(nfInstanceID) })

	consumer.SendRemoveSubscription = func(ctx context.Context, subscriptionID string) (*models.ProblemDetails, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("RemoveSubscription called without a deadline")
		}
		if subscriptionID != "subscription-deadline" {
			t.Errorf("got subscription %q", subscriptionID)
		}
		return nil, nil
	}

	notification := models.NewNotificationData(models.NOTIFICATIONEVENTTYPE_NF_DEREGISTERED,
		"https://nrf.example/nnrf-nfm/v1/nf-instances/"+nfInstanceID)
	if problemDetails := NfSubscriptionStatusNotifyProcedure(t.Context(), *notification); problemDetails != nil {
		t.Fatalf("unexpected problem details: %+v", problemDetails)
	}
	if _, ok := subscriptions.Load(nfInstanceID); ok {
		t.Fatal("subscription not removed from the local map after a successful removal")
	}
}
