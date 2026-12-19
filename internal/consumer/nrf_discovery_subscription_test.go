// SPDX-FileCopyrightText: 2024 Canonical Ltd.
//
// SPDX-License-Identifier: Apache-2.0
//
/*
 * AUSF Unit Testcases
 *
 */
package consumer_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/omec-project/ausf/internal/consumer"
	ausfContext "github.com/omec-project/ausf/internal/context"
	"github.com/omec-project/ausf/internal/factory"
	"github.com/omec-project/ausf/internal/producer"
	"github.com/omec-project/openapi/v2/Nnrf_NFDiscovery"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/utils"
)

const (
	httpVersion         = "HTTP/1.0"
	udmURI2             = "https://20.20.13.1:8090"
	nfTypeUDM           = "UDM"
	httpStatus200OK     = "200 OK"
	nfEventDeregistered = "NF_DEREGISTERED"
	svcKey1             = "svc1"
	udmURLNode1         = "https://10.0.0.1:8090"
)

var (
	nfInstanceID   = "34343-4343-43-434-343"
	subscriptionID = "46326-232353-2323"
)

func setupTest() {
	if err := os.Setenv("POD_IP", "127.0.0.1"); err != nil {
		fmt.Printf("could not set env POD_IP: %+v", err)
	}
	if err := factory.InitConfigFactory("../factory/ausfcfg.yaml"); err != nil {
		fmt.Printf("could not InitConfigFactory: %+v", err)
	}
}

func newUdmInfoWithEmptyRoutingIndicators() *models.UdmInfo {
	udmInfo := models.NewUdmInfo()
	udmInfo.SetRoutingIndicators([]string{})
	return udmInfo
}

func TestGetUDMUri(t *testing.T) {
	t.Logf("test cases for Get UDM URI")
	callCountSearchNFInstances := 0
	callCountSendNfDiscovery := 0
	origNRFCacheSearchNFInstances := consumer.NRFCacheSearchNFInstances
	origSendNfDiscoveryToNrf := consumer.SendNfDiscoveryToNrf
	udmUri1 := "https://10.0.13.1:8090"
	udmUri2 := udmURI2
	udmInfo1 := models.NewUdmInfo()
	udmProfile1 := models.NewNFProfileDiscovery(nfInstanceID, models.NFTYPE_UDM, models.NFSTATUS_REGISTERED)
	udmProfile1.SetUdmInfo(*udmInfo1)
	udmProfile1.SetIpv4Addresses([]string{udmUri1})
	version1 := models.NewNFServiceVersion("versionUri", "1")
	ipEndPoint1 := models.NewIpEndPoint()
	ipEndPoint1.SetIpv4Address("10.0.13.1")
	ipEndPoint1.SetTransport(models.TRANSPORTPROTOCOL_TCP)
	ipEndPoint1.SetPort(8090)
	service1 := models.NewNFService("datarepository", models.SERVICENAME_NUDM_UEAU, []models.NFServiceVersion{*version1}, models.URISCHEME_HTTPS, models.NFSERVICESTATUS_REGISTERED)
	service1.SetApiPrefix(udmUri1)
	service1.SetIpEndPoints([]models.IpEndPoint{*ipEndPoint1})
	udmProfile1.SetNfServices([]models.NFService{*service1})
	nfInstances1 := []models.NFProfileDiscovery{
		*udmProfile1,
	}
	searchResult1 := models.NewSearchResult(7, nfInstances1)
	udmInfo2 := models.NewUdmInfo()
	udmProfile2 := models.NewNFProfileDiscovery("9999-4343-43-434-343", models.NFTYPE_UDM, models.NFSTATUS_REGISTERED)
	udmProfile2.SetUdmInfo(*udmInfo2)
	udmProfile2.SetIpv4Addresses([]string{udmUri2})
	version2 := models.NewNFServiceVersion("versionUri", "1")
	ipEndPoint2 := models.NewIpEndPoint()
	ipEndPoint2.SetIpv4Address("20.20.13.1")
	ipEndPoint2.SetTransport(models.TRANSPORTPROTOCOL_TCP)
	ipEndPoint2.SetPort(8090)
	service2 := models.NewNFService("datarepository", models.SERVICENAME_NUDM_UEAU, []models.NFServiceVersion{*version2}, models.URISCHEME_HTTPS, models.NFSERVICESTATUS_REGISTERED)
	service2.SetApiPrefix(udmUri2)
	service2.SetIpEndPoints([]models.IpEndPoint{*ipEndPoint2})
	udmProfile2.SetNfServices([]models.NFService{*service2})
	nfInstances2 := []models.NFProfileDiscovery{
		*udmProfile2,
	}
	searchResult2 := models.NewSearchResult(7, nfInstances2)
	defer func() {
		consumer.NRFCacheSearchNFInstances = origNRFCacheSearchNFInstances
		consumer.SendNfDiscoveryToNrf = origSendNfDiscoveryToNrf
	}()
	consumer.NRFCacheSearchNFInstances = func(ctx context.Context, nrfUri string, targetNfType, requestNfType models.NFType, param Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) (*models.SearchResult, error) {
		t.Logf("test SearchNFInstance called")
		callCountSearchNFInstances++
		return searchResult1, nil
	}
	consumer.SendNfDiscoveryToNrf = func(ctx context.Context, nrfUri string, targetNfType, requestNfType models.NFType, configure consumer.SearchNFInstancesRequestConfigurer) (*models.SearchResult, error) {
		t.Logf("test SendNfDiscoveryToNrf called")
		callCountSendNfDiscovery++
		return searchResult2, nil
	}

	parameters := []struct {
		testName                           string
		result                             string
		udmUri                             string
		inputEnableNrfCaching              bool
		expectedCallCountSearchNFInstances int
		expectedCallCountSendNfDiscovery   int
	}{
		{
			"NRF caching is enabled request is sent to discover UDM",
			"UDM URI is retrieved from NRF cache",
			"https://10.0.13.1:8090",
			true,
			1,
			0,
		},
		{
			"NRF caching is disabled request is sent to discover UDM",
			"UDM URI is retrieved from NRF trough the NF discovery process",
			udmURI2,
			false,
			0,
			1,
		},
	}
	for i := range parameters {
		t.Run(fmt.Sprintf("NRF caching is [%v]", parameters[i].inputEnableNrfCaching), func(t *testing.T) {
			ausfContext.GetSelf().UdmUeauUrl = ""
			ausfContext.GetSelf().EnableNrfCaching = parameters[i].inputEnableNrfCaching
			udm_uri := producer.GetUdmUrl(t.Context(), ausfContext.GetSelf().NrfUri)
			if callCountSearchNFInstances != parameters[i].expectedCallCountSearchNFInstances {
				t.Errorf("NF instance search count mismatch. got = %d, want = %d (NF instance is searched in the cache)",
					callCountSearchNFInstances, parameters[i].expectedCallCountSearchNFInstances)
			}
			if callCountSendNfDiscovery != parameters[i].expectedCallCountSendNfDiscovery {
				t.Errorf("NF discovery request count mismatch. got = %d, want = %d (NF discovery request is sent to NRF)",
					callCountSendNfDiscovery, parameters[i].expectedCallCountSendNfDiscovery)
			}
			if udm_uri != parameters[i].udmUri {
				t.Errorf("UDM URI mismatch. got = %q, want = %q (UDR Uri is set)",
					udm_uri, parameters[i].udmUri)
			}
			callCountSendNfDiscovery = 0
			callCountSearchNFInstances = 0
		})
	}
}

func TestGetUDMUri_SkipsInstancesWithoutUsableEndpoints(t *testing.T) {
	origSendSearchNFInstances := consumer.SendSearchNFInstances
	origSendNfDiscoveryToNrf := consumer.SendNfDiscoveryToNrf
	defer func() {
		consumer.SendSearchNFInstances = origSendSearchNFInstances
		consumer.SendNfDiscoveryToNrf = origSendNfDiscoveryToNrf
	}()

	consumer.SendSearchNFInstances = func(_ context.Context, nrfUri string, targetNfType, requestNfType models.NFType,
		configure consumer.SearchNFInstancesRequestConfigurer,
	) (*models.SearchResult, error) {
		invalidProfile := models.NFProfileDiscovery{
			NfInstanceId: "empty-service-instance",
			NfType:       models.NFTYPE_UDM,
			NfStatus:     models.NFSTATUS_REGISTERED,
			NfServices: []models.NFService{{
				ServiceName: models.SERVICENAME_NUDM_UEAU,
				Scheme:      models.URISCHEME_HTTPS,
			}},
		}
		validProfile := models.NFProfileDiscovery{
			NfInstanceId: "usable-instance",
			NfType:       models.NFTYPE_UDM,
			NfStatus:     models.NFSTATUS_REGISTERED,
			NfServices: []models.NFService{{
				ServiceName: models.SERVICENAME_NUDM_UEAU,
				Scheme:      models.URISCHEME_HTTPS,
				IpEndPoints: []models.IpEndPoint{{
					Ipv4Address: new("20.20.13.1"),
					Port:        new(int32(8090)),
				}},
			}},
		}
		return models.NewSearchResult(2, []models.NFProfileDiscovery{invalidProfile, validProfile}), nil
	}
	consumer.SendNfDiscoveryToNrf = func(ctx context.Context, nrfUri string, targetNfType, requestNfType models.NFType,
		configure consumer.SearchNFInstancesRequestConfigurer,
	) (*models.SearchResult, error) {
		t.Fatal("did not expect direct NRF discovery fallback")
		return nil, nil
	}

	ausfContext.GetSelf().UdmUeauUrl = ""
	if got := producer.GetUdmUrl(t.Context(), ausfContext.GetSelf().NrfUri); got != udmURI2 {
		t.Fatalf("unexpected UDM URL: got %q want %q", got, udmURI2)
	}
}

func newUdmService(name models.ServiceName, ipv4 string) models.NFService {
	svc := models.NFService{
		ServiceName: name,
		Scheme:      models.URISCHEME_HTTPS,
	}
	if ipv4 != "" {
		svc.SetIpEndPoints([]models.IpEndPoint{{
			Ipv4Address: new(ipv4),
			Port:        new(int32(8090)),
		}})
	}
	return svc
}

func TestGetUDMUri_NfServiceList(t *testing.T) {
	origNRFCacheSearchNFInstances := consumer.NRFCacheSearchNFInstances
	origSendNfDiscoveryToNrf := consumer.SendNfDiscoveryToNrf
	origEnableNrfCaching := ausfContext.GetSelf().EnableNrfCaching
	defer func() {
		consumer.NRFCacheSearchNFInstances = origNRFCacheSearchNFInstances
		consumer.SendNfDiscoveryToNrf = origSendNfDiscoveryToNrf
		ausfContext.GetSelf().EnableNrfCaching = origEnableNrfCaching
		ausfContext.GetSelf().UdmUeauUrl = ""
	}()

	const defaultURL = "https://localhost:29503"
	cases := []struct {
		name     string
		profiles []models.NFProfileDiscovery
		want     string
	}{
		{
			name: "map-only profile",
			profiles: []models.NFProfileDiscovery{{
				NfInstanceId: "map-only",
				NfType:       models.NFTYPE_UDM,
				NfStatus:     models.NFSTATUS_REGISTERED,
				NfServiceList: &map[string]models.NFService{
					svcKey1: newUdmService(models.SERVICENAME_NUDM_UEAU, "10.0.0.1"),
				},
			}},
			want: udmURLNode1,
		},
		{
			name: "legacy nfServices take precedence over nfServiceList",
			profiles: []models.NFProfileDiscovery{{
				NfInstanceId: "mixed",
				NfType:       models.NFTYPE_UDM,
				NfStatus:     models.NFSTATUS_REGISTERED,
				NfServices:   []models.NFService{newUdmService(models.SERVICENAME_NUDM_UEAU, "10.0.0.2")},
				NfServiceList: &map[string]models.NFService{
					svcKey1: newUdmService(models.SERVICENAME_NUDM_UEAU, "10.0.0.1"),
				},
			}},
			want: "https://10.0.0.2:8090",
		},
		{
			name: "nfServiceList used when legacy entry has no usable endpoint",
			profiles: []models.NFProfileDiscovery{{
				NfInstanceId: "mixed-fallthrough",
				NfType:       models.NFTYPE_UDM,
				NfStatus:     models.NFSTATUS_REGISTERED,
				NfServices:   []models.NFService{newUdmService(models.SERVICENAME_NUDM_UEAU, "")},
				NfServiceList: &map[string]models.NFService{
					svcKey1: newUdmService(models.SERVICENAME_NUDM_UEAU, "10.0.0.1"),
				},
			}},
			want: udmURLNode1,
		},
		{
			name: "non-UEAU services in nfServiceList are ignored",
			profiles: []models.NFProfileDiscovery{{
				NfInstanceId: "filtered",
				NfType:       models.NFTYPE_UDM,
				NfStatus:     models.NFSTATUS_REGISTERED,
				NfServiceList: &map[string]models.NFService{
					"a": newUdmService(models.SERVICENAME_NUDM_SDM, "10.0.0.9"),
					"b": newUdmService(models.SERVICENAME_NUDM_UEAU, "10.0.0.2"),
				},
			}},
			want: "https://10.0.0.2:8090",
		},
		{
			name: "only non-UEAU services falls back to default URL",
			profiles: []models.NFProfileDiscovery{{
				NfInstanceId: "no-ueau",
				NfType:       models.NFTYPE_UDM,
				NfStatus:     models.NFSTATUS_REGISTERED,
				NfServiceList: &map[string]models.NFService{
					"a": newUdmService(models.SERVICENAME_NUDM_SDM, "10.0.0.9"),
				},
			}},
			want: defaultURL,
		},
		{
			name: "multiple nfServiceList entries are selected in key order",
			profiles: []models.NFProfileDiscovery{{
				NfInstanceId: "multi",
				NfType:       models.NFTYPE_UDM,
				NfStatus:     models.NFSTATUS_REGISTERED,
				NfServiceList: &map[string]models.NFService{
					"c": newUdmService(models.SERVICENAME_NUDM_UEAU, "10.0.0.3"),
					"a": newUdmService(models.SERVICENAME_NUDM_UEAU, "10.0.0.1"),
					"b": newUdmService(models.SERVICENAME_NUDM_UEAU, "10.0.0.2"),
				},
			}},
			want: udmURLNode1,
		},
	}

	paths := []struct {
		name          string
		cachingEnable bool
	}{
		{"cached discovery", true},
		{"direct discovery", false},
	}

	for _, tc := range cases {
		for _, path := range paths {
			t.Run(tc.name+"/"+path.name, func(t *testing.T) {
				result := models.NewSearchResult(int32(len(tc.profiles)), tc.profiles)
				cacheCalls, directCalls := 0, 0
				consumer.NRFCacheSearchNFInstances = func(ctx context.Context, nrfUri string, targetNfType, requestNfType models.NFType, param Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) (*models.SearchResult, error) {
					cacheCalls++
					return result, nil
				}
				consumer.SendNfDiscoveryToNrf = func(ctx context.Context, nrfUri string, targetNfType, requestNfType models.NFType, configure consumer.SearchNFInstancesRequestConfigurer) (*models.SearchResult, error) {
					directCalls++
					return result, nil
				}
				ausfContext.GetSelf().EnableNrfCaching = path.cachingEnable

				// Repeat to catch nondeterministic map iteration.
				for i := range 20 {
					ausfContext.GetSelf().UdmUeauUrl = ""
					if got := producer.GetUdmUrl(t.Context(), ausfContext.GetSelf().NrfUri); got != tc.want {
						t.Fatalf("iteration %d: UDM URL = %q, want %q", i, got, tc.want)
					}
				}
				if path.cachingEnable && (cacheCalls == 0 || directCalls != 0) {
					t.Errorf("expected cached path only: cache calls = %d, direct calls = %d", cacheCalls, directCalls)
				}
				if !path.cachingEnable && (directCalls == 0 || cacheCalls != 0) {
					t.Errorf("expected direct path only: cache calls = %d, direct calls = %d", cacheCalls, directCalls)
				}
			})
		}
	}
}

func TestCreateSubscriptionSuccess(t *testing.T) {
	t.Logf("test cases for CreateSubscription")
	udmInfo := newUdmInfoWithEmptyRoutingIndicators()
	udmProfile := models.NFProfileDiscovery{
		UdmInfo:      udmInfo,
		NfInstanceId: nfInstanceID,
		NfType:       nfTypeUDM,
		NfStatus:     "REGISTERED",
	}
	nfInstances := []models.NFProfileDiscovery{
		udmProfile,
	}
	searchResult := models.NewSearchResult(7, nfInstances)
	stringReader := strings.NewReader("successful!")
	stringReadCloser := io.NopCloser(stringReader)
	httpResponse := http.Response{
		Status:     httpStatus200OK,
		StatusCode: 200,
		Proto:      httpVersion,
		ProtoMajor: 1,
		ProtoMinor: 0,
		Body:       stringReadCloser,
	}
	callCountSendCreateSubscription := 0
	origStoreApiSearchNFInstances := consumer.StoreApiSearchNFInstances
	origCreateSubscription := consumer.CreateSubscription
	defer func() {
		consumer.StoreApiSearchNFInstances = origStoreApiSearchNFInstances
		consumer.CreateSubscription = origCreateSubscription
	}()
	consumer.StoreApiSearchNFInstances = func(*Nnrf_NFDiscovery.NFInstancesStoreAPIService, Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) (*models.SearchResult, *http.Response, error) {
		t.Logf("test SearchNFInstances called")
		return searchResult, &httpResponse, nil
	}
	consumer.CreateSubscription = func(_ context.Context, nrfUri string, nrfSubscriptionData models.SubscriptionData) (nrfSubData *models.SubscriptionData, problemDetails *models.ProblemDetails, err error) {
		t.Logf("test SendCreateSubscription called")
		callCountSendCreateSubscription++
		subscriptionData := models.NewSubscriptionData("https://:0/nausf-callback/v1/nf-status-notify")
		subscriptionData.SetReqNfType("AUSF")
		subscriptionData.SetSubscriptionId(subscriptionID)
		return subscriptionData, nil, nil
	}
	// NRF caching is disabled
	ausfContext.GetSelf().EnableNrfCaching = false
	configureSearchUDMRequest := func(request Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) Nnrf_NFDiscovery.ApiSearchNFInstancesRequest {
		return request.ServiceNames([]models.ServiceName{models.SERVICENAME_NUDM_UEAU})
	}
	parameters := []struct {
		expectedError                           error
		testName                                string
		result                                  string
		nfInstanceId                            string
		subscriptionId                          string
		expectedCallCountSendCreateSubscription int
	}{
		{
			nil,
			"NF instances are found in Store Api subscription is not created for NFInstanceID yet",
			"Subscription is created",
			nfInstanceID,
			subscriptionID,
			1,
		},
		{
			nil,
			"NF instances are found in Store Api subscription is already created for NFInstanceID",
			"Subscription is not created again",
			nfInstanceID,
			subscriptionID,
			0,
		},
	}
	for i := range parameters {
		t.Run(fmt.Sprintf("CreateSubscription testname %v result %v", parameters[i].testName, parameters[i].result), func(t *testing.T) {
			_, err := consumer.SendNfDiscoveryToNrf(t.Context(), "testNRFUri", nfTypeUDM, "AUSF", configureSearchUDMRequest)
			val, _ := ausfContext.GetSelf().NfStatusSubscriptions.Load(parameters[i].nfInstanceId)
			if val != parameters[i].subscriptionId {
				t.Errorf("Subscription ID mismatch. got = %v, want = %v (Correct Subscription ID is not stored in the AUSF context)",
					val, parameters[i].subscriptionId)
			}
			if err != parameters[i].expectedError {
				t.Errorf("SendNfDiscoveryToNrf error mismatch. got = %v, want = %v (SendNfDiscoveryToNrf is failed)",
					err, parameters[i].expectedError)
			}
			if callCountSendCreateSubscription != parameters[i].expectedCallCountSendCreateSubscription {
				t.Errorf("Subscription creation count mismatch. got = %d, want = %d (Subscription is not created for NF instance)",
					callCountSendCreateSubscription, parameters[i].expectedCallCountSendCreateSubscription)
			}
			callCountSendCreateSubscription = 0
		})
	}
}

func TestSendNfDiscoveryToNrf_WhenSearchResultIsNil_ReturnsError(t *testing.T) {
	origStoreApiSearchNFInstances := consumer.StoreApiSearchNFInstances
	defer func() {
		consumer.StoreApiSearchNFInstances = origStoreApiSearchNFInstances
	}()

	consumer.StoreApiSearchNFInstances = func(*Nnrf_NFDiscovery.NFInstancesStoreAPIService, Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) (*models.SearchResult, *http.Response, error) {
		return nil, &http.Response{
			Status:     httpStatus200OK,
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("{}")),
		}, nil
	}

	result, err := consumer.SendNfDiscoveryToNrf(t.Context(), "testNRFUri", models.NFTYPE_UDM, models.NFTYPE_AUSF, nil)
	if result != nil {
		t.Fatalf("expected nil result, got %+v", result)
	}
	if err == nil || !strings.Contains(err.Error(), "nil result") {
		t.Fatalf("expected nil result error, got %v", err)
	}
}

func TestCreateSubscriptionFail(t *testing.T) {
	t.Logf("test cases for CreateSubscription")
	udmInfo := newUdmInfoWithEmptyRoutingIndicators()

	udmProfile := models.NFProfileDiscovery{
		UdmInfo:      udmInfo,
		NfInstanceId: "84343-4343-43-434-343",
		NfType:       nfTypeUDM,
		NfStatus:     "REGISTERED",
	}
	nfInstances := []models.NFProfileDiscovery{
		udmProfile,
	}
	searchResultPtr := models.NewSearchResult(7, nfInstances)
	searchResult := *searchResultPtr
	emptySearchResult := models.SearchResult{}
	nrfSubscriptionDataPtr := models.NewSubscriptionData("https://:0/nausf-callback/v1/nf-status-notify")
	nrfSubscriptionDataPtr.SetReqNfType("AUSF")
	nrfSubscriptionDataPtr.SetSubscriptionId("")
	nrfSubscriptionData := *nrfSubscriptionDataPtr
	emptyNrfSubscriptionData := models.SubscriptionData{}
	stringReader := strings.NewReader("successful!")
	stringReadCloser := io.NopCloser(stringReader)
	httpResponseTemporaryDirect := http.Response{
		Status:     "307 Temporary Direct",
		StatusCode: 307,
		Proto:      httpVersion,
		ProtoMajor: 1,
		ProtoMinor: 0,
		Body:       stringReadCloser,
	}
	httpResponseSuccess := http.Response{
		Status:     httpStatus200OK,
		StatusCode: 200,
		Proto:      httpVersion,
		ProtoMajor: 1,
		ProtoMinor: 0,
		Body:       stringReadCloser,
	}
	serverErrorProblem := *utils.ProblemDetailsSystemFailure("")
	callCountSendCreateSubscription := 0
	origStoreApiSearchNFInstances := consumer.StoreApiSearchNFInstances
	origCreateSubscription := consumer.CreateSubscription
	defer func() {
		consumer.StoreApiSearchNFInstances = origStoreApiSearchNFInstances
		consumer.CreateSubscription = origCreateSubscription
	}()
	// NRF caching is disabled
	ausfContext.GetSelf().EnableNrfCaching = false
	configureSearchUDMRequest := func(request Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) Nnrf_NFDiscovery.ApiSearchNFInstancesRequest {
		return request.ServiceNames([]models.ServiceName{models.SERVICENAME_NUDM_UEAU})
	}
	parameters := []struct {
		httpResponse                            http.Response
		expectedSubscriptionId                  any
		subscriptionError                       error
		expectedError                           error
		subscriptionProblem                     *models.ProblemDetails
		nrfSubscriptionData                     models.SubscriptionData
		searchResult                            models.SearchResult
		testName                                string
		result                                  string
		expectedCallCountSendCreateSubscription int
	}{
		{
			httpResponseTemporaryDirect,
			nil,
			nil,
			errors.New("temporary redirect for non NRF consumer"),
			nil,
			emptyNrfSubscriptionData,
			emptySearchResult,
			"Store Api returns HTTP code 307",
			"Subscription is not created",
			0,
		},
		{
			httpResponseSuccess,
			nil,
			nil,
			nil,
			&serverErrorProblem,
			emptyNrfSubscriptionData,
			searchResult,
			"NF instances are found in Store Api subscription but create subscription reports problem",
			"Subscription request is sent but problem is reported",
			1,
		},
		{
			httpResponseSuccess,
			nil,
			errors.New("SendCreateSubscription request failed"),
			errors.New("SendCreateSubscription request failed"),
			nil,
			emptyNrfSubscriptionData,
			searchResult,
			"NF instances are found in Store Api subscription but create subscription reports error",
			"Subscription request is sent but error is reported",
			1,
		},
		{
			httpResponseSuccess,
			"",
			nil,
			nil,
			nil,
			nrfSubscriptionData,
			searchResult,
			"NF instances are found in Store Api subscription subscription is created but nrfSubData does not have Subscription ID",
			"SubscriptionId is not stored in NfStatusSubscriptions",
			1,
		},
	}
	for i := range parameters {
		t.Run(fmt.Sprintf("CreateSubscription testname %v result %v", parameters[i].testName, parameters[i].result), func(t *testing.T) {
			consumer.StoreApiSearchNFInstances = func(*Nnrf_NFDiscovery.NFInstancesStoreAPIService, Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) (*models.SearchResult, *http.Response, error) {
				t.Logf("test SearchNFInstances called")
				return &parameters[i].searchResult, &parameters[i].httpResponse, nil
			}

			consumer.CreateSubscription = func(_ context.Context, nrfUri string, nrfSubscriptionData models.SubscriptionData) (nrfSubData *models.SubscriptionData, problemDetails *models.ProblemDetails, err error) {
				t.Logf("test SendCreateSubscription called")
				callCountSendCreateSubscription++
				return &parameters[i].nrfSubscriptionData, parameters[i].subscriptionProblem, parameters[i].subscriptionError
			}
			_, err := consumer.SendNfDiscoveryToNrf(t.Context(), "testNRFUri", nfTypeUDM, "AUSF", configureSearchUDMRequest)
			val, _ := ausfContext.GetSelf().NfStatusSubscriptions.Load(udmProfile.GetNfInstanceId())
			if val != parameters[i].expectedSubscriptionId {
				t.Errorf("Subscription ID mismatch. got = %v, want = %v (Correct Subscription ID is not stored in the AUSF context)",
					val, parameters[i].expectedSubscriptionId)
			}
			if (err != nil || parameters[i].expectedError != nil) &&
				(err == nil || parameters[i].expectedError == nil || err.Error() != parameters[i].expectedError.Error()) {
				t.Errorf("SendNfDiscoveryToNrf error mismatch. got = %v, want = %v (SendNfDiscoveryToNrf is failed)",
					err, parameters[i].expectedError)
			}
			if callCountSendCreateSubscription != parameters[i].expectedCallCountSendCreateSubscription {
				t.Errorf("Subscription creation count mismatch. got = %d, want = %d (Subscription is not created for NF instance)",
					callCountSendCreateSubscription, parameters[i].expectedCallCountSendCreateSubscription)
			}
			callCountSendCreateSubscription = 0
			ausfContext.GetSelf().NfStatusSubscriptions.Delete(udmProfile.GetNfInstanceId())
		})
	}
}

func TestNfSubscriptionStatusNotify(t *testing.T) {
	t.Logf("test cases for NfSubscriptionStatusNotify")
	callCountSendRemoveSubscription := 0
	callCountNRFCacheRemoveNfProfileFromNrfCache := 0
	origSendRemoveSubscription := consumer.SendRemoveSubscription
	origNRFCacheRemoveNfProfileFromNrfCache := producer.NRFCacheRemoveNfProfileFromNrfCache
	defer func() {
		consumer.SendRemoveSubscription = origSendRemoveSubscription
		producer.NRFCacheRemoveNfProfileFromNrfCache = origNRFCacheRemoveNfProfileFromNrfCache
	}()
	consumer.SendRemoveSubscription = func(_ context.Context, subscriptionId string) (problemDetails *models.ProblemDetails, err error) {
		t.Logf("test SendRemoveSubscription called")
		callCountSendRemoveSubscription++
		return nil, nil
	}
	producer.NRFCacheRemoveNfProfileFromNrfCache = func(nfInstanceId string) bool {
		t.Logf("test NRFCacheRemoveNfProfileFromNrfCache called")
		callCountNRFCacheRemoveNfProfileFromNrfCache++
		return true
	}
	udmInfo := newUdmInfoWithEmptyRoutingIndicators()

	udmProfile := models.NotificationDataAllOfNfProfile{
		UdmInfo:      udmInfo,
		NfInstanceId: nfInstanceID,
		NfType:       nfTypeUDM,
		NfStatus:     "DEREGISTERED",
	}
	badRequestProblem := *utils.ProblemDetailsMandatoryIeMissing("Missing IE [Event]/[NfInstanceUri] in NotificationData")
	parameters := []struct {
		expectedProblem                                      *models.ProblemDetails
		testName                                             string
		result                                               string
		nfInstanceId                                         string
		nfInstanceIdForSubscription                          string
		subscriptionID                                       string
		notificationEventType                                string
		expectedCallCountSendRemoveSubscription              int
		expectedCallCountNRFCacheRemoveNfProfileFromNrfCache int
		enableNrfCaching                                     bool
		wantUdmUrlCleared                                    bool
	}{
		{
			nil,
			"Notification event type DEREGISTERED NRF caching is enabled",
			"NF profile removed from cache and subscription is removed",
			nfInstanceID,
			nfInstanceID,
			subscriptionID,
			nfEventDeregistered,
			1,
			1,
			true,
			true,
		},
		{
			nil,
			"Notification event type DEREGISTERED NRF caching is enabled Subscription is not found",
			"NF profile removed from cache and subscription is not removed",
			nfInstanceID,
			"",
			"",
			nfEventDeregistered,
			0,
			1,
			true,
			true,
		},
		{
			nil,
			"Notification event type DEREGISTERED NRF caching is disabled",
			"NF profile is not removed from cache and subscription is removed",
			nfInstanceID,
			nfInstanceID,
			subscriptionID,
			nfEventDeregistered,
			1,
			0,
			false,
			true,
		},
		{
			nil,
			"Notification event type REGISTERED NRF caching is enabled",
			"NF profile is not removed from cache and subscription is not removed",
			nfInstanceID,
			nfInstanceID,
			subscriptionID,
			"NF_REGISTERED",
			0,
			0,
			true,
			false,
		},
		{
			nil,
			"Notification event type DEREGISTERED NRF caching is enabled NfInstanceUri in notificationData is different",
			"NF profile removed from cache and subscription is not removed",
			nfInstanceID,
			nfInstanceID,
			subscriptionID,
			nfEventDeregistered,
			1,
			1,
			true,
			true,
		},
		{
			&badRequestProblem,
			"Notification event type DEREGISTERED NRF caching is enabled NfInstanceUri in notificationData is empty",
			"Return StatusBadRequest with cause MANDATORY_IE_MISSING",
			"",
			"",
			subscriptionID,
			nfEventDeregistered,
			0,
			0,
			true,
			false,
		},
		{
			&badRequestProblem,
			"Notification event type empty NRF caching is enabled",
			"Return StatusBadRequest with cause MANDATORY_IE_MISSING",
			nfInstanceID,
			nfInstanceID,
			subscriptionID,
			"",
			0,
			0,
			true,
			false,
		},
	}
	const cachedUdmUrl = "https://10.0.13.1:8090"
	for i := range parameters {
		t.Run(fmt.Sprintf("NfSubscriptionStatusNotify testname %v result %v", parameters[i].testName, parameters[i].result), func(t *testing.T) {
			ausfContext.GetSelf().UdmUeauUrl = cachedUdmUrl
			ausfContext.GetSelf().EnableNrfCaching = parameters[i].enableNrfCaching
			ausfContext.GetSelf().NfStatusSubscriptions.Store(parameters[i].nfInstanceIdForSubscription, parameters[i].subscriptionID)
			notificationData := models.NotificationData{
				Event:          models.NotificationEventType(parameters[i].notificationEventType),
				NfInstanceUri:  parameters[i].nfInstanceId,
				NfProfile:      &udmProfile,
				ProfileChanges: []models.ChangeItem{},
			}
			err := producer.NfSubscriptionStatusNotifyProcedure(t.Context(), notificationData)
			if !reflect.DeepEqual(err, parameters[i].expectedProblem) {
				t.Errorf("NfSubscriptionStatusNotifyProcedure error mismatch. got = %+v, want = %+v (NfSubscriptionStatusNotifyProcedure is failed)",
					err, parameters[i].expectedProblem)
			}
			if callCountSendRemoveSubscription != parameters[i].expectedCallCountSendRemoveSubscription {
				t.Errorf("Subscription removal count mismatch. got = %d, want = %d (Subscription is not removed)",
					callCountSendRemoveSubscription, parameters[i].expectedCallCountSendRemoveSubscription)
			}
			if callCountNRFCacheRemoveNfProfileFromNrfCache != parameters[i].expectedCallCountNRFCacheRemoveNfProfileFromNrfCache {
				t.Errorf("NF Profile cache removal count mismatch. got = %d, want = %d (NF Profile is not removed from NRF cache)",
					callCountNRFCacheRemoveNfProfileFromNrfCache, parameters[i].expectedCallCountNRFCacheRemoveNfProfileFromNrfCache)
			}
			gotUrl := ausfContext.GetSelf().UdmUeauUrl
			if parameters[i].wantUdmUrlCleared && gotUrl != "" {
				t.Errorf("UdmUeauUrl not cleared on UDM deregistration: got %q", gotUrl)
			}
			if !parameters[i].wantUdmUrlCleared && gotUrl != cachedUdmUrl {
				t.Errorf("UdmUeauUrl should not have been cleared: got %q, want %q", gotUrl, cachedUdmUrl)
			}
			callCountSendRemoveSubscription = 0
			callCountNRFCacheRemoveNfProfileFromNrfCache = 0
			ausfContext.GetSelf().UdmUeauUrl = ""
			ausfContext.GetSelf().NfStatusSubscriptions.Delete(parameters[i].nfInstanceIdForSubscription)
		})
	}
}

func TestMain(m *testing.M) {
	setupTest()
	exitVal := m.Run()
	os.Exit(exitVal)
}
