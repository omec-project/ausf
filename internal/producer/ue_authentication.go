// Copyright (c) 2026 Intel Corporation
// Copyright 2019 free5GC.org
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"

	ausf_context "github.com/omec-project/ausf/internal/context"
	"github.com/omec-project/ausf/internal/logger"
	stats "github.com/omec-project/ausf/internal/metrics"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/utils"
	"github.com/omec-project/util/httpwrapper"
	"github.com/omec-project/util/ueauth"
)

const (
	UPSTREAM_SERVER_ERROR                = "UPSTREAM_SERVER_ERROR"
	SERVING_NETWORK_NOT_AUTHORIZED_ERROR = "SERVING_NETWORK_NOT_AUTHORIZED"
	AV_GENERATION_PROBLEM_ERROR          = "AV_GENERATION_PROBLEM"
)

// Generates a random int between 0 and 255
func GenerateRandomNumber() (uint8, error) {
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

func HandleEapAuthConfirmRequest(ctx context.Context, request *httpwrapper.Request) *httpwrapper.Response {
	logger.EapAuthConfirmLog.Infoln("EapAuthConfirmRequest")

	updateEapSession := request.Body.(models.EapSession)
	eapSessionID := request.Params["authCtxId"]

	response, problemDetails := EapAuthConfirmRequestProcedure(ctx, updateEapSession, eapSessionID)

	if response != nil {
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	}
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	return httpwrapper.NewResponse(http.StatusForbidden, nil, utils.ProblemDetailsUnspecified())
}

func HandleAuth5gAkaConfirmRequest(ctx context.Context, request *httpwrapper.Request) *httpwrapper.Response {
	logger.Auth5gAkaConfirmLog.Infoln("Auth5gAkaConfirmRequest")
	updateConfirmationData := request.Body.(models.ConfirmationData)
	ConfirmationDataResponseID := request.Params["authCtxId"]

	response, problemDetails := Auth5gAkaConfirmRequestProcedure(ctx, updateConfirmationData, ConfirmationDataResponseID)
	if response != nil {
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	}
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	return httpwrapper.NewResponse(http.StatusForbidden, nil, utils.ProblemDetailsUnspecified())
}

func HandleUeAuthPostRequest(ctx context.Context, request *httpwrapper.Request) *httpwrapper.Response {
	logger.UeAuthPostLog.Infoln("HandleUeAuthPostRequest")
	updateAuthenticationInfo := request.Body.(models.AuthenticationInfo)

	response, locationURI, problemDetails := UeAuthPostRequestProcedure(ctx, updateAuthenticationInfo)
	respHeader := make(http.Header)
	respHeader.Set("Location", locationURI)

	if response != nil {
		stats.IncrementUeAuthStats(ausf_context.GetSelf().NfId, response.GetServingNetworkName(), string(response.GetAuthType()), "AUTHORIZED")
		return httpwrapper.NewResponse(http.StatusCreated, respHeader, response)
	}
	if problemDetails != nil {
		stats.IncrementUeAuthStats(ausf_context.GetSelf().NfId, updateAuthenticationInfo.GetServingNetworkName(), "", problemDetails.GetCause())
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	stats.IncrementUeAuthStats(ausf_context.GetSelf().NfId, updateAuthenticationInfo.GetServingNetworkName(), "", problemDetails.GetCause())
	return httpwrapper.NewResponse(http.StatusForbidden, nil, problemDetails)
}

func HandleDelete5gAkaAuthenticationResultRequest(ctx context.Context, request *httpwrapper.Request) *httpwrapper.Response {
	problemDetails := DeleteAuthenticationResultProcedure(ctx, request.Params["authCtxId"], models.AUTHTYPE__5_G_AKA)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

func HandleDeleteEapAuthenticationResultRequest(ctx context.Context, request *httpwrapper.Request) *httpwrapper.Response {
	problemDetails := DeleteAuthenticationResultProcedure(ctx, request.Params["authCtxId"], models.AUTHTYPE_EAP_AKA_PRIME)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

func HandleUeAuthenticationsDeregisterRequest(ctx context.Context, request *httpwrapper.Request) *httpwrapper.Response {
	deregistrationInfo := request.Body.(models.DeregistrationInfo)
	problemDetails := DeregisterAuthContextProcedure(ctx, deregistrationInfo)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

func deleteAuthContextLocally(authCtxID, supi string) {
	ausf_context.RemoveSuciSupiPairFromMap(authCtxID)
	if !ausf_context.HasSuciSupiPairForSupi(supi) {
		ausf_context.RemoveAusfUeContextFromPool(supi)
	}
}

func authTypeFromContext(ausfCurrentContext *ausf_context.AusfUeContext) models.AuthType {
	if ausfCurrentContext == nil {
		return models.AUTHTYPE__5_G_AKA
	}
	if ausfCurrentContext.XRES != "" || ausfCurrentContext.K_aut != "" {
		return models.AUTHTYPE_EAP_AKA_PRIME
	}
	return models.AUTHTYPE__5_G_AKA
}

func DeleteAuthenticationResultProcedure(ctx context.Context, authCtxID string, authType models.AuthType) *models.ProblemDetails {
	if !ausf_context.CheckIfSuciSupiPairExists(authCtxID) {
		return utils.ProblemDetailsUserNotFound()
	}

	currentSupi := ausf_context.GetSupiFromSuciSupiMap(authCtxID)
	if !ausf_context.CheckIfAusfUeContextExists(currentSupi) {
		return utils.ProblemDetailsUserNotFound()
	}

	ausfCurrentContext := ausf_context.GetAusfUeContext(currentSupi)
	if ausfCurrentContext == nil {
		return utils.ProblemDetailsUserNotFound()
	}
	if err := deleteAuthResultFromUDM(ctx, currentSupi, authCtxID, authType, ausfCurrentContext.ServingNetworkName,
		ausfCurrentContext.UdmUeauUrl); err != nil {
		return utils.ProblemDetailsWithCause("Upstream server error", http.StatusInternalServerError, "", UPSTREAM_SERVER_ERROR)
	}

	deleteAuthContextLocally(authCtxID, currentSupi)
	return nil
}

func DeregisterAuthContextProcedure(ctx context.Context, deregistrationInfo models.DeregistrationInfo) *models.ProblemDetails {
	supi := deregistrationInfo.GetSupi()
	authCtxIDs := ausf_context.ListSuciSupiPairsForSupi(supi)

	if len(authCtxIDs) == 0 {
		if ausf_context.CheckIfAusfUeContextExists(supi) {
			ausf_context.RemoveAusfUeContextFromPool(supi)
		}
		return nil
	}

	var ausfCurrentContext *ausf_context.AusfUeContext
	if ausf_context.CheckIfAusfUeContextExists(supi) {
		ausfCurrentContext = ausf_context.GetAusfUeContext(supi)
	}

	servingNetworkName := ""
	udmURL := resolveUdmURL(ctx, ausf_context.GetSelf().NrfUri)
	authType := authTypeFromContext(ausfCurrentContext)
	if ausfCurrentContext != nil {
		servingNetworkName = ausfCurrentContext.ServingNetworkName
		if ausfCurrentContext.UdmUeauUrl != "" {
			udmURL = ausfCurrentContext.UdmUeauUrl
		}
	}

	for _, authCtxID := range authCtxIDs {
		if err := deleteAuthResultFromUDM(ctx, supi, authCtxID, authType, servingNetworkName, udmURL); err != nil {
			return utils.ProblemDetailsWithCause("Upstream server error", http.StatusInternalServerError, "", UPSTREAM_SERVER_ERROR)
		}
	}

	for _, authCtxID := range authCtxIDs {
		ausf_context.RemoveSuciSupiPairFromMap(authCtxID)
	}
	ausf_context.RemoveAusfUeContextFromPool(supi)
	return nil
}

func UeAuthPostRequestProcedure(ctx context.Context, updateAuthenticationInfo models.AuthenticationInfo) (*models.UEAuthenticationCtx,
	string, *models.ProblemDetails,
) {
	responseBody := models.NewUEAuthenticationCtxWithDefaults()
	var authInfoReq models.AuthenticationInfoRequest

	supiOrSuci := updateAuthenticationInfo.GetSupiOrSuci()

	snName := updateAuthenticationInfo.GetServingNetworkName()
	if !ausf_context.IsServingNetworkAuthorized(snName) {
		problemDetails := utils.ProblemDetailsWithCause("Serving network not authorized", http.StatusForbidden, "", SERVING_NETWORK_NOT_AUTHORIZED_ERROR)
		logger.UeAuthPostLog.Infoln("403 forbidden: serving network NOT AUTHORIZED")
		return nil, "", problemDetails
	}
	logger.UeAuthPostLog.Infoln("serving network authorized")

	responseBody.SetServingNetworkName(snName)
	authInfoReq.SetServingNetworkName(snName)
	self := ausf_context.GetSelf()
	authInfoReq.SetAusfInstanceId(self.GetSelfID())

	if resynchronizationInfo, ok := updateAuthenticationInfo.GetResynchronizationInfoOk(); ok {
		logger.UeAuthPostLog.Warnln("Auts:", resynchronizationInfo.GetAuts())
		ausfCurrentSupi := ausf_context.GetSupiFromSuciSupiMap(supiOrSuci)
		logger.UeAuthPostLog.Warnln(ausfCurrentSupi)
		ausfCurrentContext := ausf_context.GetAusfUeContext(ausfCurrentSupi)
		if ausfCurrentContext == nil {
			logger.UeAuthPostLog.Warnln("resynchronization requested for unknown authentication context")
			return nil, "", utils.ProblemDetailsUserNotFound()
		}
		logger.UeAuthPostLog.Warnln(ausfCurrentContext.Rand)
		resynchronizationInfo.SetRand(ausfCurrentContext.Rand)
		logger.UeAuthPostLog.Warnln("Rand:", resynchronizationInfo.GetRand())
		authInfoReq.SetResynchronizationInfo(updateAuthenticationInfo.GetResynchronizationInfo())
	}

	udmUrl := resolveUdmURL(ctx, self.NrfUri)
	client := createClientToUdmUeau(udmUrl)
	authInfoResult, rsp, err := executeGenerateAuthData(ctx, client, supiOrSuci, authInfoReq)
	defer func() {
		if rsp == nil || rsp.Body == nil {
			return
		}
		if rspCloseErr := rsp.Body.Close(); rspCloseErr != nil {
			logger.UeAuthPostLog.Errorf("GenerateAuthDataApi response body cannot close: %+v", rspCloseErr)
		}
	}()
	if err != nil {
		logger.UeAuthPostLog.Infoln(err.Error())
		return nil, "", problemDetailsFromUdmAuthError(rsp, err)
	}
	if authInfoResult == nil {
		logger.UeAuthPostLog.Warnln("UDM returned an empty authentication info result")
		return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "", AV_GENERATION_PROBLEM_ERROR)
	}

	ueid := authInfoResult.GetSupi()
	ausfUeContext := ausf_context.NewAusfUeContext(ueid)
	ausfUeContext.ServingNetworkName = snName
	ausfUeContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_ONGOING
	ausfUeContext.UdmUeauUrl = udmUrl

	locationURI := self.Url + "/nausf-auth/v1/ue-authentications/" + supiOrSuci
	putLink := locationURI
	// _links member name per TS 29.509 clause 6.1.6.2.3
	linkName := ""
	authenticationVector, _ := authInfoResult.GetAuthenticationVectorOk()
	switch authInfoResult.GetAuthType() {
	case models.AUTHTYPE__5_G_AKA:
		logger.UeAuthPostLog.Infoln("use 5G AKA auth method")
		linkName = "5g-aka"
		putLink += "/5g-aka-confirmation"

		if authenticationVector == nil || authenticationVector.Av5GHeAka == nil {
			logger.UeAuthPostLog.Warnln("UDM returned no 5G HE AKA vector")
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "", AV_GENERATION_PROBLEM_ERROR)
		}

		// Derive HXRES* from XRES*
		concat := authenticationVector.Av5GHeAka.GetRand() + authenticationVector.Av5GHeAka.GetXresStar()
		hxresStarBytes, err := hex.DecodeString(concat)
		if err != nil {
			logger.Auth5gAkaConfirmLog.Warnf("decode error: %+v", err)
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "Failed to derive HXRES*", AV_GENERATION_PROBLEM_ERROR)
		}
		hxresStarAll := sha256.Sum256(hxresStarBytes)
		hxresStar := hex.EncodeToString(hxresStarAll[16:]) // last 128 bits
		logger.Auth5gAkaConfirmLog.Infof("XresStar = %s", authenticationVector.Av5GHeAka.GetXresStar())

		// Derive Kseaf from Kausf
		Kausf := authenticationVector.Av5GHeAka.GetKausf()
		ausfDecode, err := hex.DecodeString(Kausf)
		if err != nil {
			logger.Auth5gAkaConfirmLog.Warnf("AUSF decode failed: %+v", err)
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "Failed to decode Kausf", AV_GENERATION_PROBLEM_ERROR)
		}
		P0 := []byte(snName)
		Kseaf, err := ueauth.GetKDFValue(ausfDecode, ueauth.FC_FOR_KSEAF_DERIVATION, P0, ueauth.KDFLen(P0))
		if err != nil {
			logger.Auth5gAkaConfirmLog.Error(err)
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "Failed to derive Kseaf", AV_GENERATION_PROBLEM_ERROR)
		}
		ausfUeContext.XresStar = authenticationVector.Av5GHeAka.GetXresStar()
		ausfUeContext.Kausf = Kausf
		ausfUeContext.Kseaf = hex.EncodeToString(Kseaf)
		ausfUeContext.Rand = authenticationVector.Av5GHeAka.GetRand()

		av5gAka := models.NewAv5gAka(authenticationVector.Av5GHeAka.GetRand(), hxresStar, authenticationVector.Av5GHeAka.GetAutn())
		av5gAkaCtx := models.UEAuthenticationCtx5gAuthData{
			Av5gAka: av5gAka,
		}

		responseBody.SetVar5gAuthData(av5gAkaCtx)
	case models.AUTHTYPE_EAP_AKA_PRIME:
		logger.UeAuthPostLog.Infoln("use EAP-AKA' auth method")
		linkName = "eap-session"
		putLink += "/eap-session"

		if authenticationVector == nil || authenticationVector.AvEapAkaPrime == nil {
			logger.UeAuthPostLog.Warnln("UDM returned no EAP-AKA' vector")
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "", AV_GENERATION_PROBLEM_ERROR)
		}

		identity := eapAkaIdentityFromSupi(ueid)
		ikPrime := authenticationVector.AvEapAkaPrime.GetIkPrime()
		ckPrime := authenticationVector.AvEapAkaPrime.GetCkPrime()
		RAND := authenticationVector.AvEapAkaPrime.GetRand()
		AUTN := authenticationVector.AvEapAkaPrime.GetAutn()
		XRES := authenticationVector.AvEapAkaPrime.GetXres()
		ausfUeContext.XRES = XRES

		ausfUeContext.Rand = authenticationVector.AvEapAkaPrime.GetRand()

		K_encr, K_aut, K_re, MSK, EMSK, err := eapAkaPrimePrf(ikPrime, ckPrime, identity)
		if err != nil {
			logger.UeAuthPostLog.Warnf("EAP-AKA' key derivation failed: %+v", err)
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "Invalid IK'/CK' from UDM", AV_GENERATION_PROBLEM_ERROR)
		}
		_, _, _, _, _ = K_encr, K_aut, K_re, MSK, EMSK
		ausfUeContext.K_aut = K_aut
		// Kausf is the first 256 bits of the EMSK (TS 33.501 Annex F.1); EMSK holds raw bytes and Kausf is stored hex encoded
		Kausf := hex.EncodeToString([]byte(EMSK[0:32]))
		ausfUeContext.Kausf = Kausf
		ausfDecode, err := hex.DecodeString(Kausf)
		if err != nil {
			logger.Auth5gAkaConfirmLog.Warnf("AUSF decode failed: %+v", err)
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "Failed to decode Kausf", AV_GENERATION_PROBLEM_ERROR)
		}
		P0 := []byte(snName)
		Kseaf, err := ueauth.GetKDFValue(ausfDecode, ueauth.FC_FOR_KSEAF_DERIVATION, P0, ueauth.KDFLen(P0))
		if err != nil {
			logger.Auth5gAkaConfirmLog.Error(err)
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "Failed to derive Kseaf", AV_GENERATION_PROBLEM_ERROR)
		}
		ausfUeContext.Kseaf = hex.EncodeToString(Kseaf)

		var eapPkt EapPacket
		randIdentifier, err := GenerateRandomNumber()
		if err != nil {
			logger.Auth5gAkaConfirmLog.Warnf("generate random number failed: %+v", err)
		}
		eapPkt.Identifier = randIdentifier
		eapPkt.Code = EapCodeForRequest
		eapPkt.Type = EapTypeEapAkaPrime
		var atRand, atAutn, atKdf, atKdfInput, atMAC string
		if atRandTmp, err := EapEncodeAttribute("AT_RAND", RAND); err != nil {
			logger.Auth5gAkaConfirmLog.Warnf("EAP encode RAND failed: %+v", err)
		} else {
			atRand = atRandTmp
		}
		if atAutnTmp, err := EapEncodeAttribute("AT_AUTN", AUTN); err != nil {
			logger.Auth5gAkaConfirmLog.Warnf("EAP encode AUTN failed: %+v", err)
		} else {
			atAutn = atAutnTmp
		}
		if atKdfTmp, err := EapEncodeAttribute("AT_KDF", snName); err != nil {
			logger.Auth5gAkaConfirmLog.Warnf("EAP encode KDF failed: %+v", err)
		} else {
			atKdf = atKdfTmp
		}
		if atKdfInputTmp, err := EapEncodeAttribute("AT_KDF_INPUT", snName); err != nil {
			logger.Auth5gAkaConfirmLog.Warnf("EAP encode KDF failed: %+v", err)
		} else {
			atKdfInput = atKdfInputTmp
		}
		if atMACTmp, err := EapEncodeAttribute("AT_MAC", ""); err != nil {
			logger.Auth5gAkaConfirmLog.Warnf("EAP encode MAC failed: %+v", err)
		} else {
			atMAC = atMACTmp
		}

		// AKA-Challenge subtype followed by two reserved bytes precede the attributes (RFC 4187 section 8.1)
		eapAkaHeader := string([]byte{eapAkaSubtypeChallenge, 0, 0})
		dataArrayBeforeMAC := eapAkaHeader + atRand + atAutn + atMAC + atKdf + atKdfInput
		eapPkt.TypeData = []byte(dataArrayBeforeMAC)
		encodedPktBeforeMAC := eapPkt.Encode()

		MACvalue := CalculateAtMAC([]byte(K_aut), encodedPktBeforeMAC)
		atMacNum := fmt.Sprintf("%02x", ausf_context.AT_MAC_ATTRIBUTE)
		var atMACfirstRow []byte
		if atMACfirstRowTmp, err := hex.DecodeString(atMacNum + "05" + "0000"); err != nil {
			logger.Auth5gAkaConfirmLog.Warnf("MAC decode failed: %+v", err)
		} else {
			atMACfirstRow = atMACfirstRowTmp
		}
		wholeAtMAC := append(atMACfirstRow, MACvalue...)

		atMAC = string(wholeAtMAC)
		dataArrayAfterMAC := eapAkaHeader + atRand + atAutn + atMAC + atKdf + atKdfInput

		eapPkt.TypeData = []byte(dataArrayAfterMAC)
		encodedPktAfterMAC := eapPkt.Encode()
		uEAuthenticationCtx5gAuthData := models.StringAsUEAuthenticationCtx5gAuthData(new(base64.StdEncoding.EncodeToString(encodedPktAfterMAC)))
		responseBody.SetVar5gAuthData(uEAuthenticationCtx5gAuthData)
	default:
		logger.UeAuthPostLog.Warnf("unsupported auth type: %s", authInfoResult.GetAuthType())
		return nil, "", utils.ProblemDetailsWithCause("Upstream server error", http.StatusInternalServerError, fmt.Sprintf("unsupported auth type: %s", authInfoResult.GetAuthType()), UPSTREAM_SERVER_ERROR)
	}

	ausf_context.AddAusfUeContextToPool(ausfUeContext)
	logger.UeAuthPostLog.Infof("add SuciSupiPair (%s, %s) to map", supiOrSuci, ueid)
	ausf_context.AddSuciSupiPairToMap(supiOrSuci, ueid)

	putLinkPtr := models.NewLink()
	putLinkPtr.SetHref(putLink)
	linksValue := models.LinksValueSchema{
		Link: putLinkPtr,
	}
	links := make(map[string]models.LinksValueSchema)
	links[linkName] = linksValue
	responseBody.SetLinks(links)
	responseBody.SetAuthType(authInfoResult.GetAuthType())

	return responseBody, locationURI, nil
}

func Auth5gAkaConfirmRequestProcedure(ctx context.Context, updateConfirmationData models.ConfirmationData,
	ConfirmationDataResponseID string,
) (*models.ConfirmationDataResponse, *models.ProblemDetails) {
	responseBody := models.NewConfirmationDataResponse(models.AUTHRESULT_AUTHENTICATION_FAILURE)
	success := false
	responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_FAILURE)

	if !ausf_context.CheckIfSuciSupiPairExists(ConfirmationDataResponseID) {
		logger.Auth5gAkaConfirmLog.Infof("supiSuciPair does not exist, confirmation failed (queried by %s)",
			ConfirmationDataResponseID)
		return nil, utils.ProblemDetailsUserNotFound()
	}

	currentSupi := ausf_context.GetSupiFromSuciSupiMap(ConfirmationDataResponseID)
	if !ausf_context.CheckIfAusfUeContextExists(currentSupi) {
		logger.Auth5gAkaConfirmLog.Infof("SUPI does not exist, confirmation failed (queried by %s)", currentSupi)
		return nil, utils.ProblemDetailsUserNotFound()
	}

	ausfCurrentContext := ausf_context.GetAusfUeContext(currentSupi)
	if ausfCurrentContext == nil {
		logger.Auth5gAkaConfirmLog.Infof("SUPI context removed concurrently, confirmation failed (queried by %s)", currentSupi)
		return nil, utils.ProblemDetailsUserNotFound()
	}
	servingNetworkName := ausfCurrentContext.ServingNetworkName

	// Compare the received RES* with the stored XRES*
	logger.Auth5gAkaConfirmLog.Infof("res*: %s, Xres*: %s", updateConfirmationData.GetResStar(), ausfCurrentContext.XresStar)
	if subtle.ConstantTimeCompare([]byte(updateConfirmationData.GetResStar()), []byte(ausfCurrentContext.XresStar)) == 1 {
		ausfCurrentContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_SUCCESS
		responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_SUCCESS)
		success = true
		logger.Auth5gAkaConfirmLog.Infoln("5G AKA confirmation succeeded")
		responseBody.SetKseaf(ausfCurrentContext.Kseaf)
	} else {
		ausfCurrentContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_FAILURE
		responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_FAILURE)
		logConfirmFailureAndInformUDM(ctx, ConfirmationDataResponseID, models.AUTHTYPE__5_G_AKA, servingNetworkName,
			"5G AKA confirmation failed", ausfCurrentContext.UdmUeauUrl)
	}

	if sendErr := sendAuthResultToUDM(ctx, currentSupi, models.AUTHTYPE__5_G_AKA, success, servingNetworkName,
		ausfCurrentContext.UdmUeauUrl); sendErr != nil {
		logger.Auth5gAkaConfirmLog.Infoln(sendErr.Error())
		return nil, utils.ProblemDetailsWithCause("Upstream server error", http.StatusInternalServerError, "", UPSTREAM_SERVER_ERROR)
	}

	responseBody.SetSupi(currentSupi)
	return responseBody, nil
}

// return response, problemDetails
func EapAuthConfirmRequestProcedure(ctx context.Context, updateEapSession models.EapSession, eapSessionID string) (*models.EapSession,
	*models.ProblemDetails,
) {
	responseBody := models.NewEapSessionWithDefaults()

	if !ausf_context.CheckIfSuciSupiPairExists(eapSessionID) {
		logger.EapAuthConfirmLog.Infoln("supiSuciPair does not exist, confirmation failed")
		return nil, utils.ProblemDetailsUserNotFound()
	}

	currentSupi := ausf_context.GetSupiFromSuciSupiMap(eapSessionID)
	if !ausf_context.CheckIfAusfUeContextExists(currentSupi) {
		logger.EapAuthConfirmLog.Infoln("SUPI does not exist, confirmation failed")
		return nil, utils.ProblemDetailsUserNotFound()
	}

	ausfCurrentContext := ausf_context.GetAusfUeContext(currentSupi)
	if ausfCurrentContext == nil {
		logger.EapAuthConfirmLog.Infoln("SUPI context removed concurrently, confirmation failed")
		return nil, utils.ProblemDetailsUserNotFound()
	}
	servingNetworkName := ausfCurrentContext.ServingNetworkName
	var eapPayload []byte
	if eapPayloadTmp, err := base64.StdEncoding.DecodeString(updateEapSession.GetEapPayload()); err != nil {
		logger.EapAuthConfirmLog.Warnf("EAP payload decode failed: %+v", err)
	} else {
		eapPayload = eapPayloadTmp
	}

	eapContent, err := EapDecode(eapPayload)
	if err != nil {
		logger.EapAuthConfirmLog.Warnf("EAP packet parsing failed: %+v", err)
		return nil, utils.ProblemDetailsWithCause("EAP packet parse error", http.StatusBadRequest, "", "EAP_PACKET_PARSE_ERROR")
	}

	if eapContent.Code != EapCodeForResponse {
		logConfirmFailureAndInformUDM(ctx, eapSessionID, models.AUTHTYPE_EAP_AKA_PRIME, servingNetworkName,
			"eap packet code error", ausfCurrentContext.UdmUeauUrl)
		ausfCurrentContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_FAILURE
		responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_ONGOING)
		failEapAkaNoti := ConstructFailEapAkaNotification(eapContent.Identifier)
		responseBody.SetEapPayload(failEapAkaNoti)
		return responseBody, nil
	}
	switch ausfCurrentContext.AuthStatus {
	case models.AUTHRESULT_AUTHENTICATION_ONGOING:
		Kautn := ausfCurrentContext.K_aut
		XRES := ausfCurrentContext.XRES
		// the method header and attributes are only meaningful for an EAP-AKA' packet (RFC 5448 section 6.1)
		RES, decodeOK := []byte(nil), false
		if eapContent.Type == EapTypeEapAkaPrime {
			RES, decodeOK = decodeResMac(eapContent.TypeData, eapPayload, Kautn)
		} else {
			logger.EapAuthConfirmLog.Infof("unexpected EAP Type %d in confirmation", eapContent.Type)
		}
		if !decodeOK {
			ausfCurrentContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_FAILURE
			responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_ONGOING)
			logConfirmFailureAndInformUDM(ctx, eapSessionID, models.AUTHTYPE_EAP_AKA_PRIME, servingNetworkName,
				"eap packet decode error", ausfCurrentContext.UdmUeauUrl)
			failEapAkaNoti := ConstructFailEapAkaNotification(eapContent.Identifier)
			responseBody.SetEapPayload(failEapAkaNoti)
		} else if resMatchesXres(XRES, RES) { // decodeOK && XRES == RES, auth success
			logger.EapAuthConfirmLog.Infoln("correct RES value, EAP-AKA' auth succeed")
			responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_SUCCESS)
			// The anchor key and SUPI are released only together with EAP Success (TS 33.501 6.1.3.1).
			responseBody.SetKSeaf(ausfCurrentContext.Kseaf)
			responseBody.SetSupi(currentSupi)
			eapSuccPkt := ConstructEapNoTypePkt(EapCodeForSuccess, eapContent.Identifier)
			responseBody.SetEapPayload(eapSuccPkt)
			udmUrl := ausfCurrentContext.UdmUeauUrl
			if sendErr := sendAuthResultToUDM(ctx, eapSessionID, models.AUTHTYPE_EAP_AKA_PRIME, true, servingNetworkName,
				udmUrl); sendErr != nil {
				logger.EapAuthConfirmLog.Infoln(sendErr.Error())
				return nil, utils.ProblemDetailsWithCause("Upstream server error", http.StatusInternalServerError, "", UPSTREAM_SERVER_ERROR)
			}
			ausfCurrentContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_SUCCESS
		} else {
			ausfCurrentContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_FAILURE
			responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_ONGOING)
			logConfirmFailureAndInformUDM(ctx, eapSessionID, models.AUTHTYPE_EAP_AKA_PRIME, servingNetworkName,
				"Wrong RES value, EAP-AKA' auth failed", ausfCurrentContext.UdmUeauUrl)
			failEapAkaNoti := ConstructFailEapAkaNotification(eapContent.Identifier)
			responseBody.SetEapPayload(failEapAkaNoti)
		}

	case models.AUTHRESULT_AUTHENTICATION_FAILURE:
		eapFailPkt := ConstructEapNoTypePkt(EapCodeForFailure, eapPayload[1])
		responseBody.SetEapPayload(eapFailPkt)
		responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_FAILURE)
	}

	return responseBody, nil
}
