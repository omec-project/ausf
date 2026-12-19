// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package producer

import (
	"context"
	"net/http"
	"strings"

	"github.com/omec-project/ausf/internal/consumer"
	ausfContext "github.com/omec-project/ausf/internal/context"
	"github.com/omec-project/ausf/internal/logger"
	"github.com/omec-project/openapi/v2/models"
	nrfCache "github.com/omec-project/openapi/v2/nrfcache"
	"github.com/omec-project/openapi/v2/utils"
	"github.com/omec-project/util/httpwrapper"
)

var NRFCacheRemoveNfProfileFromNrfCache = nrfCache.RemoveNfProfileFromNrfCache

func HandleNfSubscriptionStatusNotify(ctx context.Context, request *httpwrapper.Request) *httpwrapper.Response {
	logger.ProducerLog.Debugln("handle NF Status Notify")

	notificationData := request.Body.(models.NotificationData)

	problemDetails := NfSubscriptionStatusNotifyProcedure(ctx, notificationData)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

func NfSubscriptionStatusNotifyProcedure(ctx context.Context, notificationData models.NotificationData) *models.ProblemDetails {
	logger.ProducerLog.Debugf("NfSubscriptionStatusNotify: %+v", notificationData)

	if notificationData.GetEvent() == "" || notificationData.GetNfInstanceUri() == "" {
		return utils.ProblemDetailsMandatoryIeMissing("Missing IE [Event]/[NfInstanceUri] in NotificationData")
	}
	nfInstanceURI := notificationData.GetNfInstanceUri()
	nfInstanceId := nfInstanceURI[strings.LastIndex(nfInstanceURI, "/")+1:]

	logger.ProducerLog.Infof("Received Subscription Status Notification from NRF: %v", notificationData.GetEvent())
	// If nrf caching is enabled, go ahead and delete the entry from the cache.
	// This will force the AUSF to do nf discovery and get the updated nf profile from the NRF.
	if notificationData.GetEvent() == models.NOTIFICATIONEVENTTYPE_NF_DEREGISTERED {
		if ausfContext.GetSelf().EnableNrfCaching {
			ok := NRFCacheRemoveNfProfileFromNrfCache(nfInstanceId)
			logger.ProducerLog.Debugf("nfinstance %v deleted from cache: %v", nfInstanceId, ok)
		}
		if nfProfile, ok := notificationData.GetNfProfileOk(); ok && nfProfile != nil && nfProfile.GetNfType() == models.NFTYPE_UDM {
			invalidateUdmCache()
		}
		if subscriptionId, ok := ausfContext.GetSelf().NfStatusSubscriptions.Load(nfInstanceId); ok {
			logger.ConsumerLog.Debugf("SubscriptionId of nfInstance %v is %v", nfInstanceId, subscriptionId.(string))
			removeCtx, cancel := context.WithTimeout(ctx, nrfRequestTimeout)
			problemDetails, err := consumer.SendRemoveSubscription(removeCtx, subscriptionId.(string))
			cancel()
			if problemDetails != nil {
				logger.ConsumerLog.Errorf("remove NF Subscription Failed Problem[%+v]", problemDetails)
			} else if err != nil {
				logger.ConsumerLog.Errorf("remove NF Subscription Error[%+v]", err)
			} else {
				logger.ConsumerLog.Infoln("remove NF Subscription successful")
				ausfContext.GetSelf().NfStatusSubscriptions.Delete(nfInstanceId)
			}
		} else {
			logger.ProducerLog.Infof("nfinstance %v not found in map", nfInstanceId)
		}
	}

	return nil
}
