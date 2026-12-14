/*
 * Copyright (c) 2025-2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "hks_ukey_system_adapter.h"
#include "hks_log.h"
#include "hks_template.h"
#include "os_account_manager.h"
#include "accesstoken_kit.h"
#include <cinttypes>

namespace OHOS::Security::Huks {

int32_t HksGetFrontUserId(int32_t &outId)
{
    std::vector<int> ids{};
    int ret = OHOS::AccountSA::OsAccountManager::QueryActiveOsAccountIds(ids);
    HKS_IF_TRUE_LOGE_RETURN(ret != OHOS::ERR_OK || ids.empty(), HKS_FAILURE,
        "QueryActiveOsAccountIds Failed!! ret = %" LOG_PUBLIC "d", ret)
    HKS_LOG_I("QueryActiveOsAccountIds success: FrontUserId= %" LOG_PUBLIC "d", ids[0]);
    outId = ids[0];
    return HKS_SUCCESS;
}

bool HksIsCallerSystemApp(const HksProcessInfo *processInfo)
{
    HKS_IF_NULL_LOGE_RETURN(processInfo, false, "HksIsCallerSystemApp: processInfo null")
    if (processInfo->accessTokenId == 0) {
        HKS_LOG_E("HksIsCallerSystemApp: caller accessTokenId is zero");
        return false;
    }

    auto accessTokenID = static_cast<OHOS::Security::AccessToken::AccessTokenID>(processInfo->accessTokenId);
    auto tokenType = OHOS::Security::AccessToken::AccessTokenKit::GetTokenTypeFlag(accessTokenID);
    HKS_IF_TRUE_LOGE_RETURN(tokenType == OHOS::Security::AccessToken::ATokenTypeEnum::TOKEN_INVALID, false,
        "HksIsCallerSystemApp: get token type failed, accessTokenId=%" LOG_PUBLIC PRIu64, processInfo->accessTokenId);

    HKS_IF_TRUE_LOGI_RETURN(tokenType == OHOS::Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE, true,
        "HksIsCallerSystemApp: caller is system SA, accessTokenId=%" LOG_PUBLIC PRIu64, processInfo->accessTokenId);

    if (tokenType == OHOS::Security::AccessToken::ATokenTypeEnum::TOKEN_HAP) {
        constexpr unsigned int systemAppFlag = 0x0001;
        OHOS::Security::AccessToken::HapTokenInfo hapInfo;
        int ret = OHOS::Security::AccessToken::AccessTokenKit::GetHapTokenInfo(accessTokenID, hapInfo);
        HKS_IF_TRUE_LOGE_RETURN(ret != OHOS::ERR_OK || (hapInfo.tokenAttr & systemAppFlag) == 0, false,
            "HksIsCallerSystemApp: not system hap, ret=%" LOG_PUBLIC "d accessTokenId=%" LOG_PUBLIC PRIu64,
            ret, processInfo->accessTokenId)
        return true;
    }

    HKS_LOG_E("HksIsCallerSystemApp: unknown token type, accessTokenId=%" LOG_PUBLIC PRIu64,
        processInfo->accessTokenId);
    return false;
}

int32_t VerifyCallerAndAdjustUidParam(const HksProcessInfo &processInfo, const CppParamSet &paramSet,
    CppParamSet &newParamSet)
{
    auto uidParam = paramSet.GetParam<HKS_EXT_CRYPTO_TAG_UID>();
    if (uidParam.first != HKS_SUCCESS) {
        // No UID tag: caller operates on its own uid. Inject processInfo.uidInt so the
        // downstream Provider receives a uid.
        std::vector<HksParam> params = {
            { .tag = HKS_EXT_CRYPTO_TAG_UID, .int32Param = static_cast<int32_t>(processInfo.uidInt)}
        };
        newParamSet = CppParamSet(paramSet, params);
        HKS_IF_NULL_LOGE_RETURN(newParamSet.GetParamSet(), HKS_ERROR_NULL_POINTER, "new paramset fail.")
        return HKS_SUCCESS;
    }
    // UID tag present: caller wants to operate on a different uid (e.g. SA acting on behalf
    // of another user). Require system-app identity.
    //
    // Cross-user safety is enforced by three mechanisms downstream:
    //   1. GetEffectiveUserId uses processInfo.uidInt (the caller's own uid) to derive
    //      the target userId, so the Provider is always located under the caller's user.
    //   2. uidIndexToHandle_ is keyed by processInfo.uidInt, so a handle created by
    //      caller A cannot be looked up with a different uid.
    //   3. ParseAndValidateIndex rejects uid mismatches with HKS_ERROR_NOT_EXIST.
    // The passed-in uid only reaches the Provider as a parameter; it does not affect
    // HUKS-side resource isolation.
    HKS_IF_NOT_TRUE_LOGE_RETURN(HksIsCallerSystemApp(&processInfo), HKS_ERROR_UKEY_NOT_SYSTEM_APP,
        "VerifyCallerAndAdjustUidParam: not system hap, check permission failed.")
    newParamSet = CppParamSet(paramSet);
    return HKS_SUCCESS;
}

}
