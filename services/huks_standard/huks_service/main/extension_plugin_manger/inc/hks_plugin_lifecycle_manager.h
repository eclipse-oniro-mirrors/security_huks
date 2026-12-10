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

#ifndef HKS_PLUGIN_LIFECYCLE_MANAGER_H
#define HKS_PLUGIN_LIFECYCLE_MANAGER_H

#include <atomic>
#include <map>
#include <memory>
#include <safe_map.h>
#include <set>
#include <shared_mutex>
#include <singleton.h>
#include <string>
#include <utility>
#include <vector>

#include "hks_cpp_abilityinfo.h"
#include "hks_cpp_paramset.h"
#include "hks_error_code.h"
#include "hks_function_types.h"
#include "hks_plugin_def.h"
#include "hks_template.h"

namespace OHOS {
namespace Security {
namespace Huks {

#ifdef HKS_FIRST_UNLOCK_CRYPTO_ABILITY_ALLOWLIST
/* crypto extension policy limits (in-memory, PC only, see TDD-SetCryptoExtensionPolicy).
   HKS_CRYPTO_EXT_MAX_PER_USER lives in hks_type.h as part of the API contract. */
constexpr uint32_t HKS_CRYPTO_EXT_BUNDLE_NAME_MAX_SIZE = 256;
constexpr uint32_t HKS_CRYPTO_EXT_ABILITY_NAME_MAX_SIZE = 128;
#endif

class __attribute__((visibility("default"))) HuksPluginLifeCycleMgr :
    private OHOS::DelayedSingleton<HuksPluginLifeCycleMgr> {
public:
    static std::shared_ptr<HuksPluginLifeCycleMgr> GetInstanceWrapper();
    static void ReleaseInstance();
    int32_t RegisterProvider(const struct HksProcessInfo &info, const std::string &AbilityName,
        const CppParamSet &paramSet);
#ifdef HKS_FIRST_UNLOCK_CRYPTO_ABILITY_ALLOWLIST
    /* full overwrite of the user's policy set; empty input clears it */
    int32_t SetCryptoExtPolicy(int32_t userId,
        const std::vector<std::pair<std::string, std::string>> &policies);
    /* test observation entry: how many policies the user currently has */
    uint32_t GetCryptoExtPolicyCount(int32_t userId) const;
    /* test/cleanup entry: clear all policies */
    void ClearCryptoExtPolicy();
#endif
    int32_t UnRegisterProvider(const struct HksProcessInfo &info, const std::string &AbilityName,
        const CppParamSet &paramSet, bool isdeath);
    int32_t OnCreateRemoteKeyHandle(const HksProcessInfo &processInfo, const std::string &index,
        const CppParamSet &paramSet, struct HksExternalErrorInfo **errInfo);
    int32_t OnCloseRemoteKeyHandle(const HksProcessInfo &processInfo, const std::string &index,
        const CppParamSet &paramSet, struct HksExternalErrorInfo **errInfo);
    int32_t OnAuthUkeyPin(const HksProcessInfo &processInfo, const std::string &index, const CppParamSet &paramSet,
        struct HksExtAuthPinOutParam &authOutParam, struct HksExternalErrorInfo **errInfo);
    int32_t OnGetVerifyPinStatus(const HksProcessInfo &processInfo,
        const std::string &index, const CppParamSet &paramSet, int32_t &state, struct HksExternalErrorInfo **errInfo);
    int32_t OnClearUkeyPinAuthStatus(const HksProcessInfo &processInfo, const std::string &index,
        const CppParamSet &paramSet, struct HksExternalErrorInfo **errInfo);
    int32_t OnSetOrGetRemoteProperty(struct HksProcessWithErrorInfo &processAndError,
        enum HksExtPropertyOperation operation, const std::string &index,
        const std::string &propertyId, CppParamSet &paramSet);
    int32_t OnExportCertificate(const HksProcessInfo &processInfo, const std::string &index,
        const CppParamSet &paramSet, std::string &certsJson, struct HksExternalErrorInfo **errInfo);
    int32_t OnExportProviderAllCertificates(const HksProcessInfo &processInfo, const std::string &providerName,
        const CppParamSet &paramSet, std::string &certsJsonArr, struct HksExternalErrorInfo **errInfo);
    int32_t OnImportCertificate(const HksProcessInfo &processInfo, const std::string &index,
        const struct HksExtCertInfo &certInfo, const CppParamSet &paramSet, struct HksExternalErrorInfo **errInfo);
    int32_t OnGenerateKey(struct HksProcessWithErrorInfo &processAndError,
        const std::string &resourceId, const CppParamSet &paramSet);
    int32_t OnInitSession (struct HksProcessWithErrorInfo &processAndError, const std::string &index,
        const CppParamSet &paramSet, uint32_t &handle);
    int32_t OnUpdateSession (struct HksProcessWithErrorInfo &processAndError, const uint32_t &handle,
        const CppParamSet &paramSet, const std::vector<uint8_t> &inData, std::vector<uint8_t> &outData);
    int32_t OnFinishSession (struct HksProcessWithErrorInfo &processAndError, const uint32_t &handle,
        const CppParamSet &paramSet, const std::vector<uint8_t> &inData, std::vector<uint8_t> &outData);
    int32_t OnAbortSession(struct HksProcessWithErrorInfo &processAndError, const uint32_t &handle,
        const CppParamSet &paramSet);
    int32_t OnImportWrappedKey(struct HksProcessWithErrorInfo &processAndError, const std::string &index,
        const std::string &wrappingKeyIndex, const CppParamSet &paramSet, const std::vector<uint8_t> &wrappedData);
    int32_t OnExportPublicKey(struct HksProcessWithErrorInfo &processAndError, const std::string &index,
        const CppParamSet &paramSet, std::vector<uint8_t> &outData);
    int32_t OnQueryAbility(const HksProcessInfo &processInfo, std::string &resourceId, const CppParamSet &paramSet,
        CppAbilityInfo &abilityInfo);
    int32_t OnGetResourceId(const HksProcessInfo &processInfo, const std::string &providerName,
        const CppParamSet &paramSet, std::string &resourceId, struct HksExternalErrorInfo **errInfo);

private:
#ifdef HKS_FIRST_UNLOCK_CRYPTO_ABILITY_ALLOWLIST
    /* first-unlock crypto ability allowlist guard (PC only, compiled only when the feature is enabled) */
    int32_t CheckCryptoExtRegisterGuard(const struct HksProcessInfo &info, const CppParamSet &paramSet);
    /* policy query, class-internal only (used by the register guard) */
    bool QueryCryptoExtPolicy(int32_t userId, const std::string &bundleName,
        const std::string &abilityName) const;
    mutable std::mutex m_cryptoExtPolicyMutex_{};
    std::map<int32_t, std::set<std::string>> m_cryptoExtPolicyMap_{};
#endif

    std::atomic<int32_t> m_refCount{0};
    std::atomic<uint32_t> m_dlcloseGeneration{0};
    std::mutex soMutex{};
    OHOS::SafeMap<PluginMethodEnum, void*> m_pluginProviderMap{};
    // delayed dlclose (body of the detached thread spawned by UnRegisterProvider; stops the SO
    // thread pool first, then confirms the unload a second time)
    void DelayedDlclose(uint32_t gen);
    int32_t OnUnregisterAllObservers();
    int32_t OnRegistProvider(const HksProcessInfo &processInfo,
        const std::string &providerName, const CppParamSet &paramSet, std::function<void(HksProcessInfo)> callback);
    int32_t OnUnRegistProvider(const HksProcessInfo &processInfo,
        const std::string &providerName, const CppParamSet &paramSet, bool isdeath, int32_t &deleteCount);
};

}
}
}
#endif