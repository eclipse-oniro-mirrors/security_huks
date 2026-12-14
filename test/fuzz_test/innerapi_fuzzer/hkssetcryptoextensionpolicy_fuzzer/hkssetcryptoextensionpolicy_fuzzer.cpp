/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "hkssetcryptoextensionpolicy_fuzzer.h"

#include <vector>

#include "hks_api.h"
#include "hks_fuzz_util.h"
#include "hks_type.h"

namespace OHOS {
namespace Security {
namespace Hks {

int32_t DoSomethingInterestingWithMyAPI(FuzzedDataProvider &fdp)
{
    int32_t userId = static_cast<int32_t>(fdp.ConsumeIntegral<uint32_t>());
    // occasionally exceed the limit so the EXCEED_LIMIT path is covered
    uint32_t count = fdp.ConsumeIntegral<uint8_t>() % (HKS_CRYPTO_EXT_MAX_PER_USER + 2);
    const uint32_t maxCount = HKS_CRYPTO_EXT_MAX_PER_USER + 1;
    struct HksCryptoExtPolicyParam policies[maxCount] = {};   // zero-init: unfilled entries are empty blobs
    // buffers must outlive the loop: the blob pointers below refer to them
    std::vector<uint8_t> bundleBufs[maxCount];
    std::vector<uint8_t> abilityBufs[maxCount];

    for (uint32_t i = 0; (i < count) && (i < maxCount); ++i) {
        uint32_t remain = fdp.remaining_bytes();
        if (remain < 2) {
            break;
        }
        bundleBufs[i] = fdp.ConsumeBytes<uint8_t>(remain / 2);
        abilityBufs[i] = fdp.ConsumeRemainingBytes<uint8_t>();
        policies[i].bundleName = { static_cast<uint32_t>(bundleBufs[i].size()), bundleBufs[i].data() };
        policies[i].abilityName = { static_cast<uint32_t>(abilityBufs[i].size()), abilityBufs[i].data() };
    }

    return HksSetCryptoExtensionPolicy(userId, policies, count);
}
}}}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    int32_t ret = OHOS::Security::Hks::DoSomethingInterestingWithMyAPI(fdp);
    OHOS::Security::Hks::FuzzStatsRecord(ret);
    return 0;
}