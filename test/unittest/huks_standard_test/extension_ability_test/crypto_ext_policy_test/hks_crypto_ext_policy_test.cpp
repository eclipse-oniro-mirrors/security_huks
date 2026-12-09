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

#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "hks_base_check.h"
#include "hks_errcode_adapter.h"
#include "hks_error_code.h"
#include "hks_plugin_lifecycle_manager.h"

using namespace testing::ext;
namespace OHOS {
namespace Security {
namespace Huks {
namespace {
class HksCryptoExtPolicyTest : public testing::Test {
public:
    static void SetUpTestCase(void);

    static void TearDownTestCase(void);

    void SetUp();

    void TearDown();
};

static std::shared_ptr<HuksPluginLifeCycleMgr> GetMgr()
{
    return HuksPluginLifeCycleMgr::GetInstanceWrapper();
}

void HksCryptoExtPolicyTest::SetUpTestCase(void)
{
}

void HksCryptoExtPolicyTest::TearDownTestCase(void)
{
}

void HksCryptoExtPolicyTest::SetUp()
{
    GetMgr()->ClearCryptoExtPolicy();
}

void HksCryptoExtPolicyTest::TearDown()
{
    GetMgr()->ClearCryptoExtPolicy();
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest001
 * @tc.desc: tdd SetCryptoExtPolicy, case: valid params, expecting HKS_SUCCESS
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest001, TestSize.Level0)
{
    ASSERT_NE(GetMgr(), nullptr);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "com.example.ext.provider", "cryptoExtAbility"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(HKS_ROOT_USER_UPPERBOUND - 1, "com.example.ext.provider",
        "cryptoExtAbility"), HKS_SUCCESS);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest002
 * @tc.desc: tdd SetCryptoExtPolicy, case: userId negative or upperbound, expecting HKS_ERROR_INVALID_ARGUMENT
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest002, TestSize.Level0)
{
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(-1, "com.example.ext.provider", "cryptoExtAbility"),
        HKS_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(HKS_ROOT_USER_UPPERBOUND, "com.example.ext.provider",
        "cryptoExtAbility"), HKS_ERROR_INVALID_ARGUMENT);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest003
 * @tc.desc: tdd SetCryptoExtPolicy, case: invalid bundleName, expecting HKS_ERROR_INVALID_ARGUMENT
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest003, TestSize.Level0)
{
    std::string tooLong(HKS_CRYPTO_EXT_BUNDLE_NAME_MAX_SIZE + 1, 'a');
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "", "cryptoExtAbility"), HKS_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, tooLong, "cryptoExtAbility"), HKS_ERROR_INVALID_ARGUMENT);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest004
 * @tc.desc: tdd SetCryptoExtPolicy, case: invalid abilityName, expecting HKS_ERROR_INVALID_ARGUMENT
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest004, TestSize.Level0)
{
    std::string tooLong(HKS_CRYPTO_EXT_ABILITY_NAME_MAX_SIZE + 1, 'b');
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "com.example.ext.provider", ""), HKS_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "com.example.ext.provider", tooLong), HKS_ERROR_INVALID_ARGUMENT);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest005
 * @tc.desc: tdd SetCryptoExtPolicy, case: add 3 items success then 4th exceed limit
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest005, TestSize.Level0)
{
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider0", "ability0"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider1", "ability1"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider2", "ability2"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider3", "ability3"), HKS_ERROR_EXCEED_LIMIT);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest006
 * @tc.desc: tdd SetCryptoExtPolicy, case: duplicate pair returns success without occupying a slot
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest006, TestSize.Level0)
{
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider0", "ability0"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider1", "ability1"), HKS_SUCCESS);

    // duplicate pair: success, table unchanged
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider1", "ability1"), HKS_SUCCESS);

    // slot still free for the third distinct pair
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider2", "ability2"), HKS_SUCCESS);
    // now full, the fourth distinct pair is rejected
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider3", "ability3"), HKS_ERROR_EXCEED_LIMIT);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest007
 * @tc.desc: tdd SetCryptoExtPolicy, case: same ability with different bundle counts as distinct pairs
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest007, TestSize.Level0)
{
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider0", "ability"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider1", "ability"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider2", "ability"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider3", "ability"), HKS_ERROR_EXCEED_LIMIT);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest008
 * @tc.desc: tdd SetCryptoExtPolicy, case: quota is per user
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest008, TestSize.Level0)
{
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider0", "ability0"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider1", "ability1"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider2", "ability2"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider0", "ability1"), HKS_ERROR_EXCEED_LIMIT);

    // user 1 has its own quota
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(1, "provider0", "ability0"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(1, "provider1", "ability1"), HKS_SUCCESS);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest009
 * @tc.desc: tdd SetCryptoExtPolicy, case: clear resets the table and quota restarts
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest009, TestSize.Level0)
{
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider0", "ability0"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider1", "ability1"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider2", "ability2"), HKS_SUCCESS);
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider1", "ability0"), HKS_ERROR_EXCEED_LIMIT);

    GetMgr()->ClearCryptoExtPolicy();

    // quota restarts after clear
    EXPECT_EQ(GetMgr()->SetCryptoExtPolicy(0, "provider1", "ability0"), HKS_SUCCESS);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest010
 * @tc.desc: tdd SetCryptoExtPolicy, case: concurrent add on same user, exactly 3 slots win
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest010, TestSize.Level0)
{
    const int32_t userId = 0;
    const int32_t threadCount = 8;
    std::atomic<int> successCount = 0;
    std::atomic<int> exceedCount = 0;
    std::vector<std::thread> workers;

    for (int32_t i = 0; i < threadCount; ++i) {
        workers.emplace_back([i, &successCount, &exceedCount]() {
            std::string bundle = "provider" + std::to_string(i);
            std::string ability = "ability" + std::to_string(i);
            int32_t ret = GetMgr()->SetCryptoExtPolicy(userId, bundle, ability);
            if (ret == HKS_SUCCESS) {
                successCount.fetch_add(1);
            } else if (ret == HKS_ERROR_EXCEED_LIMIT) {
                exceedCount.fetch_add(1);
            }
        });
    }
    for (auto &w : workers) {
        w.join();
    }

    // 8 distinct pairs compete for 3 slots: exactly 3 succeed, 5 exceed, none lost or duplicated
    EXPECT_EQ(successCount.load(), static_cast<int>(HKS_CRYPTO_EXT_MAX_PER_USER));
    EXPECT_EQ(exceedCount.load(), threadCount - static_cast<int32_t>(HKS_CRYPTO_EXT_MAX_PER_USER));
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest011
 * @tc.desc: tdd SetCryptoExtPolicy, case: concurrent add across users, each user succeeds independently
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest011, TestSize.Level0)
{
    const int32_t userCount = 4;
    std::atomic<int> successCount = 0;
    std::vector<std::thread> workers;

    for (int32_t u = 0; u < userCount; ++u) {
        workers.emplace_back([u, &successCount]() {
            for (int32_t i = 0; i < 2; ++i) {
                std::string bundle = "provider" + std::to_string(u) + "_" + std::to_string(i);
                std::string ability = "ability" + std::to_string(u) + "_" + std::to_string(i);
                if (GetMgr()->SetCryptoExtPolicy(u, bundle, ability) == HKS_SUCCESS) {
                    successCount.fetch_add(1);
                }
            }
        });
    }
    for (auto &w : workers) {
        w.join();
    }

    EXPECT_EQ(successCount.load(), userCount * 2);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest012
 * @tc.desc: tdd error code conversion, HKS_ERROR_NOT_IN_POLICY_LIST maps to formal error code 12000020
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest012, TestSize.Level0)
{
    struct HksResult result = HksConvertErrCode(HKS_ERROR_NOT_IN_POLICY_LIST);
    EXPECT_EQ(result.errorCode, HUKS_ERR_CODE_DEPENDENT_MODULES_ERROR);   // 12000020
    ASSERT_NE(result.errorMsg, nullptr);
    EXPECT_NE(strstr(result.errorMsg, "not in the policy list"), nullptr);
}
}
}
}
}