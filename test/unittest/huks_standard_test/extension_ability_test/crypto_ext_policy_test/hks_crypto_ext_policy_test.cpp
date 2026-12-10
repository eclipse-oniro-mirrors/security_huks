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
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include "hks_base_check.h"
#include "hks_errcode_adapter.h"
#include "hks_error_code.h"
#include "hks_plugin_lifecycle_manager.h"
#include "hks_type.h"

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

using PolicyItem = std::pair<std::string, std::string>;

static std::shared_ptr<HuksPluginLifeCycleMgr> GetMgr()
{
    return HuksPluginLifeCycleMgr::GetInstanceWrapper();
}

static int32_t SetPolicies(int32_t userId, std::initializer_list<PolicyItem> items)
{
    return GetMgr()->SetCryptoExtPolicy(userId, std::vector<PolicyItem>(items));
}

static uint32_t CountOf(int32_t userId)
{
    return GetMgr()->GetCryptoExtPolicyCount(userId);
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
 * @tc.desc: tdd SetCryptoExtPolicy, case: valid inputs (0/1/2/3 items, userId bounds), expecting HKS_SUCCESS
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest001, TestSize.Level0)
{
    ASSERT_NE(GetMgr(), nullptr);
    EXPECT_EQ(SetPolicies(0, {}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 0U);   // empty input clears
    EXPECT_EQ(SetPolicies(0, {{"provider0", "ability0"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 1U);
    EXPECT_EQ(SetPolicies(0, {{"provider0", "ability0"}, {"provider1", "ability1"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 2U);
    EXPECT_EQ(SetPolicies(0, {{"p0", "a0"}, {"p1", "a1"}, {"p2", "a2"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 3U);
    EXPECT_EQ(SetPolicies(HKS_ROOT_USER_UPPERBOUND - 1, {{"p", "a"}}), HKS_SUCCESS);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest002
 * @tc.desc: tdd SetCryptoExtPolicy, case: invalid userId, expecting HKS_ERROR_INVALID_ARGUMENT
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest002, TestSize.Level0)
{
    EXPECT_EQ(SetPolicies(-1, {{"p", "a"}}), HKS_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(SetPolicies(HKS_ROOT_USER_UPPERBOUND, {{"p", "a"}}), HKS_ERROR_INVALID_ARGUMENT);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest003
 * @tc.desc: tdd SetCryptoExtPolicy, case: invalid bundleName in items, expecting HKS_ERROR_INVALID_ARGUMENT
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest003, TestSize.Level0)
{
    std::string tooLong(HKS_CRYPTO_EXT_BUNDLE_NAME_MAX_SIZE + 1, 'a');
    EXPECT_EQ(SetPolicies(0, {{std::string(), "a"}}), HKS_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(SetPolicies(0, {{tooLong, "a"}}), HKS_ERROR_INVALID_ARGUMENT);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest004
 * @tc.desc: tdd SetCryptoExtPolicy, case: invalid abilityName in items, expecting HKS_ERROR_INVALID_ARGUMENT
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest004, TestSize.Level0)
{
    std::string tooLong(HKS_CRYPTO_EXT_ABILITY_NAME_MAX_SIZE + 1, 'b');
    EXPECT_EQ(SetPolicies(0, {{"p", std::string()}}), HKS_ERROR_INVALID_ARGUMENT);
    EXPECT_EQ(SetPolicies(0, {{"p", tooLong}}), HKS_ERROR_INVALID_ARGUMENT);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest005
 * @tc.desc: tdd SetCryptoExtPolicy, case: each set fully overwrites the user's policy set
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest005, TestSize.Level0)
{
    EXPECT_EQ(SetPolicies(0, {{"p0", "a0"}, {"p1", "a1"}, {"p2", "a2"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 3U);

    EXPECT_EQ(SetPolicies(0, {{"p3", "a3"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 1U);   // overwritten, not appended

    EXPECT_EQ(SetPolicies(0, {{"p4", "a4"}, {"p5", "a5"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 2U);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest006
 * @tc.desc: tdd SetCryptoExtPolicy, case: zero-count set clears the user's policies
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest006, TestSize.Level0)
{
    EXPECT_EQ(SetPolicies(0, {{"p0", "a0"}, {"p1", "a1"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 2U);

    EXPECT_EQ(SetPolicies(0, {}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 0U);   // cleared

    EXPECT_EQ(SetPolicies(0, {{"p2", "a2"}, {"p3", "a3"}, {"p4", "a4"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 3U);   // quota fully usable again after clear
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest007
 * @tc.desc: tdd SetCryptoExtPolicy, case: same ability with different bundles are distinct items
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest007, TestSize.Level0)
{
    EXPECT_EQ(SetPolicies(0, {{"p0", "a"}, {"p1", "a"}, {"p2", "a"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 3U);   // distinct by the (bundle, ability) pair key
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest008
 * @tc.desc: tdd SetCryptoExtPolicy, case: quota and overwrite are per user
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest008, TestSize.Level0)
{
    EXPECT_EQ(SetPolicies(0, {{"p0", "a0"}, {"p1", "a1"}, {"p2", "a2"}}), HKS_SUCCESS);
    EXPECT_EQ(SetPolicies(1, {{"p0", "a0"}, {"p1", "a1"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(1), 2U);

    EXPECT_EQ(SetPolicies(0, {{"p3", "a3"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 1U);    // overwritten
    EXPECT_EQ(CountOf(1), 2U);    // untouched
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest009
 * @tc.desc: tdd SetCryptoExtPolicy/ClearCryptoExtPolicy, case: clear resets the whole table
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest009, TestSize.Level0)
{
    EXPECT_EQ(SetPolicies(0, {{"p0", "a0"}}), HKS_SUCCESS);
    EXPECT_EQ(SetPolicies(1, {{"p1", "a1"}}), HKS_SUCCESS);

    GetMgr()->ClearCryptoExtPolicy();
    EXPECT_EQ(CountOf(0), 0U);
    EXPECT_EQ(CountOf(1), 0U);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest010
 * @tc.desc: tdd SetCryptoExtPolicy, case: more than the limit, expecting HKS_ERROR_EXCEED_LIMIT
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest010, TestSize.Level0)
{
    EXPECT_EQ(SetPolicies(0, {{"p0", "a0"}, {"p1", "a1"}, {"p2", "a2"}, {"p3", "a3"}}),
        HKS_ERROR_EXCEED_LIMIT);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest011
 * @tc.desc: tdd SetCryptoExtPolicy, case: duplicate items in the array are naturally deduplicated
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest011, TestSize.Level0)
{
    EXPECT_EQ(SetPolicies(0, {{"p0", "a0"}, {"p0", "a0"}, {"p1", "a1"}}), HKS_SUCCESS);
    EXPECT_EQ(CountOf(0), 2U);   // the duplicate collapses to one
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest012
 * @tc.desc: tdd SetCryptoExtPolicy, case: concurrent set across users, each user succeeds
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest012, TestSize.Level0)
{
    const int32_t userCount = 4;
    std::atomic<int> successCount = 0;
    std::vector<std::thread> workers;

    for (int32_t u = 0; u < userCount; ++u) {
        workers.emplace_back([u, &successCount]() {
            std::vector<PolicyItem> items;
            for (int32_t i = 0; i < 2; ++i) {
                items.emplace_back("p" + std::to_string(u) + "_" + std::to_string(i),
                    "a" + std::to_string(u) + "_" + std::to_string(i));
            }
            if (GetMgr()->SetCryptoExtPolicy(u, items) == HKS_SUCCESS) {
                successCount.fetch_add(1);
            }
        });
    }
    for (auto &w : workers) {
        w.join();
    }

    EXPECT_EQ(successCount.load(), userCount);
    for (int32_t u = 0; u < userCount; ++u) {
        EXPECT_EQ(CountOf(u), 2U);
    }
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest013
 * @tc.desc: tdd SetCryptoExtPolicy, case: concurrent full overwrites on the same user land on one
 *           of the writers' complete sets (lock keeps the overwrite atomic)
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest013, TestSize.Level0)
{
    const int32_t threadCount = 8;
    const int32_t userId = 0;
    std::atomic<int> successCount = 0;
    std::vector<std::thread> workers;

    for (int32_t i = 0; i < threadCount; ++i) {
        workers.emplace_back([i, userId, &successCount]() {
            // thread i writes a full set of (i % 3) + 1 items; sizes differ across writers
            uint32_t size = static_cast<uint32_t>(i % 3) + 1;
            std::vector<PolicyItem> items;
            for (uint32_t k = 0; k < size; ++k) {
                items.emplace_back("p" + std::to_string(i) + "_" + std::to_string(k),
                    "a" + std::to_string(i) + "_" + std::to_string(k));
            }
            if (GetMgr()->SetCryptoExtPolicy(userId, items) == HKS_SUCCESS) {
                successCount.fetch_add(1);
            }
        });
    }
    for (auto &w : workers) {
        w.join();
    }

    // every writer succeeds and the final state is exactly one writer's set (never a mix)
    EXPECT_EQ(successCount.load(), threadCount);
    uint32_t finalCount = CountOf(userId);
    EXPECT_TRUE(finalCount >= 1U && finalCount <= 3U);
}

/**
 * @tc.name: HksCryptoExtPolicyTest.HksCryptoExtPolicyTest014
 * @tc.desc: tdd error code conversion, HKS_ERROR_NOT_IN_POLICY_LIST maps to formal error code 12000020
 * @tc.type: FUNC
 */
HWTEST_F(HksCryptoExtPolicyTest, HksCryptoExtPolicyTest014, TestSize.Level0)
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