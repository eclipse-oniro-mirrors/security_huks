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

#include <gtest/gtest.h>

#include "hks_api.h"
#include "hks_error_code.h"
#include "hks_type.h"

using namespace testing::ext;
namespace Unittest {
namespace HksSetCryptoExtensionPolicyTest {
namespace {
class HksSetCryptoExtensionPolicyTest : public testing::Test {
public:
    static void SetUpTestCase(void);

    static void TearDownTestCase(void);

    void SetUp();

    void TearDown();
};

void HksSetCryptoExtensionPolicyTest::SetUpTestCase(void)
{
}

void HksSetCryptoExtensionPolicyTest::TearDownTestCase(void)
{
}

void HksSetCryptoExtensionPolicyTest::SetUp(void)
{
}

void HksSetCryptoExtensionPolicyTest::TearDown(void)
{
}

/**
 * @tc.name: HksSetCryptoExtensionPolicyTest.HksSetCryptoExtensionPolicyTest001
 * @tc.desc: tdd local validation, case: NULL array with nonzero count, expecting HKS_ERROR_INVALID_ARGUMENT
 * @tc.type: FUNC
 */
HWTEST_F(HksSetCryptoExtensionPolicyTest, HksSetCryptoExtensionPolicyTest001, TestSize.Level0)
{
    int32_t ret = HksSetCryptoExtensionPolicy(0, nullptr, 1);
    EXPECT_EQ(ret, HKS_ERROR_INVALID_ARGUMENT) << "ret = " << ret;
}

/**
 * @tc.name: HksSetCryptoExtensionPolicyTest.HksSetCryptoExtensionPolicyTest002
 * @tc.desc: tdd local validation, case: count over the limit, expecting HKS_ERROR_EXCEED_LIMIT
 * @tc.type: FUNC
 */
HWTEST_F(HksSetCryptoExtensionPolicyTest, HksSetCryptoExtensionPolicyTest002, TestSize.Level0)
{
    struct HksCryptoExtPolicyParam policies[HKS_CRYPTO_EXT_MAX_PER_USER + 1] = {};
    int32_t ret = HksSetCryptoExtensionPolicy(0, policies, HKS_CRYPTO_EXT_MAX_PER_USER + 1);
    EXPECT_EQ(ret, HKS_ERROR_EXCEED_LIMIT) << "ret = " << ret;
}

/**
 * @tc.name: HksSetCryptoExtensionPolicyTest.HksSetCryptoExtensionPolicyTest003
 * @tc.desc: tdd valid args from non enterprise-auth caller, expecting HKS_ERROR_NO_PERMISSION
 *           (caller uid is not 7058)
 * @tc.type: FUNC
 */
HWTEST_F(HksSetCryptoExtensionPolicyTest, HksSetCryptoExtensionPolicyTest003, TestSize.Level0)
{
    struct HksCryptoExtPolicyParam policies[1] = {};
    policies[0].bundleName = { 18, (uint8_t *)"com.example.ext" };
    policies[0].abilityName = { 10, (uint8_t *)"extAbility" };
    int32_t ret = HksSetCryptoExtensionPolicy(0, policies, 1);
    EXPECT_EQ(ret, HKS_ERROR_NO_PERMISSION) << "ret = " << ret;
}
}
}
}