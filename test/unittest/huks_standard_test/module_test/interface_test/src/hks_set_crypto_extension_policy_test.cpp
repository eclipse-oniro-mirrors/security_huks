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

#include <cstring>
#include <gtest/gtest.h>

#include "hks_api.h"
#include "hks_type.h"

using namespace testing::ext;
namespace Unittest::HksSetCryptoExtensionPolicyTest {
class HksSetCryptoExtensionPolicyTest : public testing::Test {
public:
    static void SetUpTestCase(void);

    static void TearDownTestCase(void);

    void SetUp();

    void TearDown();
};

static const char BUNDLE_NAME[] = "com.example.ext.provider";
static const char ABILITY_NAME[] = "cryptoExtAbility";

void HksSetCryptoExtensionPolicyTest::SetUpTestCase(void)
{
}

void HksSetCryptoExtensionPolicyTest::TearDownTestCase(void)
{
}

void HksSetCryptoExtensionPolicyTest::SetUp()
{
    EXPECT_EQ(HksInitialize(), 0);
}

void HksSetCryptoExtensionPolicyTest::TearDown()
{
}

/**
 * @tc.name: HksSetCryptoExtensionPolicyTest.HksSetCryptoExtensionPolicyTest001
 * @tc.desc: tdd HksSetCryptoExtensionPolicy, case: bundleName nullptr, expecting HKS_ERROR_NULL_POINTER
 * @tc.type: FUNC
 */
HWTEST_F(HksSetCryptoExtensionPolicyTest, HksSetCryptoExtensionPolicyTest001, TestSize.Level0)
{
    struct HksBlob abilityName = { strlen(ABILITY_NAME), (uint8_t *)ABILITY_NAME };
    int32_t ret = HksSetCryptoExtensionPolicy(0, nullptr, &abilityName);
    EXPECT_EQ(ret, HKS_ERROR_NULL_POINTER) << "ret = " << ret;
}

/**
 * @tc.name: HksSetCryptoExtensionPolicyTest.HksSetCryptoExtensionPolicyTest002
 * @tc.desc: tdd HksSetCryptoExtensionPolicy, case: cryptoAbilityName nullptr, expecting HKS_ERROR_NULL_POINTER
 * @tc.type: FUNC
 */
HWTEST_F(HksSetCryptoExtensionPolicyTest, HksSetCryptoExtensionPolicyTest002, TestSize.Level0)
{
    struct HksBlob bundleName = { strlen(BUNDLE_NAME), (uint8_t *)BUNDLE_NAME };
    int32_t ret = HksSetCryptoExtensionPolicy(0, &bundleName, nullptr);
    EXPECT_EQ(ret, HKS_ERROR_NULL_POINTER) << "ret = " << ret;
}

/**
 * @tc.name: HksSetCryptoExtensionPolicyTest.HksSetCryptoExtensionPolicyTest003
 * @tc.desc: tdd HksSetCryptoExtensionPolicy, case: valid args from non enterprise-auth caller, expecting
 *           HKS_ERROR_NO_PERMISSION (PC/ukey build, caller uid is not 7058) or
 *           HKS_ERROR_API_NOT_SUPPORTED (non-PC build, capability compiled out)
 * @tc.type: FUNC
 */
HWTEST_F(HksSetCryptoExtensionPolicyTest, HksSetCryptoExtensionPolicyTest003, TestSize.Level0)
{
    struct HksBlob bundleName = { strlen(BUNDLE_NAME), (uint8_t *)BUNDLE_NAME };
    struct HksBlob abilityName = { strlen(ABILITY_NAME), (uint8_t *)ABILITY_NAME };
    int32_t ret = HksSetCryptoExtensionPolicy(0, &bundleName, &abilityName);
    EXPECT_TRUE((ret == HKS_ERROR_NO_PERMISSION) || (ret == HKS_ERROR_API_NOT_SUPPORTED)) << "ret = " << ret;
}
}