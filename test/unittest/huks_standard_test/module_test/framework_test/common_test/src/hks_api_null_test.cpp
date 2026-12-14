/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "hks_api_null_test.h"

#include <gtest/gtest.h>

#include "file_ex.h"
#include "hks_api.h"
#include "hks_log.h"
#include "hks_mem.h"
#include "hks_param.h"
#include "hks_type.h"

using namespace testing::ext;
namespace Unittest::HksApiNullTest {
class HksApiNullTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void HksApiNullTest::SetUpTestCase(void) {}
void HksApiNullTest::TearDownTestCase(void) {}
void HksApiNullTest::SetUp(void) {}
void HksApiNullTest::TearDown(void) {}

/**
 * @tc.name: HksApiNullTest001
 * @tc.desc: null-argument branches of core crypto apis
 */
HWTEST_F(HksApiNullTest, HksApiNullTest001, TestSize.Level0)
{
    uint8_t buf[8] = { 0 };
    struct HksBlob alias = { 8, buf };
    struct HksBlob data = { 8, buf };
    struct HksParamSet *ps = nullptr;
    ASSERT_EQ(HksInitialize(), HKS_SUCCESS);
    ASSERT_EQ(HksInitParamSet(&ps), HKS_SUCCESS);
    ASSERT_EQ(HksBuildParamSet(&ps), HKS_SUCCESS);

    EXPECT_NE(HksGenerateKey(nullptr, ps, ps), HKS_SUCCESS);
    EXPECT_NE(HksGenerateKey(&alias, nullptr, ps), HKS_SUCCESS);
    EXPECT_NE(HksGenerateKey(&alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksEncrypt(nullptr, ps, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksEncrypt(&alias, nullptr, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksEncrypt(&alias, ps, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksEncrypt(&alias, ps, &data, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksDecrypt(nullptr, ps, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksDecrypt(&alias, nullptr, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksDecrypt(&alias, ps, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksDecrypt(&alias, ps, &data, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksImportKey(nullptr, ps, &data), HKS_SUCCESS);
    EXPECT_NE(HksImportKey(&alias, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksImportKey(&alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksImportWrappedKey(nullptr, &alias, ps, &data), HKS_SUCCESS);
    EXPECT_NE(HksImportWrappedKey(&alias, nullptr, ps, &data), HKS_SUCCESS);
    EXPECT_NE(HksImportWrappedKey(&alias, &alias, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksImportWrappedKey(&alias, &alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksExportPublicKey(nullptr, ps, &data), HKS_SUCCESS);
    EXPECT_NE(HksExportPublicKey(&alias, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksExportPublicKey(&alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksSign(nullptr, ps, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksSign(&alias, nullptr, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksSign(&alias, ps, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksSign(&alias, ps, &data, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksVerify(nullptr, ps, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksVerify(&alias, nullptr, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksVerify(&alias, ps, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksVerify(&alias, ps, &data, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksMac(nullptr, ps, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksMac(&alias, nullptr, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksMac(&alias, ps, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksMac(&alias, ps, &data, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksHash(nullptr, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksHash(ps, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksHash(ps, &data, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksAgreeKey(ps, nullptr, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksAgreeKey(ps, &data, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksAgreeKey(nullptr, &data, &data, &data), HKS_SUCCESS);
    EXPECT_NE(HksAgreeKey(ps, &data, &data, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksDeriveKey(ps, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksDeriveKey(ps, &data, nullptr), HKS_SUCCESS);
    EXPECT_NE(HksDeriveKey(nullptr, &data, &data), HKS_SUCCESS);

    EXPECT_NE(HksInit(nullptr, ps, nullptr, nullptr), HKS_SUCCESS);
    EXPECT_NE(HksInit(&alias, nullptr, nullptr, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksWrapKey(nullptr, &alias, ps, &data), HKS_SUCCESS);
    EXPECT_NE(HksWrapKey(&alias, nullptr, ps, &data), HKS_SUCCESS);
    EXPECT_NE(HksWrapKey(&alias, &alias, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksWrapKey(&alias, &alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksUnwrapKey(nullptr, &alias, &data, ps), HKS_SUCCESS);
    EXPECT_NE(HksUnwrapKey(&alias, nullptr, &data, ps), HKS_SUCCESS);
    EXPECT_NE(HksUnwrapKey(&alias, &alias, nullptr, ps), HKS_SUCCESS);
    EXPECT_NE(HksUnwrapKey(&alias, &alias, &data, nullptr), HKS_SUCCESS);

    HksFreeParamSet(&ps);
}

/**
 * @tc.name: HksApiNullTest002
 * @tc.desc: null-argument branches of key-management apis
 */
HWTEST_F(HksApiNullTest, HksApiNullTest002, TestSize.Level0)
{
    uint8_t buf[8] = { 0 };
    struct HksBlob alias = { 8, buf };
    struct HksBlob data = { 8, buf };
    struct HksParamSet *ps = nullptr;
    ASSERT_EQ(HksInitParamSet(&ps), HKS_SUCCESS);
    ASSERT_EQ(HksBuildParamSet(&ps), HKS_SUCCESS);
    struct HksParamSet out = {};
    struct HksKeyInfo infos[2] = {};
    uint32_t count = 2;
    struct HksCertChain chain = {};
    struct HksBlob oldAlias = { 8, buf };
    struct HksBlob newAlias = { 8, buf };

    EXPECT_NE(HksDeleteKey(nullptr, ps), HKS_SUCCESS);
    EXPECT_NE(HksDeleteKey(&alias, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksKeyExist(nullptr, ps), HKS_SUCCESS);
    EXPECT_NE(HksKeyExist(&alias, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksGetKeyParamSet(nullptr, ps, &out), HKS_SUCCESS);
    EXPECT_NE(HksGetKeyParamSet(&alias, nullptr, &out), HKS_SUCCESS);
    EXPECT_NE(HksGetKeyParamSet(&alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksGetKeyInfoList(ps, nullptr, &count), HKS_SUCCESS);
    EXPECT_NE(HksGetKeyInfoList(nullptr, infos, &count), HKS_SUCCESS);
    EXPECT_NE(HksGetKeyInfoList(ps, infos, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksAttestKey(nullptr, ps, &chain), HKS_SUCCESS);
    EXPECT_NE(HksAttestKey(&alias, nullptr, &chain), HKS_SUCCESS);
    EXPECT_NE(HksAttestKey(&alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksRenameKeyAlias(nullptr, ps, &newAlias), HKS_SUCCESS);
    EXPECT_NE(HksRenameKeyAlias(&oldAlias, nullptr, &newAlias), HKS_SUCCESS);
    EXPECT_NE(HksRenameKeyAlias(&oldAlias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksChangeStorageLevel(nullptr, ps, ps), HKS_SUCCESS);
    EXPECT_NE(HksChangeStorageLevel(&alias, nullptr, ps), HKS_SUCCESS);
    EXPECT_NE(HksChangeStorageLevel(&alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksSetStorage(nullptr, ps, &data), HKS_SUCCESS);
    EXPECT_NE(HksSetStorage(&alias, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksSetStorage(&alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksGetStorage(nullptr, ps, &data), HKS_SUCCESS);
    EXPECT_NE(HksGetStorage(&alias, nullptr, &data), HKS_SUCCESS);
    EXPECT_NE(HksGetStorage(&alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_EQ(HksRefreshKeyInfo(), HKS_SUCCESS); /* refresh key info works */

    HksFreeParamSet(&ps);
}

/**
 * @tc.name: HksApiNullTest003
 * @tc.desc: null/invalid-argument branches of ukey extension apis
 */
HWTEST_F(HksApiNullTest, HksApiNullTest003, TestSize.Level0)
{
    uint8_t buf[8] = { 0 };
    struct HksBlob alias = { 8, buf };
    struct HksParamSet *ps = nullptr;
    ASSERT_EQ(HksInitParamSet(&ps), HKS_SUCCESS);
    ASSERT_EQ(HksBuildParamSet(&ps), HKS_SUCCESS);
    uint32_t retry = 0;
    struct HksBlob out = { 8, buf };
    struct HksAbilityInfo ability = {};

    EXPECT_NE(HksRegisterProvider(nullptr, ps), HKS_SUCCESS);
    EXPECT_NE(HksRegisterProvider(&alias, nullptr), HKS_SUCCESS);
    EXPECT_NE(HksUnregisterProvider(nullptr, ps), HKS_SUCCESS);

    EXPECT_NE(HksQueryAbilityInfo(nullptr, ps, &ability), HKS_SUCCESS);
    EXPECT_NE(HksQueryAbilityInfo(&alias, nullptr, &ability), HKS_SUCCESS);
    EXPECT_NE(HksQueryAbilityInfo(&alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksExportProviderCertificates(nullptr, ps, nullptr), HKS_SUCCESS);
    EXPECT_NE(HksExportProviderCertificates(&alias, nullptr, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksExportCertificate(&alias, nullptr, nullptr), HKS_SUCCESS);
    EXPECT_NE(HksExportCertificate(nullptr, ps, nullptr), HKS_SUCCESS);

    struct HksExtCertInfo certInfo = {};
    EXPECT_NE(HksImportCertificate(&alias, &certInfo, ps), HKS_SUCCESS);
    EXPECT_NE(HksImportCertificate(nullptr, &certInfo, ps), HKS_SUCCESS);

    EXPECT_NE(HksAuthUkeyPin(&alias, nullptr, &retry), HKS_SUCCESS);
    EXPECT_NE(HksAuthUkeyPin(nullptr, ps, &retry), HKS_SUCCESS);
    EXPECT_NE(HksAuthUkeyPin(&alias, ps, nullptr), HKS_SUCCESS);

    int32_t statusVal = 0;
    EXPECT_NE(HksGetUkeyPinAuthState(&alias, nullptr, &statusVal), HKS_SUCCESS);
    EXPECT_NE(HksGetUkeyPinAuthState(nullptr, ps, &statusVal), HKS_SUCCESS);
    EXPECT_NE(HksGetUkeyPinAuthState(&alias, ps, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksOpenRemoteResource(nullptr, ps), HKS_SUCCESS);
    EXPECT_NE(HksOpenRemoteResource(&alias, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksCloseRemoteResource(nullptr, ps), HKS_SUCCESS);
    EXPECT_NE(HksCloseRemoteResource(&alias, nullptr), HKS_SUCCESS);

    EXPECT_NE(HksClearUkeyPinAuthState(nullptr, ps), HKS_SUCCESS);

    struct HksParamSet *propOut = nullptr;
    EXPECT_NE(HksSetOrGetRemoteProperty(HKS_EXT_PROPERTY_OPERATION_GET, nullptr, &alias, ps, &propOut),
        HKS_SUCCESS);
    EXPECT_NE(HksSetOrGetRemoteProperty(HKS_EXT_PROPERTY_OPERATION_GET, &alias, nullptr, ps, &propOut),
        HKS_SUCCESS);
    EXPECT_NE(HksSetOrGetRemoteProperty(HKS_EXT_PROPERTY_OPERATION_GET, &alias, &alias, nullptr, &propOut),
        HKS_SUCCESS);
    EXPECT_NE(HksSetOrGetRemoteProperty(HKS_EXT_PROPERTY_OPERATION_GET, &alias, &alias, ps, nullptr), HKS_SUCCESS);
    /* invalid operation value branch */
    EXPECT_NE(HksSetOrGetRemoteProperty(static_cast<enum HksExtPropertyOperation>(99), &alias, &alias, ps, &propOut),
        HKS_SUCCESS);

    EXPECT_NE(HksGetResourceId(nullptr, ps, &out), HKS_SUCCESS);
    EXPECT_NE(HksGetResourceId(&alias, nullptr, &out), HKS_SUCCESS);
    EXPECT_NE(HksGetResourceId(&alias, ps, nullptr), HKS_SUCCESS);

    HksFreeParamSet(&ps);
}

/**
 * @tc.name: HksApiNullTest004
 * @tc.desc: HksGetSdkVersion boundary and IS_KEY_ALIAS branches
 */
HWTEST_F(HksApiNullTest, HksApiNullTest004, TestSize.Level0)
{
    uint8_t smallBuf[4] = { 0 };
    /* sdkVersion null / data null */
    EXPECT_NE(HksGetSdkVersion(nullptr), HKS_SUCCESS);
    struct HksBlob badVer = { 8, nullptr };
    EXPECT_NE(HksGetSdkVersion(&badVer), HKS_SUCCESS);
    /* size too small */
    struct HksBlob smallVer = { 4, smallBuf };
    EXPECT_NE(HksGetSdkVersion(&smallVer), HKS_SUCCESS);

    /* IS_KEY_ALIAS param present and false: exercises CheckifNeedOverrideKey branch */
    uint8_t buf[8] = { 0 };
    struct HksBlob alias = { 8, buf };
    struct HksParamSet *ps = nullptr;
    ASSERT_EQ(HksInitParamSet(&ps), HKS_SUCCESS);
    struct HksParam tmpParams[] = {
        { .tag = HKS_TAG_ALGORITHM, .uint32Param = HKS_ALG_AES },
        { .tag = HKS_TAG_KEY_SIZE, .uint32Param = HKS_AES_KEY_SIZE_128 },
        { .tag = HKS_TAG_PURPOSE, .uint32Param = HKS_KEY_PURPOSE_ENCRYPT },
        { .tag = HKS_TAG_IS_KEY_ALIAS, .boolParam = false },
    };
    ASSERT_EQ(HksAddParams(ps, tmpParams, sizeof(tmpParams) / sizeof(tmpParams[0])), HKS_SUCCESS);
    ASSERT_EQ(HksBuildParamSet(&ps), HKS_SUCCESS);
    struct HksBlob in = { 8, buf };
    struct HksBlob out2 = { 8, buf };
    EXPECT_NE(HksEncrypt(&alias, ps, &in, &out2), HKS_SUCCESS);
    EXPECT_NE(HksSign(&alias, ps, &in, &out2), HKS_SUCCESS);
    EXPECT_NE(HksMac(&alias, ps, &in, &out2), HKS_SUCCESS);

    HksFreeParamSet(&ps);
}
}
