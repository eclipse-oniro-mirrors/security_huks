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

#include <gtest/gtest.h>
#include <cstdint>
#include <cstring>

#include "hks_ipc_check.h"
#include "hks_log.h"
#include "hks_mem.h"
#include "hks_param.h"
#include "hks_type.h"

using namespace testing::ext;

namespace Unittest::HksIpcCheckTest {

static const uint32_t BIG_SIZE = 0x10000; /* > MAX_PROCESS_SIZE (0xFC00) */

class HksIpcCheckTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void HksIpcCheckTest::SetUpTestCase(void) {}

void HksIpcCheckTest::TearDownTestCase(void) {}

void HksIpcCheckTest::SetUp() {}

void HksIpcCheckTest::TearDown() {}

static int32_t BuildParamSet(struct HksParamSet **paramSet)
{
    int32_t ret = HksInitParamSet(paramSet);
    if (ret != HKS_SUCCESS) {
        return ret;
    }
    ret = HksBuildParamSet(paramSet);
    if (ret != HKS_SUCCESS) {
        HksFreeParamSet(paramSet);
        return ret;
    }
    return HKS_SUCCESS;
}

static struct HksBlob MakeBigBlob(void)
{
    static uint8_t dummy = 0;
    struct HksBlob blob = { BIG_SIZE, &dummy };
    return blob;
}

static struct HksBlob MakeNormalBlob(void)
{
    static uint8_t data[8] = { 0 };
    struct HksBlob blob = { sizeof(data), data };
    return blob;
}

/**
 * @tc.name: HksIpcCheckTest.GenerateKeyOverSize
 * @tc.desc: HksCheckIpcGenerateKey with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, GenerateKeyOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    EXPECT_EQ(HksCheckIpcGenerateKey(&keyAlias, paramSet), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.ImportKeyOverSize
 * @tc.desc: HksCheckIpcImportKey with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, ImportKeyOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    struct HksBlob key = MakeNormalBlob();
    EXPECT_EQ(HksCheckIpcImportKey(&keyAlias, paramSet, &key), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.ImportWrappedKeyOverSize
 * @tc.desc: HksCheckIpcImportWrappedKey with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, ImportWrappedKeyOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    struct HksBlob wrappingKeyAlias = MakeNormalBlob();
    struct HksBlob wrappedKeyData = MakeNormalBlob();
    EXPECT_EQ(HksCheckIpcImportWrappedKey(&keyAlias, &wrappingKeyAlias, paramSet, &wrappedKeyData),
        HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.DeleteKeyOverSize
 * @tc.desc: HksCheckIpcDeleteKey with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, DeleteKeyOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    EXPECT_EQ(HksCheckIpcDeleteKey(&keyAlias, paramSet), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.ExportPublicKeyOverSize
 * @tc.desc: HksCheckIpcExportPublicKey with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, ExportPublicKeyOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    struct HksBlob key = MakeNormalBlob();
    EXPECT_EQ(HksCheckIpcExportPublicKey(&keyAlias, paramSet, &key), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.GetKeyParamSetOverSize
 * @tc.desc: HksCheckIpcGetKeyParamSet with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, GetKeyParamSetOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    EXPECT_EQ(HksCheckIpcGetKeyParamSet(&keyAlias, paramSet, paramSet), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.GetKeyParamSetOutSizeZero
 * @tc.desc: HksCheckIpcGetKeyParamSet with paramSetOut size zero
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, GetKeyParamSetOutSizeZero, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksParamSet outSet = *paramSet;
    outSet.paramSetSize = 0;
    struct HksBlob keyAlias = MakeNormalBlob();
    EXPECT_EQ(HksCheckIpcGetKeyParamSet(&keyAlias, paramSet, &outSet), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.KeyExistOverSize
 * @tc.desc: HksCheckIpcKeyExist with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, KeyExistOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    EXPECT_EQ(HksCheckIpcKeyExist(&keyAlias, paramSet), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.AgreeKeyOverSize
 * @tc.desc: HksCheckIpcAgreeKey with oversized private key
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, AgreeKeyOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob privateKey = MakeBigBlob();
    struct HksBlob peerPublicKey = MakeNormalBlob();
    struct HksBlob agreedKey = MakeNormalBlob();
    EXPECT_EQ(HksCheckIpcAgreeKey(paramSet, &privateKey, &peerPublicKey, &agreedKey), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.DeriveKeyOverSize
 * @tc.desc: HksCheckIpcDeriveKey with oversized main key
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, DeriveKeyOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob mainKey = MakeBigBlob();
    struct HksBlob derivedKey = MakeNormalBlob();
    EXPECT_EQ(HksCheckIpcDeriveKey(paramSet, &mainKey, &derivedKey), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.GetKeyInfoListCountZero
 * @tc.desc: HksCheckIpcGetKeyInfoList with zero count
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, GetKeyInfoListCountZero, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    EXPECT_EQ(HksCheckIpcGetKeyInfoList(nullptr, paramSet, 0), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.GetKeyInfoListCountTooBig
 * @tc.desc: HksCheckIpcGetKeyInfoList with oversized count
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, GetKeyInfoListCountTooBig, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    EXPECT_EQ(HksCheckIpcGetKeyInfoList(nullptr, paramSet, 4096), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.GetKeyInfoListEntryInvalid
 * @tc.desc: HksCheckIpcGetKeyInfoList with invalid entry
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, GetKeyInfoListEntryInvalid, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksKeyInfo keyInfo = { { 0, nullptr }, nullptr };
    EXPECT_EQ(HksCheckIpcGetKeyInfoList(&keyInfo, paramSet, 1), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.CertificateChainCertsNull
 * @tc.desc: HksCheckIpcCertificateChain with null certs
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, CertificateChainCertsNull, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeNormalBlob();
    struct HksCertChain certChain = { nullptr, 3 };
    EXPECT_EQ(HksCheckIpcCertificateChain(&keyAlias, paramSet, &certChain), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.CertificateChainCountTooSmall
 * @tc.desc: HksCheckIpcCertificateChain with certsCount less than min
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, CertificateChainCountTooSmall, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeNormalBlob();
    struct HksBlob certs[2] = { MakeNormalBlob(), MakeNormalBlob() };
    struct HksCertChain certChain = { certs, 2 };
    EXPECT_EQ(HksCheckIpcCertificateChain(&keyAlias, paramSet, &certChain), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.CertificateChainCountTooBig
 * @tc.desc: HksCheckIpcCertificateChain with certsCount greater than max
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, CertificateChainCountTooBig, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeNormalBlob();
    struct HksBlob certs[5] = { MakeNormalBlob(), MakeNormalBlob(), MakeNormalBlob(), MakeNormalBlob(),
        MakeNormalBlob() };
    struct HksCertChain certChain = { certs, 5 };
    EXPECT_EQ(HksCheckIpcCertificateChain(&keyAlias, paramSet, &certChain), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.CertificateChainAliasNullData
 * @tc.desc: HksCheckIpcCertificateChain with keyAlias data null
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, CertificateChainAliasNullData, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = { 1, nullptr };
    struct HksBlob certs[3] = { MakeNormalBlob(), MakeNormalBlob(), MakeNormalBlob() };
    struct HksCertChain certChain = { certs, 3 };
    EXPECT_EQ(HksCheckIpcCertificateChain(&keyAlias, paramSet, &certChain), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.RenameKeyAliasOverSize
 * @tc.desc: HksCheckIpcRenameKeyAlias with oversized old alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, RenameKeyAliasOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob oldKeyAlias = MakeBigBlob();
    struct HksBlob newKeyAlias = MakeNormalBlob();
    EXPECT_EQ(HksCheckIpcRenameKeyAlias(&oldKeyAlias, paramSet, &newKeyAlias), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.ChangeStorageLevelOverSize
 * @tc.desc: HksCheckIpcChangeStorageLevel with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, ChangeStorageLevelOverSize, TestSize.Level0)
{
    struct HksParamSet *srcParamSet = nullptr;
    struct HksParamSet *destParamSet = nullptr;
    ASSERT_EQ(BuildParamSet(&srcParamSet), HKS_SUCCESS);
    ASSERT_EQ(BuildParamSet(&destParamSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    EXPECT_EQ(HksCheckIpcChangeStorageLevel(&keyAlias, srcParamSet, destParamSet), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&srcParamSet);
    HksFreeParamSet(&destParamSet);
}

/**
 * @tc.name: HksIpcCheckTest.WrapKeyOverSize
 * @tc.desc: HksCheckIpcWrapKey with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, WrapKeyOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    struct HksBlob wrappedKey = MakeNormalBlob();
    EXPECT_EQ(HksCheckIpcWrapKey(&keyAlias, paramSet, &wrappedKey), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.UnwrapKeyOverSize
 * @tc.desc: HksCheckIpcUnwrapKey with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, UnwrapKeyOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    struct HksBlob wrappedKey = MakeNormalBlob();
    EXPECT_EQ(HksCheckIpcUnwrapKey(&keyAlias, paramSet, &wrappedKey), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.SetStorageOverSize
 * @tc.desc: HksCheckIpcSetStorage with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, SetStorageOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    struct HksBlob data = MakeNormalBlob();
    EXPECT_EQ(HksCheckIpcSetStorage(&keyAlias, paramSet, &data), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.GetStorageOverSize
 * @tc.desc: HksCheckIpcGetStorage with oversized alias
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, GetStorageOverSize, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = MakeBigBlob();
    EXPECT_EQ(HksCheckIpcGetStorage(&keyAlias, paramSet), HKS_ERROR_INVALID_ARGUMENT);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.GetKeyInfoListAliasOverflow
 * @tc.desc: HksCheckIpcGetKeyInfoList with huge alias size triggers addition overflow
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, GetKeyInfoListAliasOverflow, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksParamSet *infoParamSet = nullptr;
    ASSERT_EQ(BuildParamSet(&infoParamSet), HKS_SUCCESS);

    uint8_t dummy = 0;
    struct HksBlob hugeAlias = { UINT32_MAX, &dummy };
    struct HksKeyInfo keyInfo = { hugeAlias, infoParamSet };
    EXPECT_EQ(HksCheckIpcGetKeyInfoList(&keyInfo, paramSet, 1), HKS_ERROR_INVALID_ARGUMENT);

    HksFreeParamSet(&infoParamSet);
    HksFreeParamSet(&paramSet);
}

/**
 * @tc.name: HksIpcCheckTest.CertificateChainCertOverflow
 * @tc.desc: HksCheckIpcCertificateChain with huge cert size triggers addition overflow
 * @tc.type: FUNC
 */
HWTEST_F(HksIpcCheckTest, CertificateChainCertOverflow, TestSize.Level0)
{
    struct HksParamSet *paramSet = nullptr;
    ASSERT_EQ(BuildParamSet(&paramSet), HKS_SUCCESS);
    struct HksBlob keyAlias = { 4, (uint8_t *)"key" };

    uint8_t dummy = 0;
    struct HksBlob hugeCert = { UINT32_MAX, &dummy };
    struct HksBlob certs[3] = { hugeCert, hugeCert, hugeCert };
    struct HksCertChain certChain = { certs, 3 };
    EXPECT_EQ(HksCheckIpcCertificateChain(&keyAlias, paramSet, &certChain), HKS_ERROR_INVALID_ARGUMENT);

    HksFreeParamSet(&paramSet);
}

} // namespace Unittest::HksIpcCheckTest