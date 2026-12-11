/*
 * Copyright (c) 2023-2023 Huawei Device Co., Ltd.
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

#include "hks_client_service_adapter_test.h"

#include <gtest/gtest.h>
#include <string>

#include "file_ex.h"
#include "hks_client_service_adapter.h"
#include "hks_crypto_hal.h"
#include "hks_log.h"
#include "hks_mem.h"
#include "hks_param.h"
#include "hks_type_inner.h"

using namespace testing::ext;
namespace Unittest::HksClientServiceAdapterTest {
class HksClientServiceAdapterTest : public testing::Test {
public:
    static void SetUpTestCase(void);

    static void TearDownTestCase(void);

    void SetUp();

    void TearDown();
};

void HksClientServiceAdapterTest::SetUpTestCase(void)
{
}

void HksClientServiceAdapterTest::TearDownTestCase(void)
{
}

void HksClientServiceAdapterTest::SetUp()
{
}

void HksClientServiceAdapterTest::TearDown()
{
}

/**
 * @tc.name: HksClientServiceAdapterTest.HksClientServiceAdapterTest001
 * @tc.desc: tdd HksClientServiceAdapterTest001, function is TranslateFromX509PublicKey
 * @tc.type: FUNC
 */
HWTEST_F(HksClientServiceAdapterTest, HksClientServiceAdapterTest001, TestSize.Level0)
{
    HKS_LOG_I("enter HksClientServiceAdapterTest001");
    int32_t ret = TranslateFromX509PublicKey(HKS_ALG_RSA, nullptr, nullptr);
    ASSERT_EQ(ret, HKS_ERROR_INVALID_ARGUMENT) << "HksClientServiceAdapterTest001 failed, ret = " << ret;

    HksBlob *x509Key = reinterpret_cast<HksBlob *>(HksMalloc(sizeof(HksBlob)));
    x509Key->data = nullptr;
    ASSERT_EQ(x509Key == nullptr, false) << "x509Key malloc failed.";
    ret = TranslateFromX509PublicKey(HKS_ALG_RSA, x509Key, nullptr);
    ASSERT_EQ(ret, HKS_ERROR_INVALID_ARGUMENT) << "HksClientServiceAdapterTest001 failed, ret = " << ret;

    x509Key->data = reinterpret_cast<uint8_t *>(HksMalloc(sizeof(HksBlob)));
    ASSERT_EQ(x509Key->data == nullptr, false) << "malloc failed.";
    x509Key->size = 0;
    ret = TranslateFromX509PublicKey(HKS_ALG_RSA, x509Key, nullptr);
    ASSERT_EQ(ret, HKS_ERROR_INVALID_ARGUMENT) << "HksClientServiceAdapterTest001 failed, ret = " << ret;

    x509Key->size = sizeof(HksBlob);
    ret = TranslateFromX509PublicKey(HKS_ALG_RSA, x509Key, nullptr);
    ASSERT_EQ(ret, HKS_ERROR_INVALID_ARGUMENT) << "HksClientServiceAdapterTest001 failed, ret = " << ret;
    HKS_FREE(x509Key->data);
    HKS_FREE(x509Key);
}

/**
 * @tc.name: HksClientServiceAdapterTest.HksClientServiceAdapterTest002
 * @tc.desc: tdd HksClientServiceAdapterTest002, function is TranslateToX509PublicKey
 * @tc.type: FUNC
 */
HWTEST_F(HksClientServiceAdapterTest, HksClientServiceAdapterTest002, TestSize.Level0)
{
    HKS_LOG_I("enter HksClientServiceAdapterTest002");
    int32_t ret = TranslateToX509PublicKey(nullptr, nullptr);
    ASSERT_EQ(ret, HKS_ERROR_INVALID_ARGUMENT) << "HksClientServiceAdapterTest002 failed, ret = " << ret;

    HksBlob *pubKey = reinterpret_cast<HksBlob *>(HksMalloc(sizeof(HksBlob)));
    pubKey->data = nullptr;
    ASSERT_EQ(pubKey == nullptr, false) << "pubKey malloc failed.";
    ret = TranslateToX509PublicKey(pubKey, nullptr);
    ASSERT_EQ(ret, HKS_ERROR_INVALID_ARGUMENT) << "HksClientServiceAdapterTest002 failed, ret = " << ret;

    pubKey->data = reinterpret_cast<uint8_t *>(HksMalloc(sizeof(HksBlob)));
    ASSERT_EQ(pubKey->data == nullptr, false) << "malloc failed.";
    pubKey->size = 0;
    ret = TranslateToX509PublicKey(pubKey, nullptr);
    ASSERT_EQ(ret, HKS_ERROR_INVALID_ARGUMENT) << "HksClientServiceAdapterTest002 failed, ret = " << ret;

    pubKey->size = sizeof(HksBlob);
    ret = TranslateToX509PublicKey(pubKey, nullptr);
    ASSERT_EQ(ret, HKS_ERROR_INVALID_ARGUMENT) << "HksClientServiceAdapterTest002 failed, ret = " << ret;

    ret = TranslateToX509PublicKey(pubKey, pubKey);
    ASSERT_EQ(ret, HKS_ERROR_INVALID_ARGUMENT) << "HksClientServiceAdapterTest002 failed, ret = " << ret;

    HKS_FREE(pubKey->data);
    HKS_FREE(pubKey);
}

/**
 * @tc.name: HksClientServiceAdapterTest003
 * @tc.desc: TranslateToX509PublicKey corrupted size fields
 */
HWTEST_F(HksClientServiceAdapterTest, HksClientServiceAdapterTest003, TestSize.Level0)
{
    uint8_t buf[64] = { 0 };
    struct HksPubKeyInfo *info = (struct HksPubKeyInfo *)buf;
    info->keyAlg = HKS_ALG_RSA;
    info->keySize = 512;
    info->nOrXSize = 8;
    info->eOrYSize = 8;
    struct HksBlob pubKey = { sizeof(struct HksPubKeyInfo) + 16, buf };
    struct HksBlob x509Key = { 0, nullptr };

    /* nOrXSize exceeds remaining data */
    info->nOrXSize = 32;
    EXPECT_EQ(TranslateToX509PublicKey(&pubKey, &x509Key), HKS_ERROR_INVALID_ARGUMENT);
    info->nOrXSize = 8;
    /* eOrYSize exceeds remaining data */
    info->eOrYSize = 32;
    EXPECT_EQ(TranslateToX509PublicKey(&pubKey, &x509Key), HKS_ERROR_INVALID_ARGUMENT);
    info->eOrYSize = 8;
}

/**
 * @tc.name: HksClientServiceAdapterTest004
 * @tc.desc: TranslateToX509PublicKeySwitchAlg per-alg branches with synthetic material
 */
HWTEST_F(HksClientServiceAdapterTest, HksClientServiceAdapterTest004, TestSize.Level0)
{
    uint8_t buf[80] = { 0 };
    struct HksBlob x509Key = { 0, nullptr };
    struct HksPubKeyInfo *info = (struct HksPubKeyInfo *)buf;
    uint8_t *mat = buf + sizeof(struct HksPubKeyInfo);
    for (uint32_t i = 0; i < 32; i++) {
        mat[i] = (uint8_t)(i + 1);
    }

    /* ECC with unsupported keySize -> GetEccNid fails */
    info->keyAlg = HKS_ALG_ECC;
    info->keySize = 999;
    info->nOrXSize = 16;
    info->eOrYSize = 16;
    struct HksBlob pubEcc = { sizeof(struct HksPubKeyInfo) + 32, buf };
    EXPECT_NE(TranslateToX509PublicKey(&pubEcc, &x509Key), HKS_SUCCESS);

    /* SM2 with unsupported keySize */
    info->keyAlg = HKS_ALG_SM2;
    EXPECT_NE(TranslateToX509PublicKey(&pubEcc, &x509Key), HKS_SUCCESS);

    /* DH with unsupported keySize -> GetDhNid fails */
    info->keyAlg = HKS_ALG_DH;
    EXPECT_NE(TranslateToX509PublicKey(&pubEcc, &x509Key), HKS_SUCCESS);

    /* DSA path with short material */
    info->keyAlg = HKS_ALG_DSA;
    EXPECT_NE(TranslateToX509PublicKey(&pubEcc, &x509Key), HKS_SUCCESS);

    /* Curve25519 path (32-byte material): synthetic material converts fine */
    info->keyAlg = HKS_ALG_X25519;
    info->nOrXSize = 32;
    info->eOrYSize = 0;
    struct HksBlob pubX = { sizeof(struct HksPubKeyInfo) + 32, buf };
    EXPECT_EQ(TranslateToX509PublicKey(&pubX, &x509Key), HKS_SUCCESS);

    /* RSA path with valid-looking n/e: converts fine */
    info->keyAlg = HKS_ALG_RSA;
    info->nOrXSize = 16;
    info->eOrYSize = 16;
    EXPECT_EQ(TranslateToX509PublicKey(&pubEcc, &x509Key), HKS_SUCCESS);

    /* unknown alg -> default branch */
    info->keyAlg = (enum HksKeyAlg)0x9999;
    EXPECT_EQ(TranslateToX509PublicKey(&pubEcc, &x509Key), HKS_ERROR_INVALID_ARGUMENT);
}

/**
 * @tc.name: HksClientServiceAdapterTest005
 * @tc.desc: TranslateFromX509PublicKey invalid input branches
 */
HWTEST_F(HksClientServiceAdapterTest, HksClientServiceAdapterTest005, TestSize.Level0)
{
    uint8_t buf[64] = { 0 };
    struct HksBlob out = { 0, nullptr };
    EXPECT_EQ(TranslateFromX509PublicKey(HKS_ALG_RSA, nullptr, &out), HKS_ERROR_INVALID_ARGUMENT);
    struct HksBlob bad = { 8, nullptr };
    EXPECT_EQ(TranslateFromX509PublicKey(HKS_ALG_RSA, &bad, &out), HKS_ERROR_INVALID_ARGUMENT);
    struct HksBlob small = { 8, buf };
    EXPECT_EQ(TranslateFromX509PublicKey(HKS_ALG_RSA, &small, nullptr), HKS_ERROR_INVALID_ARGUMENT);
    /* garbage x509 data -> d2i_PUBKEY fails */
    EXPECT_EQ(TranslateFromX509PublicKey(HKS_ALG_RSA, &small, &out), HKS_ERROR_INVALID_ARGUMENT);
}

/**
 * @tc.name: HksClientServiceAdapterTest006
 * @tc.desc: MlDsa/MlKem inner-format translate invalid inputs
 */
HWTEST_F(HksClientServiceAdapterTest, HksClientServiceAdapterTest006, TestSize.Level0)
{
    uint8_t buf[64] = { 0 };
    struct HksBlob key = { 32, buf };
    struct HksBlob out = { 0, nullptr };
    struct HksParamSet *ps = nullptr;
    ASSERT_EQ(HksInitParamSet(&ps), HKS_SUCCESS);
    ASSERT_EQ(HksBuildParamSet(&ps), HKS_SUCCESS);

    EXPECT_NE(TranslateToInnerMlDsaFormat(nullptr, &key, &out), HKS_SUCCESS);
    EXPECT_NE(TranslateToInnerMlDsaFormat(ps, nullptr, &out), HKS_SUCCESS);
    EXPECT_NE(TranslateToInnerMlDsaFormat(ps, &key, nullptr), HKS_SUCCESS);

    EXPECT_NE(TranslateToInnerMlKemFormat(nullptr, &key, &out), HKS_SUCCESS);
    EXPECT_NE(TranslateToInnerMlKemFormat(ps, nullptr, &out), HKS_SUCCESS);
    EXPECT_NE(TranslateToInnerMlKemFormat(ps, &key, nullptr), HKS_SUCCESS);

    HksFreeParamSet(&ps);
}
}