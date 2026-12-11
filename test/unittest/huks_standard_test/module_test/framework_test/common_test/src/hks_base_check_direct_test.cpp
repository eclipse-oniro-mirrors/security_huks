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

#include "hks_base_check_direct_test.h"

#include <gtest/gtest.h>

#include "file_ex.h"
#include "hks_base_check.h"
#include "hks_cmd_id.h"
#include "hks_log.h"
#include "hks_mem.h"
#include "hks_param.h"
#include "hks_type.h"

using namespace testing::ext;
namespace Unittest::HksBaseCheckDirectTest {
class HksBaseCheckDirectTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void HksBaseCheckDirectTest::SetUpTestCase(void) {}
void HksBaseCheckDirectTest::TearDownTestCase(void) {}
void HksBaseCheckDirectTest::SetUp(void) {}
void HksBaseCheckDirectTest::TearDown(void) {}

static struct ParamsValues MakeValues(uint32_t keyLen, uint32_t purpose, uint32_t padding, uint32_t digest,
    uint32_t mode)
{
    struct ParamsValues v = {};
    v.keyLen.needCheck = false;
    v.purpose.needCheck = true;
    v.purpose.value = purpose;
    v.padding.needCheck = true;
    v.padding.value = padding;
    v.digest.needCheck = true;
    v.digest.value = digest;
    v.mode.needCheck = true;
    v.mode.value = mode;
    return v;
}

/**
 * @tc.name: HksBaseCheckDirectTest001
 * @tc.desc: HksCheckGenKeyMutableParams padding/mode/digest combinations
 */
HWTEST_F(HksBaseCheckDirectTest, HksBaseCheckDirectTest001, TestSize.Level0)
{
    /* AES GCM with padding PKCS7: unsupported combination */
    struct ParamsValues aes = MakeValues(HKS_AES_KEY_SIZE_128, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_PKCS7, HKS_DIGEST_NONE, HKS_MODE_GCM);
    EXPECT_NE(HksCheckGenKeyMutableParams(HKS_ALG_AES, &aes), HKS_SUCCESS);

    /* AES ECB with padding NONE */
    struct ParamsValues aes2 = MakeValues(HKS_AES_KEY_SIZE_128, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_ECB);
    EXPECT_EQ(HksCheckGenKeyMutableParams(HKS_ALG_AES, &aes2), HKS_SUCCESS);

    /* AES CBC with padding NONE */
    struct ParamsValues aes3 = MakeValues(HKS_AES_KEY_SIZE_128, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_CBC);
    EXPECT_EQ(HksCheckGenKeyMutableParams(HKS_ALG_AES, &aes3), HKS_SUCCESS);

    /* AES CTR with padding NONE (non-block mode) */
    struct ParamsValues aes4 = MakeValues(HKS_AES_KEY_SIZE_128, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_CTR);
    EXPECT_EQ(HksCheckGenKeyMutableParams(HKS_ALG_AES, &aes4), HKS_SUCCESS);

    /* SM4 ECB with padding NONE */
    struct ParamsValues sm41 = MakeValues(HKS_SM4_KEY_SIZE_128, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_ECB);
    EXPECT_EQ(HksCheckGenKeyMutableParams(HKS_ALG_SM4, &sm41), HKS_SUCCESS);

    /* SM4 CBC with padding NONE */
    struct ParamsValues sm42 = MakeValues(HKS_SM4_KEY_SIZE_128, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_CBC);
    EXPECT_EQ(HksCheckGenKeyMutableParams(HKS_ALG_SM4, &sm42), HKS_SUCCESS);

    /* SM4 CTR */
    struct ParamsValues sm43 = MakeValues(HKS_SM4_KEY_SIZE_128, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_CTR);
    EXPECT_EQ(HksCheckGenKeyMutableParams(HKS_ALG_SM4, &sm43), HKS_SUCCESS);

    /* SM4 OFB */
    struct ParamsValues sm44 = MakeValues(HKS_SM4_KEY_SIZE_128, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_OFB);
    EXPECT_EQ(HksCheckGenKeyMutableParams(HKS_ALG_SM4, &sm44), HKS_SUCCESS);

    /* DES ECB */
    struct ParamsValues des1 = MakeValues(HKS_DES_KEY_SIZE_64, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_ECB);
    EXPECT_EQ(HksCheckGenKeyMutableParams(HKS_ALG_DES, &des1), HKS_SUCCESS);

    /* 3DES ECB */
    struct ParamsValues des3 = MakeValues(HKS_3DES_KEY_SIZE_128, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_ECB);
    EXPECT_EQ(HksCheckGenKeyMutableParams(HKS_ALG_3DES, &des3), HKS_SUCCESS);

    /* RSA PSS with digest SHA256 */
    struct ParamsValues rsa1 = MakeValues(HKS_RSA_KEY_SIZE_2048, HKS_KEY_PURPOSE_SIGN,
        HKS_PADDING_PSS, HKS_DIGEST_SHA256, HKS_MODE_ECB);
    EXPECT_EQ(HksCheckGenKeyMutableParams(HKS_ALG_RSA, &rsa1), HKS_SUCCESS);

    /* RSA with invalid padding -> padding.isAbsent style branch */
    struct ParamsValues rsa2 = MakeValues(HKS_RSA_KEY_SIZE_2048, HKS_KEY_PURPOSE_SIGN,
        0xFFFF, HKS_DIGEST_SHA256, HKS_MODE_ECB);
    EXPECT_NE(HksCheckGenKeyMutableParams(HKS_ALG_RSA, &rsa2), HKS_SUCCESS);
}

/**
 * @tc.name: HksBaseCheckDirectTest002
 * @tc.desc: HksCheckSignature size boundary branches
 */
HWTEST_F(HksBaseCheckDirectTest, HksBaseCheckDirectTest002, TestSize.Level0)
{
    uint8_t buf[512] = { 0 };

    /* ECC signature smaller than minimum */
    struct HksBlob small = { 8, buf };
    EXPECT_NE(HksCheckSignature(HKS_CMD_ID_SIGN, HKS_ALG_ECC, HKS_ECC_KEY_SIZE_256, &small), HKS_SUCCESS);
    /* ECC signature larger than minimum: accepted by current impl */
    struct HksBlob big = { 512, buf };
    EXPECT_EQ(HksCheckSignature(HKS_CMD_ID_SIGN, HKS_ALG_ECC, HKS_ECC_KEY_SIZE_256, &big), HKS_SUCCESS);
    /* RSA verify: signature smaller than keySize/8 */
    struct HksBlob rsaSmall = { 8, buf };
    EXPECT_NE(HksCheckSignature(HKS_CMD_ID_SIGN, HKS_ALG_RSA, HKS_RSA_KEY_SIZE_2048, &rsaSmall), HKS_SUCCESS);
    /* RSA signature larger than keySize/8: accepted by current impl on SIGN */
    EXPECT_EQ(HksCheckSignature(HKS_CMD_ID_SIGN, HKS_ALG_RSA, HKS_RSA_KEY_SIZE_2048, &big), HKS_SUCCESS);
    /* Ed25519 signature size wrong */
    struct HksBlob ed = { 16, buf };
    EXPECT_NE(HksCheckSignature(HKS_CMD_ID_SIGN, HKS_ALG_ED25519, 0, &ed), HKS_SUCCESS);
}

/**
 * @tc.name: HksBaseCheckDirectTest003
 * @tc.desc: HksCheckCipherData size/mode branches
 */
HWTEST_F(HksBaseCheckDirectTest, HksBaseCheckDirectTest003, TestSize.Level0)
{
    uint8_t buf[64] = { 0 };
    struct HksBlob in = { 17, buf }; /* not block-aligned */
    struct HksBlob out = { 64, buf };

    /* AES CBC no padding with unaligned input */
    struct ParamsValues v = MakeValues(HKS_AES_KEY_SIZE_128, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_CBC);
    EXPECT_NE(HksCheckCipherData(HKS_CMD_ID_ENCRYPT, HKS_ALG_AES, &v, &in, &out), HKS_SUCCESS);

    /* AES ECB no padding with unaligned input */
    v.mode.value = HKS_MODE_ECB;
    EXPECT_NE(HksCheckCipherData(HKS_CMD_ID_ENCRYPT, HKS_ALG_AES, &v, &in, &out), HKS_SUCCESS);

    /* AES CBC PKCS7: output smaller than input+padding */
    v.mode.value = HKS_MODE_CBC;
    v.padding.value = HKS_PADDING_PKCS7;
    struct HksBlob outSmall = { 8, buf };
    EXPECT_NE(HksCheckCipherData(HKS_CMD_ID_ENCRYPT, HKS_ALG_AES, &v, &in, &outSmall), HKS_SUCCESS);

    /* RSA no padding: input size overflow branches */
    struct ParamsValues rv = MakeValues(HKS_RSA_KEY_SIZE_2048, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_ECB);
    EXPECT_NE(HksCheckCipherData(HKS_CMD_ID_ENCRYPT, HKS_ALG_RSA, &rv, &in, &out), HKS_SUCCESS);

    /* RSA OAEP with digest NONE -> invalid */
    rv.padding.value = HKS_PADDING_OAEP;
    rv.digest.value = HKS_DIGEST_NONE;
    EXPECT_NE(HksCheckCipherData(HKS_CMD_ID_ENCRYPT, HKS_ALG_RSA, &rv, &in, &out), HKS_SUCCESS);

    /* RSA OAEP with SHA1 and small key (544) -> keySize too small */
    struct ParamsValues ro = MakeValues(544, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_OAEP, HKS_DIGEST_SHA1, HKS_MODE_ECB);
    EXPECT_NE(HksCheckCipherData(HKS_CMD_ID_ENCRYPT, HKS_ALG_RSA, &ro, &in, &out), HKS_SUCCESS);

    /* RSA OAEP with SHA256 and 2048 key: valid size path (in too big for 2048-no-pad but different branch) */
    struct ParamsValues ro2 = MakeValues(HKS_RSA_KEY_SIZE_2048, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_OAEP, HKS_DIGEST_SHA256, HKS_MODE_ECB);
    EXPECT_NE(HksCheckCipherData(HKS_CMD_ID_ENCRYPT, HKS_ALG_RSA, &ro2, &in, &out), HKS_SUCCESS);
}

/**
 * @tc.name: HksBaseCheckDirectTest004
 * @tc.desc: HksCheckUserAuthParams combination branches
 */
HWTEST_F(HksBaseCheckDirectTest, HksBaseCheckDirectTest004, TestSize.Level0)
{
    struct HksParam ua = {};
    ua.tag = HKS_TAG_USER_AUTH_TYPE;

    struct HksParam atl = {};
    atl.tag = HKS_TAG_AUTH_TIMEOUT;

    /* fingerprint only, always-valid access */
    ua.uint32Param = HKS_USER_AUTH_TYPE_FINGERPRINT;
    atl.uint32Param = 1;
    EXPECT_EQ(HksCheckUserAuthParams(&ua, HKS_AUTH_ACCESS_ALWAYS_VALID,
        HKS_CHALLENGE_TYPE_NORMAL, &atl), HKS_SUCCESS);

    /* pin with challenge type custom and zero timeout */
    ua.uint32Param = HKS_USER_AUTH_TYPE_PIN;
    atl.uint32Param = 0;
    EXPECT_NE(HksCheckUserAuthParams(&ua, HKS_AUTH_ACCESS_INVALID_CLEAR_PASSWORD,
        HKS_CHALLENGE_TYPE_CUSTOM, &atl), HKS_SUCCESS);

    /* face + valid access type */
    ua.uint32Param = HKS_USER_AUTH_TYPE_FACE;
    atl.uint32Param = 1;
    EXPECT_EQ(HksCheckUserAuthParams(&ua, HKS_AUTH_ACCESS_ALWAYS_VALID,
        HKS_CHALLENGE_TYPE_NORMAL, &atl), HKS_SUCCESS);

    /* TUI PIN user auth type: accepted with always-valid */
    ua.uint32Param = HKS_USER_AUTH_TYPE_TUI_PIN;
    EXPECT_EQ(HksCheckUserAuthParams(&ua, HKS_AUTH_ACCESS_ALWAYS_VALID,
        HKS_CHALLENGE_TYPE_NORMAL, &atl), HKS_SUCCESS);

    /* invalid auth access type */
    ua.uint32Param = HKS_USER_AUTH_TYPE_PIN;
    EXPECT_NE(HksCheckUserAuthParams(&ua, 0xFFFFFFFF,
        HKS_CHALLENGE_TYPE_NORMAL, &atl), HKS_SUCCESS);

    /* import purpose with decrypt missing: accepted for AES-GCM in current impl */
    struct ParamsValues iv = MakeValues(HKS_AES_KEY_SIZE_128, HKS_KEY_PURPOSE_ENCRYPT,
        HKS_PADDING_NONE, HKS_DIGEST_NONE, HKS_MODE_GCM);
    EXPECT_EQ(CheckImportMutableParams(HKS_ALG_AES, &iv), HKS_SUCCESS);
}
}
