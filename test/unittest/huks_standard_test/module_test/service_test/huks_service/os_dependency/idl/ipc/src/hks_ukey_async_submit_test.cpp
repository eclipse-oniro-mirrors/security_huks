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

#include "hks_ukey_async_submit.h"
#include "hks_log.h"
#include "huks_service_ipc_interface_code.h"
#include <cstring>
#include "hks_param.h"
#include "hks_template.h"

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace Hks {
class HksUkeyAsyncSubmitTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void HksUkeyAsyncSubmitTest::SetUpTestCase(void)
{
}

void HksUkeyAsyncSubmitTest::TearDownTestCase(void)
{
}

void HksUkeyAsyncSubmitTest::SetUp()
{
}

void HksUkeyAsyncSubmitTest::TearDown()
{
}

/**
 * @tc.name: HksUkeyAsyncSubmitTest.IsUkeyStandardMsgCodeNonUkey
 * @tc.desc: tdd HksIsUkeyStandardMsgCode with non-standard codes returns false
 * @tc.type: FUNC
 */
HWTEST_F(HksUkeyAsyncSubmitTest, IsUkeyStandardMsgCodeNonUkey, TestSize.Level0)
{
    HKS_LOG_I("enter IsUkeyStandardMsgCodeNonUkey");
    struct HksBlob srcData = { 0, nullptr };
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_SIGN, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_VERIFY, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_EXT_AUTH_UKEY_PIN, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_MAX, srcData));
}

/**
 * @tc.name: HksUkeyAsyncSubmitTest.IsUkeyStandardMsgCodeEmptyData
 * @tc.desc: tdd HksIsUkeyStandardMsgCode with standard codes but empty srcData returns false
 * @tc.type: FUNC
 */
HWTEST_F(HksUkeyAsyncSubmitTest, IsUkeyStandardMsgCodeEmptyData, TestSize.Level0)
{
    HKS_LOG_I("enter IsUkeyStandardMsgCodeEmptyData");
    struct HksBlob srcData = { 0, nullptr };
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_GEN_KEY, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_EXPORT_PUBLIC_KEY, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_IMPORT_WRAPPED_KEY, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_INIT, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_UPDATE, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_FINISH, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_ABORT, srcData));
}
static void AppendBlob(uint8_t *buf, uint32_t &off, const uint8_t *data, uint32_t len)
{
    uint32_t aligned = ALIGN_SIZE(len);
    (void)memcpy(buf + off, &len, sizeof(uint32_t));
    off += sizeof(uint32_t);
    if (len > 0 && data != nullptr) {
        (void)memcpy(buf + off, data, len);
    }
    off += aligned;
}

static void AppendU32(uint8_t *buf, uint32_t &off, uint32_t v)
{
    (void)memcpy(buf + off, &v, sizeof(uint32_t));
    off += sizeof(uint32_t);
}

static void AppendParamSet(uint8_t *buf, uint32_t &off, struct HksParamSet *paramSet)
{
    (void)memcpy(buf + off, paramSet, paramSet->paramSetSize);
    off += paramSet->paramSetSize;
}

static uint32_t BuildSrcData(uint8_t *buf, uint32_t blobCount, uint32_t u32Count)
{
    struct HksParamSet *paramSet = nullptr;
    (void)HksInitParamSet(&paramSet);
    (void)HksBuildParamSet(&paramSet);
    uint32_t off = 0;
    uint8_t alias[3] = { 'k', 'e', 'y' };
    for (uint32_t i = 0; i < blobCount; ++i) {
        AppendBlob(buf, off, alias, sizeof(alias));
    }
    for (uint32_t i = 0; i < u32Count; ++i) {
        AppendU32(buf, off, 0);
    }
    AppendParamSet(buf, off, paramSet);
    HksFreeParamSet(&paramSet);
    return off;
}

/**
 * @tc.name: HksUkeyAsyncSubmitTest.ParseGenKeyValidData
 * @tc.desc: parse GEN_KEY with a well-formed [blob][paramSet] buffer
 * @tc.type: FUNC
 */
HWTEST_F(HksUkeyAsyncSubmitTest, ParseGenKeyValidData, TestSize.Level0)
{
    HKS_LOG_I("enter ParseGenKeyValidData");
    uint8_t buf[512] = { 0 };
    uint32_t size = BuildSrcData(buf, 1, 0);
    struct HksBlob srcData = { size, buf };
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_GEN_KEY, srcData));
}

/**
 * @tc.name: HksUkeyAsyncSubmitTest.ParseExportPublicKeyValidData
 * @tc.desc: parse EXPORT_PUBLIC_KEY with [blob][u32][paramSet] layout
 * @tc.type: FUNC
 */
HWTEST_F(HksUkeyAsyncSubmitTest, ParseExportPublicKeyValidData, TestSize.Level0)
{
    HKS_LOG_I("enter ParseExportPublicKeyValidData");
    uint8_t buf[512] = { 0 };
    uint32_t size = BuildSrcData(buf, 1, 1);
    struct HksBlob srcData = { size, buf };
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_EXPORT_PUBLIC_KEY, srcData));
}

/**
 * @tc.name: HksUkeyAsyncSubmitTest.ParseImportWrappedKeyValidData
 * @tc.desc: parse IMPORT_WRAPPED_KEY with [blob][blob][paramSet] layout
 * @tc.type: FUNC
 */
HWTEST_F(HksUkeyAsyncSubmitTest, ParseImportWrappedKeyValidData, TestSize.Level0)
{
    HKS_LOG_I("enter ParseImportWrappedKeyValidData");
    uint8_t buf[512] = { 0 };
    uint32_t size = BuildSrcData(buf, 2, 0);
    struct HksBlob srcData = { size, buf };
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_IMPORT_WRAPPED_KEY, srcData));
}

/**
 * @tc.name: HksUkeyAsyncSubmitTest.ParseTooShortData
 * @tc.desc: parse with remain < sizeof(uint32_t) and truncated blob
 * @tc.type: FUNC
 */
HWTEST_F(HksUkeyAsyncSubmitTest, ParseTooShortData, TestSize.Level0)
{
    HKS_LOG_I("enter ParseTooShortData");
    uint8_t buf[4] = { 0 };
    struct HksBlob shortData = { 2, buf };
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_GEN_KEY, shortData));

    // blob length exceeds remaining bytes -> SkipBlobInRaw bounds failure
    uint8_t buf2[16] = { 0 };
    uint32_t bigLen = 0x1000;
    (void)memcpy(buf2, &bigLen, sizeof(uint32_t));
    struct HksBlob truncated = { sizeof(buf2), buf2 };
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_GEN_KEY, truncated));
}

/**
 * @tc.name: HksUkeyAsyncSubmitTest.ParseParamSetHeaderOverflow
 * @tc.desc: parse with a corrupted paramSet header (paramSetSize overflow)
 * @tc.type: FUNC
 */
HWTEST_F(HksUkeyAsyncSubmitTest, ParseParamSetHeaderOverflow, TestSize.Level0)
{
    HKS_LOG_I("enter ParseParamSetHeaderOverflow");
    uint8_t buf[64] = { 0 };
    uint32_t off = 0;
    uint8_t alias[3] = { 'a', 'b', 'c' };
    AppendBlob(buf, off, alias, sizeof(alias));
    // place a bogus paramSet header with huge paramSetSize
    struct HksParamSet bogus = { 0 };
    bogus.paramSetSize = 0xfffffff0;
    (void)memcpy(buf + off, &bogus, sizeof(bogus));
    off += sizeof(bogus);
    struct HksBlob srcData = { off, buf };
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_GEN_KEY, srcData));
}

/**
 * @tc.name: HksUkeyAsyncSubmitTest.ParseThreeStageData
 * @tc.desc: parse INIT/UPDATE/FINISH/ABORT via wrapper paramSet
 * @tc.type: FUNC
 */
HWTEST_F(HksUkeyAsyncSubmitTest, ParseThreeStageData, TestSize.Level0)
{
    HKS_LOG_I("enter ParseThreeStageData");
    struct HksParamSet *wrapper = nullptr;
    (void)HksInitParamSet(&wrapper);
    (void)HksBuildParamSet(&wrapper);
    uint8_t buf[512] = { 0 };
    (void)memcpy(buf, wrapper, wrapper->paramSetSize);
    struct HksBlob srcData = { wrapper->paramSetSize, buf };
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_INIT, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_UPDATE, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_FINISH, srcData));
    EXPECT_FALSE(HksIsUkeyStandardMsgCode(HKS_MSG_ABORT, srcData));
    HksFreeParamSet(&wrapper);
}

} // namespace Hks
} // namespace Security
} // namespace OHOS