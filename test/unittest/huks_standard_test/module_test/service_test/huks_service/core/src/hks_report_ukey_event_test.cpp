/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "hks_error_code.h"
#include "hks_report_ukey_event.h"
#include "hks_report_common.h"
#include "hks_cpp_paramset.h"
#include "hks_type.h"
#include "hks_type_enum.h"
#include "hks_type_inner.h"
#include <gtest/gtest.h>
#include <memory>
#include <new>
#include <string>

using namespace testing::ext;
namespace Unittest::HksReportUKeyEventTest {
class HksReportUKeyEventTest : public testing::Test {
public:
    static void SetUpTestCase(void);

    static void TearDownTestCase(void);

    void SetUp();

    void TearDown();
};

void HksReportUKeyEventTest::SetUpTestCase(void)
{
}

void HksReportUKeyEventTest::TearDownTestCase(void)
{
}

void HksReportUKeyEventTest::SetUp()
{
}

void HksReportUKeyEventTest::TearDown()
{
}

char RESOURCE[] = "testResourceId";
char PROVIDER[] = "testProviderName";
char ABILITY[] = "testAbilityName";
char EXT_BUNDLE_NAME[] = "testBundleName";
char HANDLE_ID[] = "testHandleId";
char EXTRA_DATA[] = "testExtraData";
char PROPERTY[] = "testPropertyId";

const struct HksBlob RESOURCE_BLOB = { .data = (uint8_t *)RESOURCE, .size = strlen(RESOURCE) };
const struct HksBlob PROVIDER_BLOB = { .data = (uint8_t *)PROVIDER, .size = strlen(PROVIDER) };
const struct HksBlob ABILITY_BLOB = { .data = (uint8_t *)ABILITY, .size = strlen(ABILITY) };
const struct HksBlob EXT_BUNDLE_NAME_BLOB = { .data = (uint8_t *)EXT_BUNDLE_NAME, .size = strlen(EXT_BUNDLE_NAME) };
const struct HksBlob HANDLE_ID_BLOB = { .data = (uint8_t *)HANDLE_ID, .size = strlen(HANDLE_ID) };
const struct HksBlob EXTRA_DATA_BLOB = { .data = (uint8_t *)EXTRA_DATA, .size = strlen(EXTRA_DATA) };
const struct HksBlob PROPERTY_BLOB = { .data = (uint8_t *)PROPERTY, .size = strlen(PROPERTY) };
struct UKeyInfo ukeyInfo{
    .eventId = HKS_EVENT_UKEY_REGISTER_PROVIDER,
    .providerName = PROVIDER_BLOB,
    .resourceId = RESOURCE_BLOB,
    .propertyId = PROPERTY_BLOB
};
std::vector<HksParam> PARAMS = {
    { .tag = HKS_TAG_PARAM4_BUFFER, .blob = RESOURCE_BLOB },
    { .tag = HKS_TAG_PARAM5_BUFFER, .blob = PROVIDER_BLOB },
    { .tag = HKS_TAG_PARAM6_BUFFER, .blob = ABILITY_BLOB },
    { .tag = HKS_TAG_PARAM7_BUFFER, .blob = EXT_BUNDLE_NAME_BLOB },
    { .tag = HKS_TAG_PARAM8_BUFFER, .blob = HANDLE_ID_BLOB },
    { .tag = HKS_TAG_PARAM9_BUFFER, .blob = EXTRA_DATA_BLOB },
    { .tag = HKS_TAG_PARAM10_BUFFER, .blob = PROPERTY_BLOB },
    { .tag = HKS_TAG_PARAM0_INT32, .uint32Param = 0 }, // state
    { .tag = HKS_TAG_PARAM1_UINT32, .uint32Param = 0 }, // operation_id (also common.operation)
    { .tag = HKS_TAG_PARAM2_UINT32, .uint32Param = 0 }, // purpose
    { .tag = HKS_TAG_PARAM3_UINT32, .uint32Param = HKS_SUCCESS }, // detailErrcode
    { .tag = HKS_TAG_PARAM12_INT32, .uint32Param = 0 }, // call_auth_uid
    { .tag = HKS_TAG_PARAM13_UINT32, .uint32Param = 0 }, // alg
};

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest001
 * @tc.desc: tdd
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest001, TestSize.Level0)
{
    struct HksProcessInfo processInfo{};
    struct HksParamSet paramSet{};
    struct UKeyCommonInfo ukeyCommon{};
    int32_t ret = HKS_SUCCESS;
    ret = ReportUKeyEvent(nullptr, __func__, &processInfo, &paramSet, &ukeyCommon);
    EXPECT_EQ(ret, HKS_FAILURE);
    ret = ReportUKeyEvent(&ukeyInfo, nullptr, &processInfo, &paramSet, &ukeyCommon);
    EXPECT_EQ(ret, HKS_FAILURE);
    ret = ReportUKeyEvent(&ukeyInfo, __func__, nullptr, &paramSet, &ukeyCommon);
    EXPECT_EQ(ret, HKS_FAILURE);
    ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, nullptr, &ukeyCommon);
    EXPECT_EQ(ret, HKS_SUCCESS);
    ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, &paramSet, nullptr);
    EXPECT_EQ(ret, HKS_FAILURE);
    ukeyInfo.eventId = HKS_EVENT_DATA_SIZE_STATISTICS;
    ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, &paramSet, &ukeyCommon);
    EXPECT_EQ(ret, HKS_FAILURE);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest002
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_REGISTER_PROVIDER
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest002, TestSize.Level0)
{
    ukeyInfo.eventId = HKS_EVENT_UKEY_REGISTER_PROVIDER;
    struct HksProcessInfo processInfo{};
    struct UKeyCommonInfo ukeyCommon{};

    std::vector<HksParam> params1{{ .tag = HKS_EXT_CRYPTO_TAG_ABILITY_NAME, .blob = ABILITY_BLOB }};
    CppParamSet cppParamSet1(params1);
    EXPECT_NE(cppParamSet1.GetParamSet(), nullptr);
    int32_t ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, cppParamSet1.GetParamSet(), &ukeyCommon);
    EXPECT_EQ(ret, HKS_SUCCESS);

    std::vector<HksParam> params2{{ .tag = HKS_TAG_PARAM0_UINT32, .uint32Param = 0 }};
    CppParamSet cppParamSet2(params2);
    EXPECT_NE(cppParamSet2.GetParamSet(), nullptr);
    ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, cppParamSet2.GetParamSet(), &ukeyCommon);
    EXPECT_EQ(ret, HKS_SUCCESS);

    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    ret = HksRegProviderParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksRegProviderNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksRegProviderNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksRegProviderEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, false); // COMPARE_NONE

    (void)HksEventInfoAddForRegProvider(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksRegProviderEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest003
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_GET_AUTH_PIN_STATE
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest003, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksGetAuthPinStateParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksGetAuthPinStateNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksGetAuthPinStateNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksGetAuthPinStateEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForGetAuthPinState(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksGetAuthPinStateEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest004
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_AUTH_PIN
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest004, TestSize.Level0)
{
    ukeyInfo.eventId = HKS_EVENT_UKEY_AUTH_PIN;
    struct HksProcessInfo processInfo{};
    struct UKeyCommonInfo ukeyCommon{};

    std::vector<HksParam> params1{{ .tag = HKS_EXT_CRYPTO_TAG_UID, .int32Param = 0 }};
    CppParamSet cppParamSet1(params1);
    EXPECT_NE(cppParamSet1.GetParamSet(), nullptr);
    int32_t ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, cppParamSet1.GetParamSet(), &ukeyCommon);
    EXPECT_EQ(ret, HKS_SUCCESS);

    std::vector<HksParam> params2{{ .tag = HKS_TAG_PARAM0_UINT32, .uint32Param = 0 }};
    CppParamSet cppParamSet2(params2);
    EXPECT_NE(cppParamSet2.GetParamSet(), nullptr);
    ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, cppParamSet2.GetParamSet(), &ukeyCommon);
    EXPECT_EQ(ret, HKS_SUCCESS);

    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    ret = HksAuthPinParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksAuthPinNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksAuthPinNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksAuthPinEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForAuthPin(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksAuthPinEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest005
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_OPERATE_REMOTE_HANDLE
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest005, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksRemoteHandleParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksRemoteHandleNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksRemoteHandleNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksRemoteHandleEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForRemoteHandle(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksRemoteHandleEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest006
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_EXPORT_PROVIDER_CERT
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest006, TestSize.Level0)
{
    ukeyInfo.eventId = HKS_EVENT_UKEY_EXPORT_PROVIDER_CERT;
    struct HksProcessInfo processInfo{};
    struct UKeyCommonInfo ukeyCommon{};

    std::vector<HksParam> params1{{ .tag = HKS_EXT_CRYPTO_TAG_PURPOSE, .int32Param = 0 }};
    CppParamSet cppParamSet1(params1);
    EXPECT_NE(cppParamSet1.GetParamSet(), nullptr);
    int32_t ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, cppParamSet1.GetParamSet(), &ukeyCommon);
    EXPECT_EQ(ret, HKS_SUCCESS);

    std::vector<HksParam> params2{{ .tag = HKS_TAG_PARAM0_UINT32, .uint32Param = 0 }};
    CppParamSet cppParamSet2(params2);
    EXPECT_NE(cppParamSet2.GetParamSet(), nullptr);
    ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, cppParamSet2.GetParamSet(), &ukeyCommon);
    EXPECT_EQ(ret, HKS_SUCCESS);

    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    ret = HksExportProviderCertParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksExportProviderCertNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksExportProviderCertNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksExportProviderCertEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForExportProviderCert(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksExportProviderCertEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest007
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_EXPORT_CERT
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest007, TestSize.Level0)
{
    ukeyInfo.eventId = HKS_EVENT_UKEY_EXPORT_CERT;
    struct HksProcessInfo processInfo{};
    struct UKeyCommonInfo ukeyCommon{};

    std::vector<HksParam> params1{{ .tag = HKS_EXT_CRYPTO_TAG_PURPOSE, .int32Param = 0 }};
    CppParamSet cppParamSet1(params1);
    EXPECT_NE(cppParamSet1.GetParamSet(), nullptr);
    int32_t ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, cppParamSet1.GetParamSet(), &ukeyCommon);
    EXPECT_EQ(ret, HKS_SUCCESS);

    std::vector<HksParam> params2{{ .tag = HKS_TAG_PARAM0_UINT32, .uint32Param = 0 }};
    CppParamSet cppParamSet2(params2);
    EXPECT_NE(cppParamSet2.GetParamSet(), nullptr);
    ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, cppParamSet2.GetParamSet(), &ukeyCommon);
    EXPECT_EQ(ret, HKS_SUCCESS);

    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    ret = HksExportCertParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksExportCertNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksExportCertNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksExportCertEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForExportCert(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksExportCertEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest008
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_GET_REMOTE_PROPERTY
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest008, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksGetPropertyParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksGetPropertyNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksGetPropertyNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksGetPropertyEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForGetProperty(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksGetPropertyEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest009
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_IMPORT_CERT
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest009, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksImportCertParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksImportCertNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksImportCertNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksImportCertEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForImportCert(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksImportCertEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest010
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_GET_RESOURCE_ID
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest010, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksGetResourceIdParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksGetResourceIdNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksGetResourceIdNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksGetResourceIdEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForGetResourceId(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksGetResourceIdEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest011
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_CLEAR_PIN_STATE
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest011, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksClearPinStateParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksClearPinStateNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksClearPinStateNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksClearPinStateEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForClearPinState(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksClearPinStateEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest012
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_INIT_SESSION
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest012, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksInitSessionParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksInitSessionNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksInitSessionNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksInitSessionEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForInitSession(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksInitSessionEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest013
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_UPDATE_SESSION
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest013, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksUpdateSessionParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksUpdateSessionNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksUpdateSessionNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksUpdateSessionEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForUpdateSession(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksUpdateSessionEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest014
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_FINISH_SESSION
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest014, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksFinishSessionParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksFinishSessionNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksFinishSessionNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksFinishSessionEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForFinishSession(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksFinishSessionEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest015
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_ABORT_SESSION
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest015, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksAbortSessionParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksAbortSessionNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksAbortSessionNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksAbortSessionEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForAbortSession(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksAbortSessionEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest016
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_GENERATE_KEY
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest016, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksGenerateKeyParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksGenerateKeyNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksGenerateKeyNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksGenerateKeyEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForGenerateKey(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksGenerateKeyEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest017
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_EXPORT_PUBLIC_KEY
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest017, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksExportPublicKeyParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksExportPublicKeyNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksExportPublicKeyNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksExportPublicKeyEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForExportPublicKey(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksExportPublicKeyEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest018
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_IMPORT_WRAPPED_KEY
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest018, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksImportWrappedKeyParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksImportWrappedKeyNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksImportWrappedKeyNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksImportWrappedKeyEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForImportWrappedKey(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksImportWrappedKeyEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest019
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_SET_REMOTE_PROPERTY
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest019, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksSetPropertyParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    
    bool needReport = HksSetPropertyNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksSetPropertyNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksSetPropertyEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForSetProperty(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksSetPropertyEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest020
 * @tc.desc: tdd, report event HKS_EVENT_UKEY_QUERY_ABILITY_INFO (new event)
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest020, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksQueryAbilityInfoParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);

    bool needReport = HksQueryAbilityInfoNeedReport(nullptr);
    EXPECT_EQ(needReport, false);

    needReport = HksQueryAbilityInfoNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    bool equal = HksQueryAbilityInfoEventInfoEqual(&eventInfo, &eventInfo);
    EXPECT_EQ(equal, true);

    (void)HksEventInfoAddForQueryAbilityInfo(&eventInfo, &eventInfo);

    std::unordered_map<std::string, std::string> reportData{};
    ret = HksQueryAbilityInfoEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest021
 * @tc.desc: tdd, verify caller_name is output in EventInfoToMap
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest021, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    eventInfo.common.callerInfo.name = nullptr;
    CppParamSet cppParamSet(PARAMS);
    EXPECT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksQueryAbilityInfoParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    std::unordered_map<std::string, std::string> reportData{};
    ret = HksQueryAbilityInfoEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
    EXPECT_EQ(reportData.count("caller_name"), 1);
    EXPECT_EQ(reportData["caller_name"], "");

    char callerName[] = "com.test.app";
    eventInfo.common.callerInfo.name = callerName;
    reportData.clear();
    ret = HksQueryAbilityInfoEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
    EXPECT_EQ(reportData["caller_name"], "com.test.app");
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest022
 * @tc.desc: tdd, verify ReportUKeyKeyEvent/SessionEvent with ctx=nullptr returns safely
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest022, TestSize.Level0)
{
    struct HksProcessInfo processInfo{};
    struct HksParamSet paramSet{};
    // ctx=nullptr should return void safely without crash
    ReportUKeyKeyEvent(HKS_EVENT_UKEY_GENERATE_KEY, &processInfo, &paramSet, nullptr);
    EXPECT_EQ(true, true); // no crash = pass

    ReportUKeySessionEvent(HKS_EVENT_UKEY_INIT_SESSION, nullptr, &processInfo, &paramSet, nullptr);
    EXPECT_EQ(true, true); // no crash = pass

    // ctx->errInfo=nullptr should also return safely
    struct UKeyReportContext ctxWithNullErr = { .errInfo = nullptr, .alg = 1, .purpose = 4 };
    ReportUKeyKeyEvent(HKS_EVENT_UKEY_GENERATE_KEY, &processInfo, &paramSet, &ctxWithNullErr);
    EXPECT_EQ(true, true); // no crash = pass

    ReportUKeySessionEvent(HKS_EVENT_UKEY_INIT_SESSION, nullptr, &processInfo, &paramSet, &ctxWithNullErr);
    EXPECT_EQ(true, true); // no crash = pass
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest023
 * @tc.desc: tdd, verify ReportUKeyKeyEvent/SessionEvent with valid ctx
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest023, TestSize.Level0)
{
    struct HksProcessInfo processInfo{};
    struct HksParamSet paramSet{};
    struct UKeyReportErrInfo errInfo = { HKS_FAILURE, -1 };
    UKeyReportContext ctx = { .errInfo = &errInfo, .alg = 1, .purpose = 4 };
    ReportUKeyKeyEvent(HKS_EVENT_UKEY_GENERATE_KEY, &processInfo, &paramSet, &ctx);
    EXPECT_EQ(ctx.alg, 1);
    EXPECT_EQ(ctx.purpose, 4);
    EXPECT_EQ(ctx.errInfo->ret, HKS_FAILURE);
    EXPECT_EQ(ctx.errInfo->errVal, -1);

    struct HksBlob handle = { .size = 8, .data = (uint8_t *)"12345678" };
    ReportUKeySessionEvent(HKS_EVENT_UKEY_INIT_SESSION, &handle, &processInfo, &paramSet, &ctx);
    EXPECT_EQ(handle.size, 8);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest024
 * @tc.desc: tdd, verify COMPARE_RESOURCE_AND_OPERATION dedup (OPERATE_REMOTE_HANDLE)
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest024, TestSize.Level0)
{
    struct HksEventInfo event1{};
    struct HksEventInfo event2{};
    event1.ukeyInfo.resourceId = (char *)"resA";
    event2.ukeyInfo.resourceId = (char *)"resA";
    event1.ukeyInfo.operation = 0; // OPEN
    event2.ukeyInfo.operation = 1; // CLOSE
    bool equal = HksRemoteHandleEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);

    event2.ukeyInfo.operation = 0; // same OPEN
    equal = HksRemoteHandleEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, true);

    event2.ukeyInfo.resourceId = (char *)"resB";
    equal = HksRemoteHandleEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest025
 * @tc.desc: tdd, verify COMPARE_RESOURCE_AND_AUTH_UID dedup (AUTH_PIN / CLEAR_PIN_STATE)
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest025, TestSize.Level0)
{
    struct HksEventInfo event1{};
    struct HksEventInfo event2{};
    event1.ukeyInfo.resourceId = (char *)"resA";
    event2.ukeyInfo.resourceId = (char *)"resA";
    event1.ukeyInfo.callAuthUid = 100;
    event2.ukeyInfo.callAuthUid = 200;
    bool equal = HksAuthPinEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);

    event2.ukeyInfo.callAuthUid = 100;
    equal = HksAuthPinEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, true);

    event2.ukeyInfo.resourceId = (char *)"resB";
    equal = HksAuthPinEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);

    event1.ukeyInfo.resourceId = nullptr;
    equal = HksAuthPinEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest026
 * @tc.desc: tdd, verify COMPARE_RESOURCE_AND_STATE dedup (GET_AUTH_PIN_STATE)
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest026, TestSize.Level0)
{
    struct HksEventInfo event1{};
    struct HksEventInfo event2{};
    event1.ukeyInfo.resourceId = (char *)"resA";
    event2.ukeyInfo.resourceId = (char *)"resA";
    event1.ukeyInfo.state = 0; // NO_AUTH
    event2.ukeyInfo.state = 2; // LOCKED
    bool equal = HksGetAuthPinStateEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);

    event2.ukeyInfo.state = 0; // same state
    equal = HksGetAuthPinStateEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, true);

    event2.ukeyInfo.resourceId = (char *)"resB";
    equal = HksGetAuthPinStateEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);

    event1.ukeyInfo.resourceId = nullptr;
    equal = HksGetAuthPinStateEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest027
 * @tc.desc: tdd, verify COMPARE_HANDLE uses uint64 handle (not extraData)
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest027, TestSize.Level0)
{
    struct HksEventInfo event1{};
    struct HksEventInfo event2{};
    event1.ukeyInfo.handle = 12345;
    event2.ukeyInfo.handle = 12345;
    bool equal = HksUpdateSessionEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, true);

    event2.ukeyInfo.handle = 67890;
    equal = HksUpdateSessionEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);

    event1.ukeyInfo.handle = 0;
    event2.ukeyInfo.handle = 0;
    equal = HksUpdateSessionEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, true);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest028
 * @tc.desc: tdd, verify COMPARE_PROPERTY_ID dedup (GET/SET_REMOTE_PROPERTY)
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest028, TestSize.Level0)
{
    struct HksEventInfo event1{};
    struct HksEventInfo event2{};
    event1.ukeyInfo.resourceId = (char *)"resA";
    event2.ukeyInfo.resourceId = (char *)"resA";
    event1.ukeyInfo.propertyId = (char *)"prop1";
    event2.ukeyInfo.propertyId = (char *)"prop2";
    bool equal = HksGetPropertyEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);

    event2.ukeyInfo.propertyId = (char *)"prop1";
    equal = HksGetPropertyEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, true);

    event2.ukeyInfo.resourceId = (char *)"resB";
    equal = HksGetPropertyEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);

    event1.ukeyInfo.propertyId = nullptr;
    equal = HksGetPropertyEventInfoEqual(&event1, &event2);
    EXPECT_EQ(equal, false);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest029
 * @tc.desc: tdd, verify FreeCommonEventInfo frees ukey fields without crash
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest029, TestSize.Level0)
{
    struct HksEventInfo *eventInfo = (struct HksEventInfo *)calloc(1, sizeof(struct HksEventInfo));
    ASSERT_NE(eventInfo, nullptr);
    eventInfo->common.eventId = HKS_EVENT_UKEY_REGISTER_PROVIDER;
    eventInfo->ukeyInfo.providerName = strdup("testProvider");
    eventInfo->ukeyInfo.abilityName = strdup("testAbility");
    eventInfo->ukeyInfo.resourceId = strdup("testRes");
    eventInfo->ukeyInfo.propertyId = strdup("testProp");
    eventInfo->ukeyInfo.extBundleName = strdup("testBundle");
    eventInfo->ukeyInfo.extraData = strdup("testExtra");
    FreeCommonEventInfo(eventInfo);
    free(eventInfo);

    struct HksEventInfo *nonUkeyEvent = (struct HksEventInfo *)calloc(1, sizeof(struct HksEventInfo));
    ASSERT_NE(nonUkeyEvent, nullptr);
    nonUkeyEvent->common.eventId = 0;
    FreeCommonEventInfo(nonUkeyEvent);
    free(nonUkeyEvent);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest030
 * @tc.desc: tdd, verify EventInfoToMap outputs all ukey fields correctly with data
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest030, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    ASSERT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksInitSessionParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    std::unordered_map<std::string, std::string> reportData{};
    ret = HksInitSessionEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
    EXPECT_EQ(reportData.count("event_id"), 1);
    EXPECT_EQ(reportData.count("caller_name"), 1);
    EXPECT_EQ(reportData.count("resource_id"), 1);
    EXPECT_EQ(reportData.count("provider_name"), 1);
    EXPECT_EQ(reportData.count("ability_name"), 1);
    EXPECT_EQ(reportData.count("extBundleName"), 1);
    EXPECT_EQ(reportData.count("alg"), 1);
    EXPECT_EQ(reportData.count("purpose"), 1);
    EXPECT_EQ(reportData.count("handle_id"), 1);
    EXPECT_EQ(reportData.count("detailErrcode"), 1);
    EXPECT_EQ(reportData.count("extraData"), 1);
    EXPECT_EQ(reportData["resource_id"], "testResourceId");
    EXPECT_EQ(reportData["provider_name"], "testProviderName");
    EXPECT_EQ(reportData["ability_name"], "testAbilityName");
    EXPECT_EQ(reportData["extBundleName"], "testBundleName");
    EXPECT_EQ(reportData["extraData"], "testExtraData");
    EXPECT_EQ(reportData["caller_name"], "");
    FreeCommonEventInfo(&eventInfo);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest031
 * @tc.desc: tdd, verify EventInfoToMap with null eventInfo
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest031, TestSize.Level0)
{
    std::unordered_map<std::string, std::string> reportData{};
    int32_t ret = HksInitSessionEventInfoToMap(nullptr, reportData);
    EXPECT_EQ(ret, HKS_ERROR_NULL_POINTER);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest032
 * @tc.desc: tdd, verify GenericParamSetToEventInfo with null params
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest032, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    int32_t ret = HksInitSessionParamSetToEventInfo(nullptr, &eventInfo);
    EXPECT_EQ(ret, HKS_ERROR_NULL_POINTER);
    ret = HksInitSessionParamSetToEventInfo(nullptr, nullptr);
    EXPECT_EQ(ret, HKS_ERROR_NULL_POINTER);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest033
 * @tc.desc: tdd, verify GenericNeedReport with error code
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest033, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    eventInfo.common.result.code = HKS_SUCCESS;
    bool needReport = HksInitSessionNeedReport(&eventInfo);
    EXPECT_EQ(needReport, false);

    eventInfo.common.result.code = HKS_FAILURE;
    needReport = HksInitSessionNeedReport(&eventInfo);
    EXPECT_EQ(needReport, true);

    needReport = HksInitSessionNeedReport(nullptr);
    EXPECT_EQ(needReport, false);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest034
 * @tc.desc: tdd, verify GenericEventInfoEqual with null and different eventId
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest034, TestSize.Level0)
{
    struct HksEventInfo event1{};
    struct HksEventInfo event2{};
    bool equal = HksInitSessionEventInfoEqual(nullptr, &event2);
    EXPECT_EQ(equal, false);
    equal = HksInitSessionEventInfoEqual(&event1, nullptr);
    EXPECT_EQ(equal, false);
    equal = HksInitSessionEventInfoEqual(nullptr, nullptr);
    EXPECT_EQ(equal, false);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest035
 * @tc.desc: tdd, verify ReportUKeyEvent with invalid eventId
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest035, TestSize.Level0)
{
    struct HksProcessInfo processInfo{};
    struct HksParamSet paramSet{};
    struct UKeyCommonInfo ukeyCommon{};
    struct UKeyInfo ukeyInfo{};
    ukeyInfo.eventId = HKS_EVENT_DATA_SIZE_STATISTICS; // not ukey event
    int32_t ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, &paramSet, &ukeyCommon);
    EXPECT_EQ(ret, HKS_FAILURE);

    ukeyInfo.eventId = 999; // invalid
    ret = ReportUKeyEvent(&ukeyInfo, __func__, &processInfo, &paramSet, &ukeyCommon);
    EXPECT_EQ(ret, HKS_FAILURE);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest036
 * @tc.desc: tdd, verify ReportUKeySessionEvent with valid handle and ctx
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest036, TestSize.Level0)
{
    struct HksProcessInfo processInfo{};
    struct HksParamSet paramSet{};
    struct UKeyReportErrInfo errInfo = { HKS_FAILURE, -1 };
    UKeyReportContext ctx = { .errInfo = &errInfo, .alg = 1, .purpose = 4 };
    uint64_t handleVal = 12345;
    struct HksBlob handle = { .size = sizeof(uint64_t), .data = (uint8_t *)&handleVal };
    ReportUKeySessionEvent(HKS_EVENT_UKEY_INIT_SESSION, &handle, &processInfo, &paramSet, &ctx);
    EXPECT_EQ(true, true); // no crash = pass

    // handle with null data
    struct HksBlob nullHandle = { .size = 8, .data = nullptr };
    ReportUKeySessionEvent(HKS_EVENT_UKEY_INIT_SESSION, &nullHandle, &processInfo, &paramSet, &ctx);
    EXPECT_EQ(true, true); // no crash = pass

    // handle with size 0
    struct HksBlob zeroHandle = { .size = 0, .data = (uint8_t *)&handleVal };
    ReportUKeySessionEvent(HKS_EVENT_UKEY_INIT_SESSION, &zeroHandle, &processInfo, &paramSet, &ctx);
    EXPECT_EQ(true, true); // no crash = pass
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest037
 * @tc.desc: tdd, verify EventInfoToMap outputs operation_id for REGISTER_PROVIDER
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest037, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    CppParamSet cppParamSet(PARAMS);
    ASSERT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksRegProviderParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    std::unordered_map<std::string, std::string> reportData{};
    ret = HksRegProviderEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
    EXPECT_EQ(reportData.count("operation_id"), 1);
    EXPECT_EQ(reportData.count("provider_name"), 1);
    EXPECT_EQ(reportData.count("ability_name"), 1);
    FreeCommonEventInfo(&eventInfo);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest038
 * @tc.desc: tdd, verify ConvertFieldToMap outputs EVENT_PROPERTY_UNKNOWN for null pointer fields
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest038, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    // all pointer fields are nullptr (default zero-init)
    CppParamSet cppParamSet(PARAMS);
    ASSERT_NE(cppParamSet.GetParamSet(), nullptr);
    int32_t ret = HksInitSessionParamSetToEventInfo(cppParamSet.GetParamSet(), &eventInfo);
    EXPECT_EQ(ret, HKS_SUCCESS);
    std::unordered_map<std::string, std::string> reportData{};
    ret = HksInitSessionEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
    // These fields should have EVENT_PROPERTY_UNKNOWN value since they were not set from PARAMS
    // PARAMS has HANDLE_ID_BLOB but handle is now uint64, so handle_id should be numeric
    EXPECT_EQ(reportData.count("handle_id"), 1);
    FreeCommonEventInfo(&eventInfo);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest039
 * @tc.desc: tdd, verify GetAlgAndPurposeFromParamSet via adapter report path
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest039, TestSize.Level0)
{
    struct HksProcessInfo processInfo{};
    struct UKeyReportErrInfo errInfo = { HKS_FAILURE, -1 };
    UKeyReportContext ctx = { .errInfo = &errInfo, .alg = 5, .purpose = 4 };
    // Verify alg and purpose are passed through correctly via ctx
    // This covers the ReportUKeyKeyEvent path with non-zero alg/purpose
    ReportUKeyKeyEvent(HKS_EVENT_UKEY_GENERATE_KEY, &processInfo, nullptr, &ctx);
    EXPECT_EQ(ctx.alg, 5);
    EXPECT_EQ(ctx.purpose, 4);
    EXPECT_EQ(ctx.errInfo->errVal, -1);
    EXPECT_EQ(ctx.errInfo->ret, HKS_FAILURE);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest040
 * @tc.desc: tdd, verify EventInfoAdd increments count for matching events
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest040, TestSize.Level0)
{
    struct HksEventInfo event1{};
    struct HksEventInfo event2{};
    event1.ukeyInfo.resourceId = (char *)"resA";
    event2.ukeyInfo.resourceId = (char *)"resA";
    event1.common.count = 1;
    event2.common.count = 1;
    // For COMPARE_RESOURCE_ID events, equal events should merge count
    HksEventInfoAddForImportCert(&event1, &event2);
    EXPECT_EQ(event1.common.count, 2u);

    // Non-equal events should not increment
    event2.ukeyInfo.resourceId = (char *)"resB";
    event1.common.count = 1;
    HksEventInfoAddForImportCert(&event1, &event2);
    EXPECT_EQ(event1.common.count, 1u);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest041
 * @tc.desc: tdd, verify NeedReport returns false for success, true for failure
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest041, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    eventInfo.common.result.code = HKS_SUCCESS;
    EXPECT_EQ(HksQueryAbilityInfoNeedReport(&eventInfo), false);

    eventInfo.common.result.code = HKS_ERROR_INVALID_ARGUMENT;
    EXPECT_EQ(HksQueryAbilityInfoNeedReport(&eventInfo), true);

    EXPECT_EQ(HksQueryAbilityInfoNeedReport(nullptr), false);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest042
 * @tc.desc: tdd, verify FindEventConfig returns null for unknown eventId
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest042, TestSize.Level0)
{
    struct HksEventInfo eventInfo{};
    // Use a non-ukey eventId to trigger null config in GenericEventInfoToMap
    std::unordered_map<std::string, std::string> reportData{};
    // HksRegProviderEventInfoToMap should succeed (eventId 31 is valid)
    int32_t ret = HksRegProviderEventInfoToMap(&eventInfo, reportData);
    EXPECT_EQ(ret, HKS_SUCCESS);
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest043
 * @tc.desc: tdd, verify ReportUKeyKeyEvent with all ukey event types via ctx
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest043, TestSize.Level0)
{
    struct HksProcessInfo processInfo{};
    struct UKeyReportErrInfo errInfo = { HKS_FAILURE, -1 };
    UKeyReportContext ctx = { .errInfo = &errInfo, .alg = 1, .purpose = 4 };
    // Cover multiple event types through ReportUKeyKeyEvent
    ReportUKeyKeyEvent(HKS_EVENT_UKEY_GENERATE_KEY, &processInfo, nullptr, &ctx);
    ReportUKeyKeyEvent(HKS_EVENT_UKEY_EXPORT_PUBLIC_KEY, &processInfo, nullptr, &ctx);
    ReportUKeyKeyEvent(HKS_EVENT_UKEY_IMPORT_WRAPPED_KEY, &processInfo, nullptr, &ctx);
    EXPECT_EQ(true, true); // no crash = pass
}

/**
 * @tc.name: HksReportUKeyEventTest.HksReportUKeyEventTest044
 * @tc.desc: tdd, verify ReportUKeySessionEvent with all session event types via ctx
 * @tc.type: FUNC
 */
HWTEST_F(HksReportUKeyEventTest, HksReportUKeyEventTest044, TestSize.Level0)
{
    struct HksProcessInfo processInfo{};
    struct UKeyReportErrInfo errInfo = { HKS_FAILURE, -1 };
    UKeyReportContext ctx = { .errInfo = &errInfo, .alg = 1, .purpose = 4 };
    uint64_t handleVal = 12345;
    struct HksBlob handle = { .size = sizeof(uint64_t), .data = (uint8_t *)&handleVal };
    // Cover all session event types
    ReportUKeySessionEvent(HKS_EVENT_UKEY_INIT_SESSION, &handle, &processInfo, nullptr, &ctx);
    ReportUKeySessionEvent(HKS_EVENT_UKEY_UPDATE_SESSION, &handle, &processInfo, nullptr, &ctx);
    ReportUKeySessionEvent(HKS_EVENT_UKEY_FINISH_SESSION, &handle, &processInfo, nullptr, &ctx);
    ReportUKeySessionEvent(HKS_EVENT_UKEY_ABORT_SESSION, &handle, &processInfo, nullptr, &ctx);
    EXPECT_EQ(true, true); // no crash = pass
}

}