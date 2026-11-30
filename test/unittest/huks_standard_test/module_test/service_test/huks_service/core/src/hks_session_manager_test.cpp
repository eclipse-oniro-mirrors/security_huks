/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <cstdint>
#include <cstring>
#include <gtest/gtest.h>
#include <securec.h>

#include "hks_log.h"
#include "hks_mem.h"
#include "hks_param.h"
#include "hks_session_manager.h"
#include "hks_type_inner.h"

using namespace testing::ext;
namespace Unittest::HksSessionManagerTest {

class HksSessionManagerTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void HksSessionManagerTest::SetUpTestCase(void) {}

void HksSessionManagerTest::TearDownTestCase(void) {}

void HksSessionManagerTest::SetUp() {}

void HksSessionManagerTest::TearDown() {}

static int32_t BuildParamSet(struct HksParamSet **paramSet, const struct HksParam *params, uint32_t paramCount)
{
    int32_t ret = HksInitParamSet(paramSet);
    if (ret != HKS_SUCCESS) {
        return ret;
    }
    if (params != nullptr && paramCount > 0) {
        ret = HksAddParams(*paramSet, params, paramCount);
        if (ret != HKS_SUCCESS) {
            HksFreeParamSet(paramSet);
            return ret;
        }
    }
    ret = HksBuildParamSet(paramSet);
    if (ret != HKS_SUCCESS) {
        HksFreeParamSet(paramSet);
        return ret;
    }
    return HKS_SUCCESS;
}

static void BuildProcessInfo(struct HksProcessInfo *processInfo, uint32_t userIdInt, uint32_t uidInt, int32_t pid)
{
    static uint8_t userIdData[] = "test_user";
    static uint8_t processNameData[] = "test_process";

    processInfo->userIdInt = userIdInt;
    processInfo->uidInt = uidInt;
    processInfo->userId.size = sizeof(userIdData);
    processInfo->userId.data = (uint8_t *)HksMalloc(sizeof(userIdData));
    if (processInfo->userId.data != nullptr) {
        (void)memcpy_s(processInfo->userId.data, sizeof(userIdData), userIdData, sizeof(userIdData));
    } else {
        processInfo->userId.size = 0;
    }
    processInfo->processName.size = sizeof(processNameData);
    processInfo->processName.data = (uint8_t *)HksMalloc(sizeof(processNameData));
    if (processInfo->processName.data != nullptr) {
        (void)memcpy_s(processInfo->processName.data, sizeof(processNameData), processNameData,
            sizeof(processNameData));
    } else {
        processInfo->processName.size = 0;
    }
    processInfo->accessTokenId = 0;
    processInfo->pid = pid;
}

static void FreeProcessInfo(struct HksProcessInfo *processInfo)
{
    if (processInfo != nullptr) {
        HKS_FREE_BLOB(processInfo->userId);
        HKS_FREE_BLOB(processInfo->processName);
    }
}

/**
 * @tc.name: HksSessionManagerTest.CreateOperationNullParamSet
 * @tc.desc: create operation with null param set
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, CreateOperationNullParamSet, TestSize.Level0)
{
    struct HksProcessInfo processInfo;
    BuildProcessInfo(&processInfo, 100, 200, 0);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    int32_t ret = HksCreateOperation(&processInfo, nullptr, &operationHandle, true);
    EXPECT_EQ(ret, HKS_ERROR_NULL_POINTER);

    FreeProcessInfo(&processInfo);
}

/**
 * @tc.name: HksSessionManagerTest.CreateOperationLifecycle
 * @tc.desc: create/query/unuse/delete full lifecycle
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, CreateOperationLifecycle, TestSize.Level0)
{
    struct HksProcessInfo processInfo;
    BuildProcessInfo(&processInfo, 100, 200, 0);

    struct HksParamSet *paramSet = nullptr;
    int32_t ret = BuildParamSet(&paramSet, nullptr, 0);
    ASSERT_EQ(ret, HKS_SUCCESS);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    ret = HksCreateOperation(&processInfo, paramSet, &operationHandle, true);
    ASSERT_EQ(ret, HKS_SUCCESS);

    struct HksOperation *operation = QueryOperationAndMarkInUse(&processInfo, &operationHandle);
    ASSERT_NE(operation, nullptr);
    EXPECT_TRUE(operation->isInUse);
    EXPECT_EQ(operation->handle, handleValue);
    MarkOperationUnUse(operation);

    DeleteOperation(&operationHandle);

    operation = QueryOperationAndMarkInUse(&processInfo, &operationHandle);
    EXPECT_EQ(operation, nullptr);

    HksFreeParamSet(&paramSet);
    FreeProcessInfo(&processInfo);
}

/**
 * @tc.name: HksSessionManagerTest.CreateOperationBatchOperation
 * @tc.desc: create operation with batch operation tag
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, CreateOperationBatchOperation, TestSize.Level0)
{
    struct HksProcessInfo processInfo;
    BuildProcessInfo(&processInfo, 100, 200, 0);

    struct HksParam batchParam = { .tag = HKS_TAG_IS_BATCH_OPERATION, .boolParam = true };
    struct HksParamSet *paramSet = nullptr;
    int32_t ret = BuildParamSet(&paramSet, &batchParam, 1);
    ASSERT_EQ(ret, HKS_SUCCESS);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    ret = HksCreateOperation(&processInfo, paramSet, &operationHandle, false);
    ASSERT_EQ(ret, HKS_SUCCESS);

    struct HksOperation *operation = QueryOperationAndMarkInUse(&processInfo, &operationHandle);
    ASSERT_NE(operation, nullptr);
    EXPECT_TRUE(operation->isBatchOperation);
    EXPECT_NE(operation->batchOperationTimestamp, 0ULL);
    MarkOperationUnUse(operation);

    DeleteOperation(&operationHandle);
    HksFreeParamSet(&paramSet);
    FreeProcessInfo(&processInfo);
}

/**
 * @tc.name: HksSessionManagerTest.CreateOperationBatchTimeoutTooBig
 * @tc.desc: create operation with batch timeout exceeding max
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, CreateOperationBatchTimeoutTooBig, TestSize.Level0)
{
    struct HksProcessInfo processInfo;
    BuildProcessInfo(&processInfo, 100, 200, 0);

    struct HksParam timeoutParam = { .tag = HKS_TAG_BATCH_OPERATION_TIMEOUT,
        .uint32Param = UINT32_MAX };
    struct HksParamSet *paramSet = nullptr;
    int32_t ret = BuildParamSet(&paramSet, &timeoutParam, 1);
    ASSERT_EQ(ret, HKS_SUCCESS);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    ret = HksCreateOperation(&processInfo, paramSet, &operationHandle, false);
    EXPECT_EQ(ret, HKS_ERROR_NOT_SUPPORTED);

    HksFreeParamSet(&paramSet);
    FreeProcessInfo(&processInfo);
}

/**
 * @tc.name: HksSessionManagerTest.CreateOperationSpecificUserId
 * @tc.desc: create operation with specific user id tag
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, CreateOperationSpecificUserId, TestSize.Level0)
{
    struct HksProcessInfo processInfo;
    BuildProcessInfo(&processInfo, 100, 200, 0);

    struct HksParam userIdParam = { .tag = HKS_TAG_SPECIFIC_USER_ID, .int32Param = 100 };
    struct HksParamSet *paramSet = nullptr;
    int32_t ret = BuildParamSet(&paramSet, &userIdParam, 1);
    ASSERT_EQ(ret, HKS_SUCCESS);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    ret = HksCreateOperation(&processInfo, paramSet, &operationHandle, false);
    ASSERT_EQ(ret, HKS_SUCCESS);

    struct HksOperation *operation = QueryOperationAndMarkInUse(&processInfo, &operationHandle);
    ASSERT_NE(operation, nullptr);
    EXPECT_TRUE(operation->isUserIdPassedDuringInit);
    EXPECT_EQ(operation->userIdPassedDuringInit, 100);
    MarkOperationUnUse(operation);

    DeleteOperation(&operationHandle);
    HksFreeParamSet(&paramSet);
    FreeProcessInfo(&processInfo);
}

/**
 * @tc.name: HksSessionManagerTest.QueryOperationInUse
 * @tc.desc: query same operation twice, second returns null
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, QueryOperationInUse, TestSize.Level0)
{
    struct HksProcessInfo processInfo;
    BuildProcessInfo(&processInfo, 100, 200, 0);

    struct HksParamSet *paramSet = nullptr;
    int32_t ret = BuildParamSet(&paramSet, nullptr, 0);
    ASSERT_EQ(ret, HKS_SUCCESS);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    ret = HksCreateOperation(&processInfo, paramSet, &operationHandle, true);
    ASSERT_EQ(ret, HKS_SUCCESS);

    struct HksOperation *operation1 = QueryOperationAndMarkInUse(&processInfo, &operationHandle);
    ASSERT_NE(operation1, nullptr);

    struct HksOperation *operation2 = QueryOperationAndMarkInUse(&processInfo, &operationHandle);
    EXPECT_EQ(operation2, nullptr);

    MarkOperationUnUse(operation1);
    DeleteOperation(&operationHandle);
    HksFreeParamSet(&paramSet);
    FreeProcessInfo(&processInfo);
}

/**
 * @tc.name: HksSessionManagerTest.QueryOperationProcessMismatch
 * @tc.desc: query with mismatched process info returns null
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, QueryOperationProcessMismatch, TestSize.Level0)
{
    struct HksProcessInfo processInfo1;
    BuildProcessInfo(&processInfo1, 100, 200, 0);

    struct HksParamSet *paramSet = nullptr;
    int32_t ret = BuildParamSet(&paramSet, nullptr, 0);
    ASSERT_EQ(ret, HKS_SUCCESS);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    ret = HksCreateOperation(&processInfo1, paramSet, &operationHandle, true);
    ASSERT_EQ(ret, HKS_SUCCESS);

    struct HksProcessInfo processInfo2;
    BuildProcessInfo(&processInfo2, 200, 300, 0);
    HKS_FREE_BLOB(processInfo2.processName);
    const char *otherName = "other_process";
    processInfo2.processName.size = strlen(otherName) + 1;
    processInfo2.processName.data = (uint8_t *)HksMalloc(processInfo2.processName.size);
    ASSERT_NE(processInfo2.processName.data, nullptr);
    (void)memcpy_s(processInfo2.processName.data, processInfo2.processName.size, otherName,
        processInfo2.processName.size);

    struct HksOperation *operation = QueryOperationAndMarkInUse(&processInfo2, &operationHandle);
    EXPECT_EQ(operation, nullptr);

    struct HksOperation *operation1 = QueryOperationAndMarkInUse(&processInfo1, &operationHandle);
    EXPECT_NE(operation1, nullptr);
    if (operation1 != nullptr) {
        MarkOperationUnUse(operation1);
    }
    DeleteOperation(&operationHandle);

    HksFreeParamSet(&paramSet);
    FreeProcessInfo(&processInfo1);
    FreeProcessInfo(&processInfo2);
}

/**
 * @tc.name: HksSessionManagerTest.QueryOperationByPid
 * @tc.desc: query operation by pid
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, QueryOperationByPid, TestSize.Level0)
{
    struct HksProcessInfo processInfo;
    BuildProcessInfo(&processInfo, 100, 200, 8888);

    struct HksParamSet *paramSet = nullptr;
    int32_t ret = BuildParamSet(&paramSet, nullptr, 0);
    ASSERT_EQ(ret, HKS_SUCCESS);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    ret = HksCreateOperation(&processInfo, paramSet, &operationHandle, true);
    ASSERT_EQ(ret, HKS_SUCCESS);

    struct HksOperation *operation = QueryOperationByPidAndMarkInUse(8888);
    ASSERT_NE(operation, nullptr);
    EXPECT_EQ(operation->pid, 8888);
    EXPECT_TRUE(operation->isInUse);
    MarkOperationUnUse(operation);

    DeleteOperation(&operationHandle);
    HksFreeParamSet(&paramSet);
    FreeProcessInfo(&processInfo);
}

/**
 * @tc.name: HksSessionManagerTest.QueryOperationByPidNotExist
 * @tc.desc: query operation by pid not exist returns null
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, QueryOperationByPidNotExist, TestSize.Level0)
{
    struct HksOperation *operation = QueryOperationByPidAndMarkInUse(9999);
    EXPECT_EQ(operation, nullptr);
}

/**
 * @tc.name: HksSessionManagerTest.MarkOperationUnUseTwice
 * @tc.desc: mark operation unused twice
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, MarkOperationUnUseTwice, TestSize.Level0)
{
    struct HksProcessInfo processInfo;
    BuildProcessInfo(&processInfo, 100, 200, 0);

    struct HksParamSet *paramSet = nullptr;
    int32_t ret = BuildParamSet(&paramSet, nullptr, 0);
    ASSERT_EQ(ret, HKS_SUCCESS);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    ret = HksCreateOperation(&processInfo, paramSet, &operationHandle, true);
    ASSERT_EQ(ret, HKS_SUCCESS);

    struct HksOperation *operation = QueryOperationAndMarkInUse(&processInfo, &operationHandle);
    ASSERT_NE(operation, nullptr);

    MarkOperationUnUse(operation);
    EXPECT_FALSE(operation->isInUse);
    MarkOperationUnUse(operation);
    EXPECT_FALSE(operation->isInUse);

    DeleteOperation(&operationHandle);
    HksFreeParamSet(&paramSet);
    FreeProcessInfo(&processInfo);
}

/**
 * @tc.name: HksSessionManagerTest.DeleteOperationInUse
 * @tc.desc: delete operation while in use is skipped
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, DeleteOperationInUse, TestSize.Level0)
{
    struct HksProcessInfo processInfo;
    BuildProcessInfo(&processInfo, 100, 200, 0);

    struct HksParamSet *paramSet = nullptr;
    int32_t ret = BuildParamSet(&paramSet, nullptr, 0);
    ASSERT_EQ(ret, HKS_SUCCESS);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    ret = HksCreateOperation(&processInfo, paramSet, &operationHandle, true);
    ASSERT_EQ(ret, HKS_SUCCESS);

    struct HksOperation *operation = QueryOperationAndMarkInUse(&processInfo, &operationHandle);
    ASSERT_NE(operation, nullptr);

    DeleteOperation(&operationHandle);

    struct HksOperation *operationAfterDelete = QueryOperationAndMarkInUse(&processInfo, &operationHandle);
    EXPECT_EQ(operationAfterDelete, nullptr);

    MarkOperationUnUse(operation);
    DeleteOperation(&operationHandle);

    HksFreeParamSet(&paramSet);
    FreeProcessInfo(&processInfo);
}

/**
 * @tc.name: HksSessionManagerTest.DeleteSessionByProcessInfo
 * @tc.desc: delete session by matching process info
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, DeleteSessionByProcessInfo, TestSize.Level0)
{
    struct HksProcessInfo processInfo;
    BuildProcessInfo(&processInfo, 100, 200, 0);

    struct HksParamSet *paramSet = nullptr;
    int32_t ret = BuildParamSet(&paramSet, nullptr, 0);
    ASSERT_EQ(ret, HKS_SUCCESS);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    ret = HksCreateOperation(&processInfo, paramSet, &operationHandle, true);
    ASSERT_EQ(ret, HKS_SUCCESS);

    DeleteSessionByProcessInfo(&processInfo);

    struct HksOperation *operation = QueryOperationAndMarkInUse(&processInfo, &operationHandle);
    EXPECT_EQ(operation, nullptr);

    HksFreeParamSet(&paramSet);
    FreeProcessInfo(&processInfo);
}

/**
 * @tc.name: HksSessionManagerTest.DeleteSessionByProcessInfoEmptyName
 * @tc.desc: delete session by user id only (empty process name)
 * @tc.type: FUNC
 */
HWTEST_F(HksSessionManagerTest, DeleteSessionByProcessInfoEmptyName, TestSize.Level0)
{
    struct HksProcessInfo processInfo;
    BuildProcessInfo(&processInfo, 100, 200, 0);

    struct HksParamSet *paramSet = nullptr;
    int32_t ret = BuildParamSet(&paramSet, nullptr, 0);
    ASSERT_EQ(ret, HKS_SUCCESS);

    uint64_t handleValue = 12345;
    struct HksBlob operationHandle = { sizeof(uint64_t), (uint8_t *)&handleValue };

    ret = HksCreateOperation(&processInfo, paramSet, &operationHandle, true);
    ASSERT_EQ(ret, HKS_SUCCESS);

    struct HksProcessInfo processInfo2;
    BuildProcessInfo(&processInfo2, 100, 200, 0);
    HKS_FREE_BLOB(processInfo2.processName);
    processInfo2.processName.size = 0;
    processInfo2.processName.data = nullptr;

    DeleteSessionByProcessInfo(&processInfo2);

    struct HksOperation *operation = QueryOperationAndMarkInUse(&processInfo, &operationHandle);
    EXPECT_EQ(operation, nullptr);

    HksFreeParamSet(&paramSet);
    FreeProcessInfo(&processInfo);
    FreeProcessInfo(&processInfo2);
}

} // namespace Unittest::HksSessionManagerTest
