/*
 * Copyright (c) 2021-2024 Huawei Device Co., Ltd.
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

/**
 * @file hks_api.h
 *
 * @brief Declares huks operation inner interface.
 *
 * @since 8
 */

#ifndef HKS_API_H
#define HKS_API_H

#include "hks_type.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief HUKS initialize
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksInitialize(void);

/**
 * @brief Generate key
 * @param keyAlias key alias
 * @param paramSetIn required parameter set
 * @param paramSetOut output parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksGenerateKey(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSetIn, struct HksParamSet *paramSetOut);

/**
 * @brief Check whether the key exists
 * @param keyAlias key alias
 * @param paramSetIn required parameter set
 * @param paramSetOut output parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksKeyExist(const struct HksBlob *keyAlias, const struct HksParamSet *paramSet);

/**
 * @brief Generate random
 * @param paramSet required parameter set
 * @param random output random
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksGenerateRandom(const struct HksParamSet *paramSet, struct HksBlob *random);

/**
 * @brief Encrypt operation
 * @param key required key to encrypt data
 * @param paramSet required parameter set
 * @param plainText the data needs to encrypt
 * @param cipherText encrypted data
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksEncrypt(const struct HksBlob *key, const struct HksParamSet *paramSet,
    const struct HksBlob *plainText, struct HksBlob *cipherText);

/**
 * @brief Decrypt operation
 * @param key required key to decrypt data
 * @param paramSet required parameter set
 * @param cipherText the data needs to decrypt
 * @param plainText decrypted data
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksDecrypt(const struct HksBlob *key, const struct HksParamSet *paramSet,
    const struct HksBlob *cipherText, struct HksBlob *plainText);

/**
 * @brief Init operation
 * @param keyAlias key alias
 * @param paramSet required parameter set
 * @param handle operation handle
 * @param token token
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksInit(const struct HksBlob *keyAlias, const struct HksParamSet *paramSet,
    struct HksBlob *handle, struct HksBlob *token);

/**
 * @brief Finish operation
 * @param handle operation handle
 * @param paramSet required parameter set
 * @param inData the data to update
 * @param outData output data
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksFinish(const struct HksBlob *handle, const struct HksParamSet *paramSet,
    const struct HksBlob *inData, struct HksBlob *outData);

#ifndef HKS_CHIPSET_API
/**
 * @brief Register a provider to HUKS
 * @param name provider name
 * @param paramSetIn required parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksRegisterProvider(const struct HksBlob *name, const struct HksParamSet *paramSetIn);

/**
 * @brief Unregister a previously registered provider.
 * @param name provider name
 * @param paramSetIn required parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksUnregisterProvider(const struct HksBlob *name, const struct HksParamSet *paramSetIn);

/**
 * @brief Query ability information of a provider identified by resourceId
 * @param resourceId resource identifier
 * @param paramSetIn optional parameter set;
 * if HKS_TAG_SPECIFIC_USER_ID is present, across-accounts permission is required
 * @param abilityInfo ability information
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksQueryAbilityInfo(struct HksBlob *resourceId, const struct HksParamSet *paramSetIn,
    struct HksAbilityInfo *abilityInfo);

/**
 * @brief Export certificates of a provider
 * @param providerName provider name
 * @param paramSetIn required parameter set
 * @param certSet certificate set containing provider certificates
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksExportProviderCertificates(const struct HksBlob *providerName,
    const struct HksParamSet *paramSetIn, struct HksExtCertInfoSet *certSet);

/**
 * @brief Export certificate associated with a specific resource
 * @param resourceId resource identifier
 * @param paramSetIn required parameter set
 * @param certSet certificate set containing the resource certificate.
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksExportCertificate(const struct HksBlob *resourceId,
    const struct HksParamSet *paramSetIn, struct HksExtCertInfoSet *certSet);

/**
 * @brief Import certificate for a resource
 * @param resourceId resource identifier
 * @param certInfo certificate information to import
 * @param paramSetIn required parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksImportCertificate(const struct HksBlob *resourceId,
    const struct HksExtCertInfo *certInfo, const struct HksParamSet *paramSetIn);

/**
 * @brief Open a remote resource
 * @param resourceId resource identifier
 * @param paramSetIn required parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksOpenRemoteResource(const struct HksBlob *resourceId, const struct HksParamSet *paramSetIn);

/**
 * @brief Close a remote resource
 * @param resourceId resource identifier
 * @param paramSetIn required parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksCloseRemoteResource(const struct HksBlob *resourceId, const struct HksParamSet *paramSetIn);

/**
 * @brief Authenticate UKey PIN
 * @param resourceId resource identifier
 * @param paramSetIn required parameter set
 * @param retryCount remaining retry count on failure
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksAuthUkeyPin(const struct HksBlob *resourceId, const struct HksParamSet *paramSetIn,
    uint32_t *retryCount);

/**
 * @brief Get current PIN authentication status for a UKey
 * @param resourceId resource identifier
 * @param paramSetIn required parameter set
 * @param status authentication status (e.g., 0 = not authed, 1 = authed, 2 = locked)
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksGetUkeyPinAuthState(const struct HksBlob *resourceId, const struct HksParamSet *paramSetIn,
    int32_t *status);

/**
 * @brief Clear PIN authentication state for a UKey
 * @param resourceId resource identifier
 * @param paramSetIn optional parameter set, SA can pass HKS_EXT_CRYPTO_TAG_UID to specify target user; NULL for HAP
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksClearUkeyPinAuthState(const struct HksBlob *resourceId,
    const struct HksParamSet *paramSetIn);

/**
 * @brief Set or get remote properties for a UKey resource
 * @param operation operation type (set or get), see HksExtPropertyOperation
 * @param resourceId resource identifier
 * @param propertyId property identifier
 * @param paramSetIn required parameter set
 * @param propertySetOut pointer to receive the property parameter set when operation is get, can be NULL for set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksSetOrGetRemoteProperty(enum HksExtPropertyOperation operation,
    const struct HksBlob *resourceId, const struct HksBlob *propertyId,
    const struct HksParamSet *paramSetIn, struct HksParamSet **propertySetOut);

/**
 * @brief Obtain a resource ID from a provider name and input parameters
 * @param providerName provider name
 * @param paramSetIn required parameter set
 * @param resourceId resource ID blob. On success, caller must free resourceId->data using HKS_FREE_BLOB.
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksGetResourceId(const struct HksBlob *providerName, const struct HksParamSet *paramSetIn,
    struct HksBlob *resourceId);

/**
 * @brief Get HUKS sdk version
 * @param sdkVersion sdk version
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksGetSdkVersion(struct HksBlob *sdkVersion);

/**
 * @brief HUKS initialize fresh key info
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksRefreshKeyInfo(void);

/**
 * @brief Import key
 * @param keyAlias key alias
 * @param paramSet required parameter set
 * @param key the key needs to be imported
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksImportKey(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSet, const struct HksBlob *key);

/**
 * @brief Import wrapped key
 * @param keyAlias key alias
 * @param wrappingKeyAlias alias used to decrypt the key data after the wrap
 * @param paramSet required parameter set
 * @param wrappedKeyData wrapped key data out
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksImportWrappedKey(const struct HksBlob *keyAlias, const struct HksBlob *wrappingKeyAlias,
    const struct HksParamSet *paramSet, const struct HksBlob *wrappedKeyData);

/**
 * @brief Export public key
 * @param keyAlias key alias
 * @param paramSet required parameter set
 * @param key exported key
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksExportPublicKey(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSet, struct HksBlob *key);

/**
 * @brief Delete key
 * @param keyAlias key alias
 * @param paramSet required parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksDeleteKey(const struct HksBlob *keyAlias, const struct HksParamSet *paramSet);

/**
 * @brief Get key parameter set
 * @param keyAlias key alias
 * @param paramSetIn required parameter set
 * @param paramSetOut output parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksGetKeyParamSet(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSetIn, struct HksParamSet *paramSetOut);

/**
 * @brief Sign operation
 * @param key required key to sign data
 * @param paramSet required parameter set
 * @param srcData the data needs to sign
 * @param signature signatured data
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksSign(const struct HksBlob *key, const struct HksParamSet *paramSet,
    const struct HksBlob *srcData, struct HksBlob *signature);

/**
 * @brief Verify operation
 * @param key required key to verify data
 * @param paramSet required parameter set
 * @param srcData the data needs to verify
 * @param signature verified data
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksVerify(const struct HksBlob *key, const struct HksParamSet *paramSet,
    const struct HksBlob *srcData, const struct HksBlob *signature);

/**
 * @brief Agree key
 * @param paramSet required parameter set
 * @param privateKey self private key
 * @param peerPublicKey peer public key
 * @param agreedKey agreed key
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksAgreeKey(const struct HksParamSet *paramSet, const struct HksBlob *privateKey,
    const struct HksBlob *peerPublicKey, struct HksBlob *agreedKey);

/**
 * @brief Derive key
 * @param paramSet required parameter set
 * @param mainKey main key to derive key
 * @param derivedKey derived key
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksDeriveKey(const struct HksParamSet *paramSet, const struct HksBlob *mainKey,
    struct HksBlob *derivedKey);

/**
 * @brief Mac operation
 * @param key main key to derive key
 * @param paramSet required parameter set
 * @param srcData data needs to mac
 * @param mac mac value
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksMac(const struct HksBlob *key, const struct HksParamSet *paramSet,
    const struct HksBlob *srcData, struct HksBlob *mac);

/**
 * @brief Hash operation
 * @param paramSet required parameter set
 * @param srcData data needs to hash
 * @param mac hash value
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksHash(const struct HksParamSet *paramSet,
    const struct HksBlob *srcData, struct HksBlob *hash);

/**
 * @brief Get key info list
 * @param paramSet required parameter set
 * @param keyInfoList key info list
 * @param listCount list count
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksGetKeyInfoList(const struct HksParamSet *paramSet,
    struct HksKeyInfo *keyInfoList, uint32_t *listCount);

/**
 * @brief Attest key
 * @param keyAlias key alias
 * @param paramSet required parameter set
 * @param certChain cert chain
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksAttestKey(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSet, struct HksCertChain *certChain);

/**
 * @brief Anonymous Attest key
 * @param keyAlias key alias
 * @param paramSet required parameter set
 * @param certChain cert chain
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksAnonAttestKey(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSet, struct HksCertChain *certChain);

/**
 * @brief Offline Anonymous Attest key
 * @param keyAlias key alias
 * @param paramSet required parameter set
 * @param certChain cert chain
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksAnonAttestKeyOffline(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSet, struct HksCertChain *certChain);

/**
 * @brief Async Anonymous Attest key. The call returns immediately after the request is
 *        admitted by the service; the attestation result (error code + cert chain) is
 *        delivered asynchronously via the callback. The cert chain passed to the callback
 *        is allocated by HUKS and only valid during the callback.
 * @param keyAlias key alias
 * @param paramSet required parameter set
 * @param callback result callback, must not be NULL. It is invoked exactly once if and
 *        only if this function returns HKS_SUCCESS
 * @param userData caller context pointer, passed through to the callback as-is
 * @return HKS_SUCCESS if the request has been admitted (the callback will be invoked once
 *         with the final result); otherwise the admit error and the callback is NOT invoked
 */
HKS_API_EXPORT int32_t HksAsyncAnonAttestKey(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSet, HksAsyncAnonAttestCallback callback, void *userData);

/**
 * @brief Get certificate chain
 * @param keyAlias key alias
 * @param paramSet required parameter set
 * @param certChain cert chain
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksGetCertificateChain(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSet, struct HksCertChain *certChain);

/**
 * @brief Wrap key operation
 * @param keyAlias key alias
 * @param targetKeyAlias target key alias (disuse)
 * @param paramSet required parameter set
 * @param wrappedData wrapped data
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksWrapKey(const struct HksBlob *keyAlias, const struct HksBlob *targetKeyAlias,
    const struct HksParamSet *paramSet, struct HksBlob *wrappedData);

/**
 * @brief Unwrap key operation
 * @param keyAlias key alias
 * @param targetKeyAlias target key alias (disuse)
 * @param wrappedData wrapped data
 * @param paramSet required parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksUnwrapKey(const struct HksBlob *keyAlias, const struct HksBlob *targetKeyAlias,
    const struct HksBlob *wrappedData, const struct HksParamSet *paramSet);

/**
 * @brief ML-KEM encapsulation operation
 * @param keyAlias public key alias for encapsulation (required)
 * @param paramSet required parameter set for encapsulation (required)
 * @param sharedKeyAlias alias for storing the derived shared key (optional)
 *        - If NULL: sharedSecret will be returned in encapResult->sharedSecret
 *        - If non-NULL: shared key will be stored, encapResult->sharedSecret will be empty
 * @param sharedKeyParamSet parameter set for the stored shared key
 *        - Required if sharedKeyAlias is non-NULL
 *        - Ignored if sharedKeyAlias is NULL
 * @param encapResult encapsulation result (output, HUKS allocates memory)
 *        - encapResult->encapsulatedData: ciphertext (HUKS allocates)
 *        - encapResult->sharedSecret:
 *          - If sharedKeyAlias is NULL: shared secret (HUKS allocates)
 *          - If sharedKeyAlias is non-NULL: empty blob (size=0, data=NULL)
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksEncapsulate(const struct HksBlob *keyAlias, const struct HksParamSet *paramSet,
    const struct HksBlob *sharedKeyAlias, const struct HksParamSet *sharedKeyParamSet,
    struct HksEncapsulationResult *encapResult);

/**
 * @brief ML-KEM decapsulation operation
 * @param keyAlias private key alias for decapsulation (required)
 * @param paramSet required parameter set for decapsulation (required)
 * @param sharedKeyAlias alias for storing the derived shared key (optional)
 *        - If NULL: sharedSecret will be returned to caller
 *        - If non-NULL: shared key will be stored
 * @param sharedKeyParamSet parameter set for the stored shared key
 *        - Required if sharedKeyAlias is non-NULL
 *        - Ignored if sharedKeyAlias is NULL
 * @param ciphertext ciphertext to decapsulate (required)
 * @param sharedSecret output shared secret
 *        - If sharedKeyAlias is NULL: output buffer provided by caller (required)
 *        - If sharedKeyAlias is non-NULL: ignored (can be NULL)
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksDecapsulate(const struct HksBlob *keyAlias, const struct HksParamSet *paramSet,
    const struct HksBlob *sharedKeyAlias, const struct HksParamSet *sharedKeyParamSet,
    struct HksBlob *encapOrsharedSecret);

/**
 * @brief Get anonymous certificate chain for bridge scheme.
 * SA reads stored challenge and does anonymous attestation internally.
 * @param keyAlias key alias
 * @param paramSet paramSet (can be empty)
 * @param certChain output cert chain blob (caller pre-allocates buffer)
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksGetAnonCertChain(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSet, struct HksBlob *certChain);

/**
 * @brief Get non-anonymous certificate chain for bridge scheme.
 * SA reads persisted cert chain (stored on attest success) and returns it.
 * @param keyAlias key alias
 * @param paramSet paramSet (can be empty)
 * @param certChain output cert chain blob (caller pre-allocates buffer)
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksGetCertChain(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSet, struct HksBlob *certChain);

/**
 * @brief Persist arbitrary certificate data (CERTCHAIN_ / USRCERT_ / CACERT_ prefixed).
 * @param keyAlias storage alias (with certificate prefix)
 * @param paramSet paramSet (can be empty)
 * @param data data blob to persist
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksSetStorage(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSet, const struct HksBlob *data);

/**
 * @brief Read persisted certificate data (CERTCHAIN_ / USRCERT_ / CACERT_ prefixed).
 * @param keyAlias storage alias (with certificate prefix)
 * @param paramSet paramSet (can be empty)
 * @param data output data blob (caller pre-allocates buffer)
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksGetStorage(const struct HksBlob *keyAlias,
    const struct HksParamSet *paramSet, struct HksBlob *data);

/**
 * @brief Check existence of persisted certificate data (CERTCHAIN_ / USRCERT_ / CACERT_ prefixed).
 * @param keyAlias storage alias (with certificate prefix)
 * @param paramSet paramSet (can be empty)
 * @return HKS_SUCCESS if exists, HKS_ERROR_NOT_EXIST if not
 */
HKS_API_EXPORT int32_t HksStorageExist(const struct HksBlob *keyAlias, const struct HksParamSet *paramSet);

/**
 * @brief Big-numble exponent mod x = a^e mod n
 * @param x result
 * @param a base
 * @param e exponent
 * @param n modulus
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksBnExpMod(struct HksBlob *x, const struct HksBlob *a,
    const struct HksBlob *e, const struct HksBlob *n);

/**
 * @brief Check whether the device key exists
 * @param paramSet required parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HcmIsDeviceKeyExist(const struct HksParamSet *paramSet);

/**
 * @brief Validate certificate chain
 * @param certChain certificate chain needs to validate
 * @param paramSetOut parameter set out
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksValidateCertChain(const struct HksCertChain *certChain, struct HksParamSet *paramSetOut);

/**
 * @brief Update operation
 * @param handle operation handle
 * @param paramSet required parameter set
 * @param inData the data to update
 * @param outData output data
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksUpdate(const struct HksBlob *handle, const struct HksParamSet *paramSet,
    const struct HksBlob *inData, struct HksBlob *outData);

/**
 * @brief Abort operation
 * @param handle operation handle
 * @param paramSet required parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksAbort(const struct HksBlob *handle, const struct HksParamSet *paramSet);

/**
 * @brief Get key alias list
 * @param paramSet required parameter set
 * @param outData key alias list
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksListAliases(const struct HksParamSet *paramSet, struct HksKeyAliasSet **outData);

/**
 * @brief Rename key alias
 * @param oldKeyAlias the old key alias
 * @param paramSet required parameter set
 * @param newKeyAlias the new key alias
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksRenameKeyAlias(const struct HksBlob *oldKeyAlias, const struct HksParamSet *paramSet,
    const struct HksBlob *newKeyAlias);

/**
 * @brief Change key storage level
 * @param keyAlias key alias
 * @param srcParamSet required source parameter set
 * @param destParamSet required destination parameter set
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksChangeStorageLevel(const struct HksBlob *keyAlias, const struct HksParamSet *srcParamSet,
    const struct HksParamSet *destParamSet);

/**
 * @brief get huks inner error log
 * @return error huks message
 */
HKS_API_EXPORT const char *HksGetErrorMsg(void);

/**
 * @brief Set crypto extension policy for the specified user (PC only, in-memory).
 *        Only the enterprise auth sa is allowed to call, others get HKS_ERROR_NO_PERMISSION.
 *        Duplicate (bundleName, cryptoAbilityName) pair keeps the table unchanged and
 *        returns HKS_SUCCESS; over HKS_CRYPTO_EXT_MAX_PER_USER returns HKS_ERROR_EXCEED_LIMIT.
 *        Returns HKS_ERROR_API_NOT_SUPPORTED when the policy config is disabled.
 * @param userId target user id
 * @param bundleName bundle name of the crypto extension
 * @param cryptoAbilityName ability name of the crypto extension
 * @return error code, see hks_type.h
 */
HKS_API_EXPORT int32_t HksSetCryptoExtensionPolicy(int32_t userId, const struct HksBlob *bundleName,
    const struct HksBlob *cryptoAbilityName);
#endif

#ifdef __cplusplus
}
#endif

#endif /* HKS_API_H */
