/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include "jsi_api.h"
#include "jsi_api_common.h"
#include "jsi_api_errcode.h"
#include "jsi_utils.h"
#include "jsi_list.h"
#include <cstring>
#include "securec.h"
#include "log.h"

namespace OHOS {
namespace ACELite {

static bool IsWearableSupportedAlgo(const char *alg)
{
    if (alg == nullptr) {
        return false;
    }
    if (strncmp(alg, "AES128", strlen("AES128")) == 0) {
        return true;
    }
    if (strncmp(alg, "HMAC", strlen("HMAC")) == 0) {
        return true;
    }
    return false;
}

static bool CheckSymKeyGeneratorArgs(const JSIValue *args, uint8_t argsNum, char **alg, JSIValue *errResult)
{
    if ((args == nullptr) || (argsNum != ARRAY_INDEX_ONE)) {
        *errResult = JSI::CreateErrorWithCode(GetJsiErrValueByErrCode(HCF_INVALID_PARAMS),
            "CreateSymKeyGenerator args is err!");
        return false;
    }
    *alg = JSI::ValueToString(args[0]);
    if (*alg == nullptr) {
        *errResult = JSI::CreateErrorWithCode(GetJsiErrValueByErrCode(HCF_INVALID_PARAMS),
            "CreateSymKeyGenerator alg is null!");
        return false;
    }
    if (!IsWearableSupportedAlgo(*alg)) {
        LOGE("CreateSymKeyGenerator algo not support! [Algo]: %{public}s", *alg);
        JSI::ReleaseString(*alg);
        *errResult = JSI::CreateErrorWithCode(GetJsiErrValueByErrCode(HCF_INVALID_PARAMS),
            "CreateSymKeyGenerator algo not support!");
        return false;
    }
    return true;
}

JSIValue CryptoFrameworkLiteModule::CreateSymKeyGenerator(const JSIValue thisVal, const JSIValue *args, uint8_t argsNum)
{
    (void)thisVal;
    char *alg = nullptr;
    JSIValue errResult;
    if (!CheckSymKeyGeneratorArgs(args, argsNum, &alg, &errResult)) {
        return errResult;
    }
    HcfSymKeyGenerator *generator = nullptr;
    HcfResult res = HcfSymKeyGeneratorCreate(alg, &generator);
    if (res != HCF_SUCCESS) {
        LOGE("CreateSymKeyGenerator err %d!", res);
        JSI::ReleaseString(alg);
        return JSI::CreateErrorWithCode(GetJsiErrValueByErrCode(res),
            "CreateSymKeyGenerator HcfSymKeyGeneratorCreate err!");
    }
    res = ListAddObjNode(JSI_ALG_SYM_KEY_GENERATOR,
        static_cast<uint32_t>(reinterpret_cast<uintptr_t>(generator)));
    if (res != HCF_SUCCESS) {
        LOGE("sym key generator add node is %d err!", res);
        HcfObjDestroy(static_cast<void *>(generator));
        JSI::ReleaseString(alg);
        return JSI::CreateErrorWithCode(GetJsiErrValueByErrCode(res), "sym key generator add node err!");
    }
    JSI::ReleaseString(alg);
    JSIValue serviceObj = JSI::CreateObject();
    JSIValue generateSymKey = JSI::CreateFunction(GenerateSymKey);
    JSIValue generateSymKeySync = JSI::CreateFunction(GenerateSymKeySync);
    JSIValue convertKey = JSI::CreateFunction(ConvertSymKey);
    JSIValue convertKeySync = JSI::CreateFunction(ConvertSymKeySync);
    JSI::SetNamedProperty(serviceObj, "generateSymKey", generateSymKey);
    JSI::SetNamedProperty(serviceObj, "generateSymKeySync", generateSymKeySync);
    JSI::SetNamedProperty(serviceObj, "convertKey", convertKey);
    JSI::SetNamedProperty(serviceObj, "convertKeySync", convertKeySync);
    const char *algo = generator->getAlgoName(generator);
    if (algo != nullptr) {
        JSI::SetStringProperty(serviceObj, "algName", algo);
    }
    JSI::SetNumberProperty(serviceObj, "genObj",
        static_cast<double>(static_cast<uint32_t>(reinterpret_cast<uintptr_t>(generator))));
    JSI::ReleaseValueList(generateSymKey, generateSymKeySync, convertKey, convertKeySync, ARGS_END);
    return serviceObj;
}

JSIValue CryptoFrameworkLiteModule::GenerateSymKey(const JSIValue thisVal, const JSIValue *args, uint8_t argsNum)
{
    (void)thisVal;
    (void)args;
    (void)argsNum;
    return JSI::CreateErrorWithCode(GetJsiErrValueByErrCode(HCF_NOT_SUPPORT),
        "GenerateSymKey is not supported on mini device.");
}

JSIValue CryptoFrameworkLiteModule::GenerateSymKeySync(const JSIValue thisVal, const JSIValue *args, uint8_t argsNum)
{
    (void)thisVal;
    (void)args;
    (void)argsNum;
    return JSI::CreateErrorWithCode(GetJsiErrValueByErrCode(HCF_NOT_SUPPORT),
        "GenerateSymKeySync is not supported on mini device.");
}

static HcfResult DoConvertSymKeyCore(JSIValue thisVal, JSIValue keyDataVal, HcfSymKey **outKey)
{
    HcfSymKeyGenerator *generator =
        GetValidObjFromJSI<HcfSymKeyGenerator *>(thisVal, "genObj", JSI_ALG_SYM_KEY_GENERATOR);
    if (generator == nullptr) {
        return HCF_INVALID_PARAMS;
    }
    HcfBlob keyBlob = { .data = nullptr, .len = 0 };
    HcfResult errCode = ParseUint8ArrayToDatablob(keyDataVal, &keyBlob);
    if (errCode != HCF_SUCCESS) {
        return errCode;
    }
    HcfSymKey *key = nullptr;
    HcfResult res = generator->convertSymKey(generator, &keyBlob, &key);
    HcfBlobDataClearAndFree(&keyBlob);
    if (res != HCF_SUCCESS) {
        return res;
    }
    res = ListAddObjNode(JSI_ALG_SYM_KEY, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(key)));
    if (res != HCF_SUCCESS) {
        HcfObjDestroy(static_cast<void *>(key));
        return res;
    }
    *outKey = key;
    return HCF_SUCCESS;
}

JSIValue CryptoFrameworkLiteModule::ConvertSymKey(const JSIValue thisVal, const JSIValue *args, uint8_t argsNum)
{
    if ((args == nullptr) || (argsNum != ARGS_SIZE_TWO)) {
        return JSI::CreateErrorWithCode(GetJsiErrValueByErrCode(HCF_INVALID_PARAMS), "ConvertSymKey args is err!");
    }
    if (args[ARRAY_INDEX_ONE] == nullptr) {
        LOGE("ConvertSymKey promise is not supported.");
        return JSI::CreateErrorWithCode(GetJsiErrValueByErrCode(HCF_NOT_SUPPORT),
            "ConvertSymKey promise is not supported.");
    }
    JSIValue inValue = JSI::GetNamedProperty(args[ARRAY_INDEX_ZERO], "data");
    HcfSymKey *key = nullptr;
    HcfResult ret = DoConvertSymKeyCore(thisVal, inValue, &key);
    JSI::ReleaseValue(inValue);
    if (ret != HCF_SUCCESS) {
        LOGE("ConvertSymKey err %d!", ret);
        CallbackErrorCodeOrDataResult(thisVal, args[ARRAY_INDEX_ONE], ret, JSI::CreateNull());
        return JSI::CreateUndefined();
    }
    JSIValue keyObj = BuildSymKeyObject(key);
    CallbackErrorCodeOrDataResult(thisVal, args[ARRAY_INDEX_ONE], HCF_SUCCESS, keyObj);
    return JSI::CreateUndefined();
}

JSIValue CryptoFrameworkLiteModule::ConvertSymKeySync(const JSIValue thisVal, const JSIValue *args, uint8_t argsNum)
{
    if ((args == nullptr) || (argsNum != ARRAY_INDEX_ONE)) {
        return JSI::CreateErrorWithCode(GetJsiErrValueByErrCode(HCF_INVALID_PARAMS), "ConvertSymKeySync args is err!");
    }
    JSIValue inValue = JSI::GetNamedProperty(args[ARRAY_INDEX_ZERO], "data");
    HcfSymKey *key = nullptr;
    HcfResult ret = DoConvertSymKeyCore(thisVal, inValue, &key);
    JSI::ReleaseValue(inValue);
    if (ret != HCF_SUCCESS) {
        LOGE("ConvertSymKeySync err %d!", ret);
        return JSI::CreateErrorWithCode(GetJsiErrValueByErrCode(ret), "ConvertSymKeySync err!");
    }
    return BuildSymKeyObject(key);
}

void CryptoFrameworkLiteModule::SymKeyGeneratorDestroy(void)
{
    ListDestroy(JSI_ALG_SYM_KEY_GENERATOR);
}

} // namespace ACELite
} // namespace OHOS
