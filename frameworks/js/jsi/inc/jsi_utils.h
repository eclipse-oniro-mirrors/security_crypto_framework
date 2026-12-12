/*
 * Copyright (C) 2024 Huawei Device Co., Ltd.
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

#ifndef JSI_UTILS_H
#define JSI_UTILS_H

#include <cstdint>

#include "blob.h"
#include "jsi_api_common.h"
#include "jsi_list.h"
#include "key_pair.h"
#include "log.h"

namespace OHOS {
namespace ACELite {

HcfResult ParseUint8ArrayToBlob(JSIValue value, HcfBlob *blob);
HcfResult ParseUint8ArrayToDatablob(JSIValue value, HcfBlob *blob);
JSIValue ConstructJSIReturnResult(const HcfBlob *blob);

template<typename T>
T GetValidObjFromJSI(JSIValue jsiValue, const char *propName, LiteAlgType type)
{
    uint32_t addr = static_cast<uint32_t>(JSI::GetNumberProperty(jsiValue, propName));
    if (addr == 0 || !ListFindObjNode(type, addr)) {
        LOGE("invalid native obj addr in jsi value.");
        return nullptr;
    }
    return reinterpret_cast<T>(addr);
}

template<typename T>
T GetValidSubKeyFromJSI(JSIValue jsiValue, const char *subPropName)
{
    uint32_t subAddr = static_cast<uint32_t>(JSI::GetNumberProperty(jsiValue, subPropName));
    if (subAddr == 0) {
        LOGE("invalid sub key addr in jsi value.");
        return nullptr;
    }
    uint32_t keyPairAddr = static_cast<uint32_t>(JSI::GetNumberProperty(jsiValue, "keyPairObj"));
    if (keyPairAddr == 0 || !ListFindObjNode(JSI_ALG_ASY_KEY_PAIR, keyPairAddr)) {
        LOGE("invalid key pair addr in jsi value.");
        return nullptr;
    }
    HcfKeyPair *keyPair = reinterpret_cast<HcfKeyPair *>(keyPairAddr);
    if (subAddr != reinterpret_cast<uint32_t>(keyPair->priKey) &&
        subAddr != reinterpret_cast<uint32_t>(keyPair->pubKey)) {
        LOGE("sub key addr does not belong to key pair.");
        return nullptr;
    }
    return reinterpret_cast<T>(subAddr);
}

}  // namespace ACELite
}  // namespace OHOS
#endif // JSI_UTILS_H
