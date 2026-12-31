/*
 * Copyright (c) 2026-2026 Huawei Device Co., Ltd.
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

#include <stddef.h>
#include "crypto_error_msg.h"

// Shared by NAPI and ANI. HCF_ERR_NAPI and HCF_ERR_ANI share the same value (-20002),
// so only one entry is kept.
typedef struct {
    HcfResult code;
    const char *msg;
} HcfErrMsgEntry;

static const HcfErrMsgEntry HCF_ERR_MSG_TABLE[] = {
    { HCF_INVALID_PARAMS,
        "Parameter error. Possible causes: 1. Mandatory parameters are left unspecified; "
        "2. Incorrect parameter types; 3. Parameter verification failed." },
    { HCF_NOT_SUPPORT,
        "Capability not supported. Possible causes: 1. The hardware does not support the capability; "
        "2. The chip does not support the capability; 3. A dependent service feature is not supported." },
    { HCF_ERR_MALLOC, "Memory operation failed." },
    { HCF_ERR_NAPI, "Failed to obtain the native object or convert parameters." },
    { HCF_ERR_PARAMETER_CHECK_FAILED, "Parameter check failed." },
    { HCF_ERR_INVALID_CALL, "Invalid function call." },
    { HCF_ERR_CRYPTO_OPERATION, "Crypto operation error." },
};

const char *HcfGetErrMsgByErrCode(HcfResult res)
{
    for (size_t i = 0; i < sizeof(HCF_ERR_MSG_TABLE) / sizeof(HCF_ERR_MSG_TABLE[0]); i++) {
        if (HCF_ERR_MSG_TABLE[i].code == res) {
            return HCF_ERR_MSG_TABLE[i].msg;
        }
    }
    return "crypto framework error.";
}
