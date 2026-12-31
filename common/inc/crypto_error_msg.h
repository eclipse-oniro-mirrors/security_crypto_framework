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

#ifndef HCF_CRYPTO_ERROR_MSG_H
#define HCF_CRYPTO_ERROR_MSG_H

#include "result.h"

#ifdef __cplusplus
extern "C" {
#endif

// Shared HcfResult -> error message mapping, used by both NAPI and ANI to avoid duplicate maintenance.
// Note: HCF_ERR_NAPI and HCF_ERR_ANI share the same value (-20002), so only one case is kept in the implementation.
const char *HcfGetErrMsgByErrCode(HcfResult res);

#ifdef __cplusplus
}
#endif

#endif // HCF_CRYPTO_ERROR_MSG_H
