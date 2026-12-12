#include "sdk/fc_sdk.h"

#include <stddef.h>

/* Compile-time C11 ABI invariants */
_Static_assert(FC_SDK_ABI_VERSION == 3u, "FC_SDK_ABI_VERSION must be 3");
_Static_assert(FC_SDK_MANIFEST_SCHEMA_VERSION == 3u, "FC_SDK_MANIFEST_SCHEMA_VERSION must be 3");
_Static_assert(offsetof(FcRuntimeInfo, struct_size) == 0, "FcRuntimeInfo::struct_size must be first");
_Static_assert(offsetof(FcRuntimeInfo, abi_version) == 4, "FcRuntimeInfo::abi_version must be second");
_Static_assert(offsetof(FcCameraPose, struct_size) == 0, "FcCameraPose::struct_size must be first");
_Static_assert(offsetof(FcCameraPose, abi_version) == 4, "FcCameraPose::abi_version must be second");
_Static_assert(offsetof(FcRayCastHit, struct_size) == 0, "FcRayCastHit::struct_size must be first");
_Static_assert(offsetof(FcRayCastHit, abi_version) == 4, "FcRayCastHit::abi_version must be second");
_Static_assert(offsetof(FcHostApi, struct_size) == 0, "FcHostApi::struct_size must be first");
_Static_assert(offsetof(FcHostApi, abi_version) == 4, "FcHostApi::abi_version must be second");
_Static_assert(offsetof(FcConflictInfo, struct_size) == 0, "FcConflictInfo::struct_size must be first");
_Static_assert(offsetof(FcConflictInfo, abi_version) == 4, "FcConflictInfo::abi_version must be second");
_Static_assert(offsetof(FcModAuditRecord, struct_size) == 0, "FcModAuditRecord::struct_size must be first");
_Static_assert(offsetof(FcModAuditRecord, abi_version) == 4, "FcModAuditRecord::abi_version must be second");
_Static_assert(offsetof(FcTypeInfoView, struct_size) == 0, "FcTypeInfoView::struct_size must be first");
_Static_assert(offsetof(FcTypeInfoView, abi_version) == 4, "FcTypeInfoView::abi_version must be second");
_Static_assert(offsetof(FcFieldInfoView, struct_size) == 0, "FcFieldInfoView::struct_size must be first");
_Static_assert(offsetof(FcFieldInfoView, abi_version) == 4, "FcFieldInfoView::abi_version must be second");
_Static_assert(offsetof(FcHostApi, claim_resource) > offsetof(FcHostApi, get_game_window),
               "v2 FcHostApi members must be strictly appended after v1 fields");
_Static_assert(offsetof(FcHostApi, register_ipc_handler) > offsetof(FcHostApi, set_mod_runtime_state),
               "v3 FcHostApi members must be strictly appended after v2 fields");
_Static_assert(FC_OK == 0, "FC_OK must be 0");
_Static_assert(FC_ERR_CONFLICT == -9, "FC_ERR_CONFLICT must be -9");
_Static_assert(FC_ERR_YIELDED == -10, "FC_ERR_YIELDED must be -10");
_Static_assert(FC_NET_TIER_VERIFIED_VISUAL == 0, "FC_NET_TIER_VERIFIED_VISUAL must be 0");
_Static_assert(FC_NET_TIER_OPAQUE_CODE == 3, "FC_NET_TIER_OPAQUE_CODE must be 3");

int fc_c11_abi_smoke(void) {
    FcRuntimeInfo info;
    info.struct_size = (uint32_t)sizeof(info);
    info.abi_version = FC_SDK_ABI_VERSION;

    FcCameraPose pose;
    pose.struct_size = (uint32_t)sizeof(pose);
    pose.abi_version = FC_SDK_ABI_VERSION;

    FcConflictInfo conflict;
    conflict.struct_size = (uint32_t)sizeof(conflict);
    conflict.abi_version = FC_SDK_ABI_VERSION;
    conflict.existing_mode = (uint32_t)FC_ACCESS_REPLACE;

    FcModAuditRecord rec;
    rec.struct_size = (uint32_t)sizeof(rec);
    rec.abi_version = FC_SDK_ABI_VERSION;
    rec.network_tier = (uint32_t)FC_NET_TIER_VERIFIED_VISUAL;

    FcTypeInfoView tv;
    tv.struct_size = (uint32_t)sizeof(tv);
    tv.abi_version = FC_SDK_ABI_VERSION;

    FcFieldInfoView fv;
    fv.struct_size = (uint32_t)sizeof(fv);
    fv.abi_version = FC_SDK_ABI_VERSION;

    FcHostApi api;
    api.struct_size = (uint32_t)sizeof(api);
    api.abi_version = FC_SDK_ABI_VERSION;

    FcEntity e = NULL;
    FcTypeInfo t = NULL;
    (void)e;
    (void)t;
    return (int)(info.struct_size + pose.struct_size + conflict.struct_size +
                 rec.struct_size + tv.struct_size + fv.struct_size + api.struct_size);
}
