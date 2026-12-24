// SPDX-License-Identifier: BSD-2-Clause-Patent
// Definitions of hooks that the patched XNU and the linked drivers reference from components the qemu defconfigs
// leave out. The kernel link needs each symbol even where its caller never runs or treats it as absent. They are weak:
// a linked component that defines a hook (qemu_root_defconfig's display archive defines the first one) replaces it.

#include <stdint.h>

#define STUB __attribute__((weak))

// offline-component-load-probes.patch, bsd_init: called on offline-legacy-register=1 whether or not
// NativeLegacyDisplay is linked. Without it the argument does nothing.
void native_legacy_display_probe(void);
STUB void native_legacy_display_probe(void)
{
}

// NativeVirtioBlock in verified mode (qemu_root_defconfig) asks NativeUfs whether a provider is one of its windows.
// It declares the hook weak, but a static kernel link still requires a definition; -1 means "not a UFS window", the
// same as the hook being absent.
int native_ufs_block_authenticates(void *provider, const char *uuid, uint8_t *digest);
STUB int native_ufs_block_authenticates(void *provider, const char *uuid, uint8_t *digest)
{
  (void)provider;
  (void)uuid;
  (void)digest;
  return -1;
}

// NativeRamBlock keeps the Data overlay in a UFS store when NativeUfs reports a store mode (sheng-data-persist). Mode 0
// is no store, so the Data ramdisk stays in memory and the other hooks are never called; they refuse if they are.
unsigned native_ufs_store_mode(void);
STUB unsigned native_ufs_store_mode(void)
{
  return 0;
}

int native_ufs_store_open(uint64_t blocks, uint64_t *first, const char **why);
STUB int native_ufs_store_open(uint64_t blocks, uint64_t *first, const char **why)
{
  (void)blocks;
  (void)first;
  if (why)
    *why = "no UFS store on this board";
  return 0;
}

int native_ufs_store_read(uint64_t block, uint32_t count, void *buffer);
STUB int native_ufs_store_read(uint64_t block, uint32_t count, void *buffer)
{
  (void)block;
  (void)count;
  (void)buffer;
  return 0;
}

int native_ufs_store_write(uint64_t block, uint32_t count, const void *buffer);
STUB int native_ufs_store_write(uint64_t block, uint32_t count, const void *buffer)
{
  (void)block;
  (void)count;
  (void)buffer;
  return 0;
}

int native_ufs_store_sync(void);
STUB int native_ufs_store_sync(void)
{
  return 0;
}

unsigned native_ufs_store_gpt_check(void);
STUB unsigned native_ufs_store_gpt_check(void)
{
  return 0;
}

// The display archive (qemu_root_defconfig) shares the frame buffer with sheng's boot progress screen, which this
// board does not have. Each definition behaves as the absent hook: the display may always draw, keeps no diagnostic
// mapping and reports no stages.
int boot_progress_prepare_scanout(void);
STUB int boot_progress_prepare_scanout(void)
{
  return 1;
}

void boot_progress_cancel_scanout(void);
STUB void boot_progress_cancel_scanout(void)
{
}

void boot_progress_stage(const char *message);
STUB void boot_progress_stage(const char *message)
{
  (void)message;
}

// The extension rows of sheng's diagnostic page, where KeyStoreProbe.cpp writes its AppleKeyStore counters.
STUB char boot_progress_ext[8][48];

int boot_progress_pulse_anchor(uintptr_t address, uint64_t bytes, unsigned width, unsigned height, unsigned row);
STUB int boot_progress_pulse_anchor(uintptr_t address, uint64_t bytes, unsigned width, unsigned height, unsigned row)
{
  (void)address;
  (void)bytes;
  (void)width;
  (void)height;
  (void)row;
  return 0;
}

// NativeHidInput takes the power and volume buttons from the board's button driver, which registers here. This board has
// none: the sink is dropped and report 2 only carries Home.
void native_buttons_set_sink(void (*sink)(void *, uint32_t), void *context);
STUB void native_buttons_set_sink(void (*sink)(void *, uint32_t), void *context)
{
  (void)sink;
  (void)context;
}

// ArmCpu's optional hooks. The three platform hooks are variables of a kernel with the platform sleep patches; ArmCpu only
// sets them under platform-sleep=1 or armcpu-psci-idle, which this board does not pass. The others are board state that
// its PSCI idle path reads: no external display, panel on, not asleep, no GPU work.
STUB void *arm64_platform_sleep_hook;
STUB void *arm64_platform_idle_enter_hook;
STUB void *arm64_platform_idle_resume_hook;
STUB volatile uint32_t native_external_display_active;
STUB volatile uint32_t native_legacy_panel_off;
STUB volatile uint32_t sheng_system_sleeping;

_Bool sheng_sched_has_active_gpu_render(void);
STUB _Bool sheng_sched_has_active_gpu_render(void)
{
  return 0;
}

// Hooks of display, GPU and storage hardware this board does not have. GopFramebuffer, AppleKeyStoreState and RamBlock declare
// them weak and test their address, but a static kernel link needs a definition, so each answers as hardware that is not
// there. native_ufs_dpu_state has no "mapped" bit (31), which keeps the display off its direct scan-out path and with it
// off every fence and scan-out hook; sheng_dpu_vblank_register refuses, so a timer paces the refresh; the rest report nothing
// or are notifications nobody takes.
STUB volatile uint32_t native_ufs_dpu_state;

#define ABSENT(name, answer) \
  long name(void);           \
  STUB long name(void)       \
  {                          \
    return answer;           \
  }

ABSENT(native_ufs_dpu_map, 0)
ABSENT(native_ufs_store_readv, 0)
ABSENT(native_ufs_store_write_cached, 0)
ABSENT(ml_static_mfree_prepare, 0)
ABSENT(native_dpu_query_ubwc_surface, 0)
ABSENT(native_dpu_retain_ubwc_companion, 0)
ABSENT(native_dpu_set_scanout_slot, 0)
ABSENT(native_dpu_ubwc_companion_matches, 0)
ABSENT(native_dpu_ubwc_ready, 0)
ABSENT(native_adreno_arm_display_watch, 0)
ABSENT(native_adreno_both_rings_fences, 0)
ABSENT(native_adreno_disarm_display_watch, 0)
ABSENT(native_adreno_fences, 0)
ABSENT(native_adreno_fences_detail, 0)
ABSENT(native_adreno_register_display_wake, 0)
ABSENT(native_adreno_ring_done_lockfree, 0)
ABSENT(native_adreno_scanout_released, 0)
ABSENT(native_adreno_surface_fence, 0)
ABSENT(native_gpu_trace_enabled, 0)
ABSENT(native_gpu_trace_record, 0)
ABSENT(native_legacy_surface_copy_value, 0)
ABSENT(native_legacy_surface_plane_element, 0)
ABSENT(native_legacy_surface_plane_height, 0)
ABSENT(native_legacy_surface_plane_offset, 0)
ABSENT(native_legacy_surface_plane_size, 0)
ABSENT(native_legacy_surface_plane_stride, 0)
ABSENT(native_legacy_surface_plane_width, 0)
ABSENT(qcom_dsi_backlight_set_level, 0)
ABSENT(qcom_dsi_backlight_set_nits, 0)
ABSENT(sheng_backlight_set_level, 0)
ABSENT(sheng_display_standby_notify, 0)
ABSENT(sheng_display_standby_wait_awake, 0)
ABSENT(sheng_dpu_vblank_arm, 0)
ABSENT(sheng_dpu_vblank_last_abs, 0)
ABSENT(sheng_dpu_vblank_register, -1)
ABSENT(sheng_gpu_note_display_wait, 0)
