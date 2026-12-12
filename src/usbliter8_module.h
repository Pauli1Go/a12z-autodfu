#pragma once

#include <cstdint>

struct UsbLiter8Device {
    uint16_t cpid = 0;
    bool pwnd = false;
};

struct UsbDeviceIds {
    uint16_t vid = 0;
    uint16_t pid = 0;
};

struct DfuGenerationSignature {
    uint8_t failure_stage = 0;
    uint16_t descriptor_length = 0;
    uint16_t preflight_actual = 0;
    uint16_t full_actual = 0;
    uint16_t serial_length = 0;
    bool nonc_present = false;
    bool snon_present = false;
    uint16_t nonc_length = 0;
    uint16_t snon_length = 0;
    uint64_t nonc_hash = 0;
    uint64_t snon_hash = 0;
};

bool usbliter8ModuleInit();
bool usbliter8ProbeUsb(UsbDeviceIds &ids, uint32_t timeout_ms);
bool usbliter8DetectDfu(UsbLiter8Device &device, uint32_t timeout_ms);
bool usbliter8IdentifyDfuOnce(UsbLiter8Device &device);
bool usbliter8ReadDfuString(uint8_t index, char *ascii, uint32_t capacity);
bool usbliter8ReadDfuGenerationSignature(DfuGenerationSignature &signature);
bool usbliter8ReadDfuGenerationSignatureCurrent(
    DfuGenerationSignature &signature);
int usbliter8Run(UsbLiter8Device &device);
int usbliter8RunT8027Race(UsbLiter8Device &device, uint32_t abort_sof_phase_us);
int usbliter8RunT8027LongProbe(UsbLiter8Device &device,
                              uint32_t lockref_pre_us,
                              uint32_t lockref_post_us);
int usbliter8RunT8027LongProbeConfig(UsbLiter8Device &device,
                                    uint32_t lr_part1_iters,
                                    uint32_t lr_part2_iters,
                                    uint32_t lr_sleep_us,
                                    uint32_t lockref_pre_us,
                                    uint32_t lockref_post_us);
int usbliter8RunT8027ZeroProbe(UsbLiter8Device &device);
int usbliter8RunT8027PostSofProbe(UsbLiter8Device &device, uint32_t phase_us);
int usbliter8RunT8027FastTokenProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastFullProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastPreProbe(UsbLiter8Device &device,
                                 uint32_t lockref_pre_us);
int usbliter8RunT8027FastPostProbe(UsbLiter8Device &device,
                                  uint32_t lockref_post_us);
int usbliter8RunT8027FastResetProbe(UsbLiter8Device &device,
                                   uint32_t reset_interval_acks);
int usbliter8RunT8027FastAbortRefreshProbe(UsbLiter8Device &device,
                                          uint32_t refresh_interval_acks);
int usbliter8RunT8027FastPostAbortResetProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastUpstreamAbortProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastOut4Probe(UsbLiter8Device &device);
int usbliter8RunT8027FastOut4Data1Probe(UsbLiter8Device &device);
int usbliter8RunT8027FastNarrowExactProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastZeroExactProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastTaskcopyProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastTaskcopyControlProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastTaskcopyWatchdogProbe(UsbLiter8Device &device,
                                              bool redirect_x21);
int usbliter8RunT8027FastTaskcopyHandlerProbe(UsbLiter8Device &device);
int usbliter8RunT8027FaultframeProbe(UsbLiter8Device &device,
                                    bool dctl_target,
                                    uint32_t candidate = 0);
bool usbliter8T8027FaultframeHardwareEnabled();
int usbliter8RunT8027FastNoAbortProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastNoSofProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastNoFrameProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastWidthProbe(UsbLiter8Device &device, uint32_t data_len);
int usbliter8RunT8027FastWidth8Probe(UsbLiter8Device &device);
int usbliter8RunT8027FastHistoricalProbe(UsbLiter8Device &device);
int usbliter8RunT8027FastDepthProbe(UsbLiter8Device &device, uint32_t critical_depth);
int usbliter8RunT8027FastStateProbe(UsbLiter8Device &device, uint32_t task_state);
int usbliter8RunT8027FastShiftProbe(UsbLiter8Device &device, int32_t task_shift);
int usbliter8RunT8027DirectFullProbe(UsbLiter8Device &device);
int usbliter8RunT8027OriginalIrqProbe(UsbLiter8Device &device);
int usbliter8RunT8027WatchdogOracle(UsbLiter8Device &device);
int usbliter8RunT8027WatchdogOracleState(UsbLiter8Device &device,
                                        uint32_t task_state);
int usbliter8RunT8027WatchdogOracleStatePre(UsbLiter8Device &device,
                                           uint32_t task_state,
                                           uint32_t pre_us);
int usbliter8RunT8027WatchdogOracleStatePreShift(
    UsbLiter8Device &device, uint32_t task_state, uint32_t pre_us,
    int32_t task_shift);
int usbliter8RunT8027WatchdogOracleStatePreEdge(UsbLiter8Device &device,
                                               uint32_t task_state,
                                               uint32_t pre_us,
                                               uint32_t edge_delay_us);
int usbliter8RunT8027WatchdogOracleStatePrePostdepth(
        UsbLiter8Device &device, uint32_t task_state, uint32_t pre_us,
        uint32_t delay_us);
int usbliter8RunT8027WatchdogOracleStatePrePostcontext(
        UsbLiter8Device &device, uint32_t task_state, uint32_t pre_us,
        uint32_t delay_us);
int usbliter8RunT8027WatchdogOracleStatePreBssQuiesce(
        UsbLiter8Device &device, uint32_t task_state, uint32_t pre_us,
        uint32_t quiesce_us);
int usbliter8RunT8027WatchdogOracleStatePreAtomic(UsbLiter8Device &device,
                                                 uint32_t task_state,
                                                 uint32_t pre_us);
int usbliter8RunT8027WatchdogOracleStatePreEarly(UsbLiter8Device &device,
                                                uint32_t task_state,
                                                uint32_t pre_us);
int usbliter8RunT8027WatchdogOracleStatePreDepthPrearm(
    UsbLiter8Device &device, uint32_t task_state, uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootOracle(UsbLiter8Device &device,
                                             uint32_t pre_us,
                                             uint32_t task_state,
                                             bool runqueue_node = false,
                                             bool event_node = false,
                                             bool atomic_node = false);
int usbliter8RunT8027NativePanicRebootShift(UsbLiter8Device &device,
                                            uint32_t pre_us,
                                            int32_t task_shift);
int usbliter8RunT8027NativePanicRebootShiftEvent(
    UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
    uint32_t critical_depth);
int usbliter8RunT8027NativePanicRebootShiftSparseEvent(
    UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
    uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us);
int usbliter8RunT8027NativePanicRebootShiftSparseEventDeferred(
    UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
    uint32_t critical_depth, uint32_t lr_gap_us);
int usbliter8RunT8027NativePanicRebootShiftSparseEventHead(
    UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
    uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us);
int usbliter8RunT8027NativePanicRebootShiftSparseEventPending(
    UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
    uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us);
int usbliter8RunT8027NativePanicRebootShiftSparseEventPendingReset(
    UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
    uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us);
int usbliter8RunT8027NativePanicRebootShiftSparseEventContextPendingReset(
    UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
    uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us);
int usbliter8RunT8027NativePanicRebootShiftSparseSelf(
    UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
    uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us,
    uint32_t abort_sof_phase_us);
int usbliter8RunT8027ShiftDepthDescriptor(
    UsbLiter8Device &device, uint32_t critical_depth, uint32_t delay_us);
int usbliter8RunT8027ShiftDepthWrite(UsbLiter8Device &device,
                                    uint32_t critical_depth);
int usbliter8RunT8027ShiftDepthWriteUpper(UsbLiter8Device &device,
                                         uint32_t critical_depth);
int usbliter8RunT8027ShiftDepthWriteUpperFast(UsbLiter8Device &device,
                                             uint32_t critical_depth,
                                             uint32_t abort_sof_phase_us);
int usbliter8RunT8027ShiftDepthGetstateUpperFast(
    UsbLiter8Device &device, uint32_t critical_depth,
    uint32_t abort_sof_phase_us);
int usbliter8RunT8027ShiftNativeUpperFast(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeUpperFastNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeUpperWideNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerWideNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeUpperWideInNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerWideInNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeUpperWideInWakeNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerWideInWakeNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeUpperWideInWakeEdgeNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerWideInWakeEdgeNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerWideInWakeDepthNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerWideInGetstateDepthNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerFullContextWakeNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerCoordinateNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerCoordinatePauseNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027FullLowerCoordinateRecovered(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t lockref_pre_us);
int usbliter8RunT8027FullLowerCoordinateEarlyRaw(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateEarlyRawZero(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateEarlyRawNarrow(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateEarlyRawThree(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateState6EarlyRawThree(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateState6EarlyCanonical4(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateState6EarlyCanonical4IrqLive(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateState6EarlyCanonical4Timer(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateState6EarlyTimerWatchdog(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateState6EarlyTimerCompressed(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateState6EarlyTimerPredepth(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateState6EarlyTimerBootstrapPredepth(
    UsbLiter8Device &device, uint32_t post_abort_quiet_us);
int usbliter8RunT8027State6BootstrapPredepthAbortResetProbe(
    UsbLiter8Device &device, bool prearm_depth);
int usbliter8RunT8027State6BootstrapPredepthWatchdogProbe(
    UsbLiter8Device &device, bool prearm_depth);
int usbliter8RunT8027State6BootstrapPredepthControlWatchdogProbe(
    UsbLiter8Device &device, bool prearm_depth);
int usbliter8RunT8027UsbTaskDepthWatchdogProbe(
    UsbLiter8Device &device, bool signed_invalid);
int usbliter8RunT8027UsbTaskDepthStallConsumerProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027UsbTaskDepthLiveConsumerProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027UsbTaskDepthLiveSetupConsumerProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027UsbTaskDepthLiveOutZlpConsumerProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027UsbTaskDepthLiveOutZlpStallConsumerProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027UsbTaskDepthLiveOutZlpDataControlProbe(
    UsbLiter8Device &device);
int usbliter8RunT8027UsbTaskDepthLiveOutZlpDrainControlProbe(
    UsbLiter8Device &device);
int usbliter8RunT8027UsbTaskDepthLiveOutZlpDrainRetryControlProbe(
    UsbLiter8Device &device);
int usbliter8RunT8027UsbTaskDepthLiveSafeGetstateControlProbe(
    UsbLiter8Device &device);
int usbliter8RunT8027UsbTaskDepthLiveDelayedRawGetstateControlProbe(
    UsbLiter8Device &device);
int usbliter8RunT8027UsbTaskDepthLivePacedRawGetstateControlProbe(
    UsbLiter8Device &device);
int usbliter8RunT8027UsbTaskDepthLiveAllocatorSlackGetstateControlProbe(
    UsbLiter8Device &device);
int usbliter8RunT8027UsbTaskDepthLivePreservingRejectConsumerProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027UsbTaskUpperDepthWatchdogProbe(
        UsbLiter8Device &device, bool signed_invalid);
int usbliter8RunT8027UsbTaskDepthResetWatchdogProbe(
        UsbLiter8Device &device, bool signed_invalid);
int usbliter8RunT8027String1PointerProbe(
    UsbLiter8Device &device, bool zero_pointer, bool post_reset);
int usbliter8RunT8027TaskDepthRawRead(
        UsbLiter8Device &device, uint32_t candidate);
int usbliter8RunT8027TaskDepthRawReadControl(
    UsbLiter8Device &device, bool local_ep0_reopen);
int usbliter8RunT8027TaskDepthKnownPointerOracle(
    UsbLiter8Device &device, bool sacrificial_getstate);
int usbliter8RunT8027String1PointerCanonical4Probe(
        UsbLiter8Device &device);
int usbliter8RunT8027Canonical4DamageProbe(
        UsbLiter8Device &device, uint32_t count);
int usbliter8RunT8027Canonical4HeaderControl(
        UsbLiter8Device &device);
int usbliter8RunT8027Canonical4FinalZlp(
        UsbLiter8Device &device);
int usbliter8RunT8027Canonical4FinalZlpReset(
        UsbLiter8Device &device);
int usbliter8RunT8027Canonical4HoldDelay743(
        UsbLiter8Device &device, uint32_t delay_us);
int usbliter8RunT8027Canonical4FinalOutZlp(
        UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateState6EarlyTimerDfuAlias(
    UsbLiter8Device &device, uint32_t lockref_pre_us,
    bool complete_abort_status, bool preserve_runtime_task);
int usbliter8RunT8027FullLowerCoordinateEarlyRawThreeCensus(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateEarlyRawStackSkip(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateEarlyRawInterleave400(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateEarlyRawSparse4(
    UsbLiter8Device &device, uint32_t four_count);
int usbliter8RunT8027FullLowerCoordinateUpstream(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateUpstreamRaw(
    UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateUpstreamRawSync(
        UsbLiter8Device &device);
int usbliter8RunT8027FullLowerCoordinateUpstreamRawThreeCensus(
        UsbLiter8Device &device, uint32_t reset_recovery_ms,
        uint32_t long_sof_extra_frames, uint32_t lockref_sof_phase_us,
        bool prelockref_wake, bool prelockref_wake_edge,
        bool preserve_runtime_task, bool direct_panic_counter,
        bool direct_main_depth, bool direct_main_state6,
        bool semantic_control_abort, bool raw_in_kick,
        bool state6_prelockref_wake, bool state6_early_no_reset);
int usbliter8RunT8027FullLowerCoordinateUpstreamRawCanonical4Census(
    UsbLiter8Device &device, uint32_t reset_recovery_ms,
    uint32_t lockref_sof_phase_us);
int usbliter8RunT8027FullLowerCoordinateUpstreamRawCanonical4Full(
    UsbLiter8Device &device, uint32_t reset_recovery_ms,
    uint32_t lockref_sof_phase_us);
int usbliter8RunT8027FullLowerCoordinateUpstreamRawCanonical4FullUs(
    UsbLiter8Device &device, uint32_t reset_recovery_us,
    uint32_t lockref_sof_phase_us);
int usbliter8RunT8027FullLowerCoordinateUpstreamControlCanonical4FullUs(
    UsbLiter8Device &device, uint32_t reset_recovery_us,
    uint32_t lockref_sof_phase_us);
int usbliter8RunT8027FullLowerCoordinateUpstreamControlStatusCanonical4FullUs(
    UsbLiter8Device &device, uint32_t reset_recovery_us,
    uint32_t lockref_sof_phase_us);
int usbliter8RunT8027FullLowerCoordinateUpstreamControlStatusCanonical4FullUsWatchdog(
    UsbLiter8Device &device, uint32_t reset_recovery_us,
    uint32_t lockref_sof_phase_us);
int usbliter8RunT8027FullLowerCoordinateUpstreamControlStatusCanonical4FullUsWatchdogDelay(
    UsbLiter8Device &device, uint32_t reset_recovery_us,
    uint32_t lockref_sof_phase_us, uint32_t status_edge_delay_us);
int usbliter8RunT8027FullLowerCoordinateUpstreamControlStatusCanonical4FullUsWatchdogControl(
    UsbLiter8Device &device, uint32_t reset_recovery_us,
    uint32_t lockref_sof_phase_us);
int usbliter8RunT8027FullLowerCoordinateUpstreamRawCanonical4FullUsWatchdog(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us);
int usbliter8RunT8027FullLowerCoordinateUpstreamRawCanonical4FullUsWatchdogControl(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us);
int usbliter8RunT8027FullLowerCoordinateCanonicalDepthResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, bool signed_invalid);
int usbliter8RunT8027FullLowerCoordinateAwakeSentinelNoResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, bool signed_invalid);
int usbliter8RunT8027FullLowerCoordinateContextSafeAwakeSentinelNoResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, bool signed_invalid,
        bool preserve_runtime_task, bool depth_only);
int usbliter8RunT8027FullLowerCoordinatePostcontextDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinatePostcontextWakeDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinatePrecontextWakeDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinatePrecontextFreshDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinatePrecontextFreshPostresetDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinatePrecontextFreshPostresetPreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinateSuspendResumePreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t suspend_idle_target_us,
        uint32_t idle_to_context_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinateSuspendSavedEdgePreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t suspend_idle_target_us,
        uint32_t idle_to_context_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinateSuspendGapEdgePreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t suspend_idle_target_us,
        uint32_t gap_to_context_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinateSuspendSemanticGapEdgePreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t suspend_idle_target_us,
        uint32_t gap_to_context_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinateTranslationStartAbortPreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinateTranslationStartAbortPostcontextProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinateTranslationEdgeAbortPreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinateTranslationEdgeControlPreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinateTranslationEdgeControlOneExitProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_zero);
int usbliter8RunT8027FullLowerCoordinateTranslationEdgeControlOriginalProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinateContextRepairGetstateProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        uint32_t repair_delay_us, bool target_depth_one);
int usbliter8RunT8027FullLowerCoordinateContextPreserveDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateContextPreserveRawProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateContextPreserveDepthOnlyProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateContextPreserveResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateContextPreserveCompressedProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateContextPreserveCompressedResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalContextCompressedResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalSingleAbortCompressedResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalDirectLowerCompressedResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalDirectLowerBoundedContinueProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionSplitBoundedProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionRearmBoundedProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t rearm_gap_us,
        uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerBoundedProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerBoundedStatusEdgeProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerLongProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth);
int usbliter8RunT8027OriginalDartNativeRebootLifecycleProbe(
        UsbLiter8Device &device, uint32_t critical_depth);
int usbliter8RunT8027OriginalDartNativeRebootResetLifecycleProbe(
        UsbLiter8Device &device, uint32_t critical_depth);
int usbliter8RunT8027OriginalDartNativeRebootUpperLifecycleProbe(
        UsbLiter8Device &device, uint32_t critical_depth);
int usbliter8RunT8027OriginalDartPoststreamIdleLifecycleProbe(
        UsbLiter8Device &device, uint32_t critical_depth);
int usbliter8RunT8027OriginalDartPoststreamIdleUpperLifecycleProbe(
        UsbLiter8Device &device, uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullPanicProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDirectPanicProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullPassiveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth, bool return_control,
        uint32_t post_fcall_quiet_us, bool physical_reset_trigger,
        bool dctl_store_target, bool skip_post_bss_reset,
        uint32_t fcall_second_setup_size, int32_t bss_delta);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartControlPassiveProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgePassiveProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgeDepth2PassiveProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgeDepth2DelayPassiveProbe(
    UsbLiter8Device &device, uint32_t status_edge_delay_us,
    bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgeDepth2OwnerZeroPassiveProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgeDepth2OwnerZeroUpstreamPassiveProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgeDepth2OwnerZeroUpstreamSuspendPassiveProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartFreshDispatchPassiveProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartFreshDispatchDepth1PassiveProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartFreshDispatchDepth1PhasePassiveProbe(
    UsbLiter8Device &device, uint32_t lockref_sof_phase_us,
    bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartFreshDispatchResetPassiveProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartReturningPulseProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartReturningPulseNoResetProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartReturningPulseCursorRecoverProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullResetOnlyReturningPulseProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullResetOnlyReturningPulseNoPostBssResetProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullResetOnlyMaterializedRearmPulseProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoPostLongResetProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHoleProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHole6000Probe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHole6000InWarmupProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHole6000InWarmupDepth2Probe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullUpperCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHole6000InWarmupDepth2Probe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullUpperCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHole6000InWarmupDepth1Probe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027PostFcallFreshTimerPositiveOracleProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027DartAicBridgePositiveOracleProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027DartAicPrePcUnmaskOracleProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027DartUnit7DirectShellcodeProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027DartUnit7FullAbortTargetProbe(
        UsbLiter8Device &device);
int usbliter8RunT8027DartUnit7CleanupReconnectFullAbortProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027Ops3AbortConsumerProbe(UsbLiter8Device &device);
int usbliter8RunT8027Ops3Wd1ConsumerProbe(
        UsbLiter8Device &device, bool control);
int usbliter8RunT8027Ops3Wd1StateConsumerProbe(
        UsbLiter8Device &device, bool control);
int usbliter8RunT8027Ops3Wd1SettledConsumerProbe(
        UsbLiter8Device &device, bool control);
int usbliter8RunT8027Ops3Wd1RestoreConsumerProbe(
        UsbLiter8Device &device, bool control);
int usbliter8RunT8027Ops3Wd1RecoveredConsumerProbe(
        UsbLiter8Device &device, bool control);
int usbliter8RunT8027Ops3DefaultLifecycleProbe(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3PostbssResetRearmAbortReleased();
int usbliter8RunT8027Ops3PostbssResetRearmAbort(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3PrebssStandardStatusReleased();
int usbliter8RunT8027Ops3PrebssStandardStatus(UsbLiter8Device &device);
bool usbliter8T8027Ops3PostlongStandardStatusReleased();
int usbliter8RunT8027Ops3PostlongStandardStatus(UsbLiter8Device &device);
bool usbliter8T8027Ops3PostlongResetStandardStatusReleased();
int usbliter8RunT8027Ops3PostlongResetStandardStatus(UsbLiter8Device &device);
bool usbliter8T8027Ops3PostlongResetSecondStatusReleased();
int usbliter8RunT8027Ops3PostlongResetSecondStatus(UsbLiter8Device &device);
bool usbliter8T8027Ops3LongIdleSecondStatusPairReleased();
int usbliter8RunT8027Ops3LongIdleSecondStatusPair(UsbLiter8Device &device);
bool usbliter8T8027Ops3Lr1IdleSecondStatusPairReleased();
int usbliter8RunT8027Ops3Lr1IdleSecondStatusPair(UsbLiter8Device &device);
bool usbliter8T8027Ops3PostlockrefStandardStatusReleased();
int usbliter8RunT8027Ops3PostlockrefStandardStatus(UsbLiter8Device &device);
bool usbliter8T8027Ops3PostlockrefDrainStatusReleased();
int usbliter8RunT8027Ops3PostlockrefDrainStatus(UsbLiter8Device &device);
bool usbliter8T8027Ops3PostresetStandardStatusReleased();
int usbliter8RunT8027Ops3PostresetStandardStatus(UsbLiter8Device &device);
bool usbliter8T8027Ops3Postlr1StandardStatusReleased();
int usbliter8RunT8027Ops3Postlr1StandardStatus(UsbLiter8Device &device);
bool usbliter8T8027Ops3Prelr1ScrubStatusReleased();
int usbliter8RunT8027Ops3Prelr1ScrubStatus(UsbLiter8Device &device);
bool usbliter8T8027Ops3Prelr1ScrubDfuFullStatusReleased();
int usbliter8RunT8027Ops3Prelr1ScrubDfuFullStatus(UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltReplayCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltReplayCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1CalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Calibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1ToggleCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1ToggleCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1RawstatusCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1RawstatusCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1RawdiagCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1RawdiagCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1AllnakCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1AllnakCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint385CalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint385Calibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint385DrainCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint385DrainCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint385PostzlpCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint385PostzlpCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint385QuietCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint385QuietCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltPrelr1QuietCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltPrelr1QuietCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint193QuietCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint193QuietCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint97QuietCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint97QuietCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint49QuietCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint49QuietCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint49PdmatchedCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint49PdmatchedCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint25PdmatchedCalibrationReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint25PdmatchedCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint25IntracontractPairReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint25IntracontractPair(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint13IntracontractPairReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint13IntracontractPair(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint13ControlfirstPairReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint13ControlfirstPair(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint7ControlfirstPairReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint7ControlfirstPair(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint4ControlfirstPairReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint4ControlfirstPair(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint4PostresetPairReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint4PostresetPair(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint4SecondstatusReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint4Secondstatus(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint2ControlfirstPairReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint2ControlfirstPair(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3ClearhaltLr1Checkpoint3ControlfirstPairReleased();
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint3ControlfirstPair(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3AllocatorTransportCalibrationReleased();
int usbliter8RunT8027Ops3AllocatorTransportCalibration(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops3PoststateDispatchCalibration(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops3SourceBindCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Checkm8GenerationReleased();
int usbliter8RunT8027Checkm8Generation(
        UsbLiter8Device &device, uint32_t phase, bool target,
        const DfuGenerationSignature &signature);
bool usbliter8T8027Checkm8SparseOwnerCalibrationReleased();
int usbliter8RunT8027Checkm8SparseOwnerCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Checkm8SparseOwnerRestoreCalibrationReleased();
int usbliter8RunT8027Checkm8SparseOwnerRestoreCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Checkm8ResetOnlyCalibrationReleased();
int usbliter8RunT8027Checkm8ResetOnlyCalibration(UsbLiter8Device &device);
int usbliter8RunT8027Ops3CpuSourceBindCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuStoreThenServiceCalibrationReleased();
int usbliter8RunT8027Ops3CpuStoreThenServiceCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuServiceStoreResignalCalibrationReleased();
int usbliter8RunT8027Ops3CpuServiceStoreResignalCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuStoreServiceResignalCalibrationReleased();
int usbliter8RunT8027Ops3CpuStoreServiceResignalCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuDirectParserRearmCalibrationReleased();
int usbliter8RunT8027Ops3CpuDirectParserRearmCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuDirectParserDualOracleCalibrationReleased();
int usbliter8RunT8027Ops3CpuDirectParserDualOracleCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuAbortZlpPairReleased();
int usbliter8RunT8027Ops3CpuAbortZlpPair(
        UsbLiter8Device &device, bool target);
bool usbliter8T8027Ops3CpuZlpStatusCalibrationReleased();
int usbliter8RunT8027Ops3CpuZlpStatusCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuZlpStatusPreSlot4InCalibrationReleased();
int usbliter8RunT8027Ops3CpuZlpStatusPreSlot4InCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuZlpStatusPreSlot4ClearhaltCalibrationReleased();
int usbliter8RunT8027Ops3CpuZlpStatusPreSlot4ClearhaltCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuZlpStatusPreSlot4DualInCalibrationReleased();
int usbliter8RunT8027Ops3CpuZlpStatusPreSlot4DualInCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuZlpStatusPostFirstDualInCalibrationReleased();
int usbliter8RunT8027Ops3CpuZlpStatusPostFirstDualInCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuZlpStatusPostFirstDelayedDualInCalibrationReleased();
int usbliter8RunT8027Ops3CpuZlpStatusPostFirstDelayedDualInCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3CpuZlpStatusPostFirstDelayedDualInCorrectedReleased();
int usbliter8RunT8027Ops3CpuZlpStatusPostFirstDelayedDualInCorrected(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops3RomDctlDispatchCalibration(
    UsbLiter8Device &device);
bool usbliter8T8027Ops3RomDctlZlpWakeCalibrationReleased();
int usbliter8RunT8027Ops3RomDctlZlpWakeCalibration(
    UsbLiter8Device &device, bool target);
bool usbliter8T8027IrqShallMaskServiceCalibrationReleased();
int usbliter8RunT8027IrqShallMaskServiceCalibration(
    UsbLiter8Device &device, bool target);
bool usbliter8T8027IrqShallMaskDctlPairReleased();
int usbliter8RunT8027IrqShallMaskDctlPair(
        UsbLiter8Device &device, bool target);
bool usbliter8T8027IrqShallMaskWd1TargetReleased();
int usbliter8RunT8027IrqShallMaskWd1Target(UsbLiter8Device &device);
bool usbliter8T8027IrqShallMaskWd1SuspendReleased();
int usbliter8RunT8027IrqShallMaskWd1Suspend(UsbLiter8Device &device);
bool usbliter8T8027Ops3RomReinitDctlCalibrationReleased();
int usbliter8RunT8027Ops3RomReinitDctlCalibration(
        UsbLiter8Device &device);
bool usbliter8T8027Ops3RomReinitNextirqCalibrationReleased();
int usbliter8RunT8027Ops3RomReinitNextirqCalibration(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops3PostserviceRomDctlCalibration(
    UsbLiter8Device &device);
int usbliter8RunT8027Ops3PostserviceRombaseDctlCalibration(
    UsbLiter8Device &device);
int usbliter8RunT8027Ops3RombaseDirectDctlCalibration(
    UsbLiter8Device &device);
int usbliter8RunT8027UsbSuspWorkerServiceCalibration(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops3EarlyState6ScrubCalibration(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops3AbortLifecycleV2Probe(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops3ForeignFillerCalibration(
        UsbLiter8Device &device);
int usbliter8RunT8027DartUnit7DefaultPanicProbe(
        UsbLiter8Device &device, bool control);
int usbliter8RunT8027DartState4Probe(
        UsbLiter8Device &device, bool control);
int usbliter8RunT8027DartUnit7RomReconnectProbe(
        UsbLiter8Device &device, bool control);
int usbliter8RunT8027DartUnit7Ops8DirectShellcodeProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027DartUnit7Ops8PreResetDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027DartUnit7Ops8SeededPreResetDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027DartUnit7Ops8PhasePreResetDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027DartUnit7Ops8DualSlotPreResetDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027DartUnit7Ops8CacheColdDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027DartUnit7Ops8RomShutdownDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops8TerminalRomShutdownDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops8TerminalSuspendWakeRomShutdownDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops8TerminalDirectDctlDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops8TerminalDirectDctlSuspendWakeDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops8PendingClearingSelftriggerDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops8PendingQuietSelftriggerDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops8PendingStatusConsumerDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops8PendingRomStatusConsumerDiagnostic(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops8RomSnakStatusConsumerPair(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027Ops8RomSnakAck0OffsetPair(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027Ops7CachelineShutdownPair(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027Ops7CachelineShutdownPollPair(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027Ops8ResetCivacSelftriggerPair(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027Ops8ResetCivacAck0PhasePair(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027Ops8ResetCivacCalibratedSlotPair(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027Ops8ResetCivacConsumerPair(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027Ops8ResetCivacPretriggerConsumer(
        UsbLiter8Device &device);
int usbliter8RunT8027Ops8ResetCivacSplitPointerConsumer(
    UsbLiter8Device &device);
int usbliter8RunT8027Ops8ResetCivacQuietConsumer(
    UsbLiter8Device &device, uint32_t quiet_us);
int usbliter8RunT8027Ops8ResetCivacPredrainConsumer(
    UsbLiter8Device &device);
int usbliter8RunT8027Ops8SourcePointerReadback(UsbLiter8Device &device);
int usbliter8RunT8027Ops8SourceRequestProvenancePair(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027Ops8SourcePrefixProvenancePair(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027Ops8StatusCalibration(UsbLiter8Device &device);
int usbliter8RunT8027Ops8StatusBurstCalibration(UsbLiter8Device &device);
int usbliter8RunT8027PostFcallDirectEntryMultiholePulseProbe(
        UsbLiter8Device &device);
int usbliter8RunT8027OriginalDartFullAbortFreshTimerOracleProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027OriginalDartStatusEdgeFreshTimerOracleProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027OriginalDartStatusEdgeDirectPulseOracleProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027OriginalDartPreabortUnmaskDirectPulseOracleProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027OriginalPredartUnmaskDirectPulseOracleProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027NativeWd1DoubleGetstatusCalibration(
    UsbLiter8Device &device);
int usbliter8RunT8027DirectPanicIrqContinuityProbe(
    UsbLiter8Device &device, uint32_t panic_counter);
int usbliter8RunT8027DirectPanicIrqPulseProbe(
    UsbLiter8Device &device, uint32_t panic_counter);
int usbliter8RunT8027DirectPanicFiqTimerProbe(
    UsbLiter8Device &device, uint32_t panic_counter);
int usbliter8RunT8027ActiveFaultframeDctlProbe(
    UsbLiter8Device &device, bool dctl_target);
int usbliter8RunT8027NativeWd1LongIdleCalibration(
        UsbLiter8Device &device);
int usbliter8RunT8027NativeWd1DoubleGetstatus20sCalibration(
        UsbLiter8Device &device);
int usbliter8RunT8027NativeWd1AbortClearlenCalibration(
        UsbLiter8Device &device);
int usbliter8RunT8027UsbTaskDepthStateOracle(
    UsbLiter8Device &device, uint32_t critical_depth);
int usbliter8RunT8027UsbTaskDepthSettleOracle(
    UsbLiter8Device &device, uint32_t critical_depth,
    uint32_t prewrite_settle_us);
int usbliter8RunT8027UsbTaskUpperDepthSettleOracle(
    UsbLiter8Device &device, uint32_t critical_depth,
    uint32_t prewrite_settle_us);
int usbliter8RunT8027UsbTaskDepthConsumerOracle(void);
int usbliter8RunT8027UsbTaskDepthIdentifyConsumerOracle(void);
int usbliter8RunT8027UsbTaskDepthIdentifyConsumerRecoveryOracle(
    uint32_t reset_recovery_ms);
int usbliter8RunT8027IdentifyRetryWithoutResetOracle(
    uint32_t reset_recovery_ms);
int usbliter8RunT8027IdentifyTwiceNoResetOracle(void);
int usbliter8RunT8027DirectPanicCounterSettleOracle(void);
int usbliter8RunT8027DirectPanicCounterZlpSettleOracle(void);
int usbliter8RunT8027DirectPanicCounterPrefixSettleOracle(void);
int usbliter8RunT8027UsbTaskDepthResetStateOracle(
        UsbLiter8Device &device, uint32_t critical_depth);
int usbliter8RunT8027UsbTaskDepthResetStateStage1(UsbLiter8Device &device);
int usbliter8RunT8027UsbTaskDepthResetStateStage2(
        UsbLiter8Device &device, uint32_t critical_depth);
int usbliter8RunT8027UsbTaskDepthBaselineStage2(
    UsbLiter8Device &device, bool write_depth2);
int usbliter8RunT8027UsbTaskDepthResetOnlyStage2(UsbLiter8Device &device);
int usbliter8RunT8027DirectPanicCounterLifecycleOracleProbe(
        UsbLiter8Device &device, bool counter_control);
int usbliter8RunT8027DirectPanicCounterLifecycleOracleRecoveryProbe(
        UsbLiter8Device &device, bool counter_control,
        uint32_t reset_recovery_us);
int usbliter8RunT8027DirectPanicCounterLifecycleSemanticAbortProbe(
        UsbLiter8Device &device, bool counter_control);
int usbliter8RunT8027DirectPanicCounterLifecycleFullAbortProbe(
        UsbLiter8Device &device, bool counter_control);
int usbliter8RunT8027DirectPanicCounterLifecycleFullAbortFirst50Probe(
        UsbLiter8Device &device, bool counter_control);
int usbliter8RunT8027ResetOnlyOriginalTransactionLr1RetryProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us);
int usbliter8RunT8027ResetOnlyOriginalTransactionLr1InWarmupProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullTimerCallbackPulseProbe(
        UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullIrqStackHolePulseProbe(
        UsbLiter8Device &device, bool canonical_stream_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullIrqFullStackHolePulseProbe(
        UsbLiter8Device &device, bool canonical_stream_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartCleanupSlotPulseProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartCleanupSlotResetPulseProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartCleanupSlotSemanticAbortPulseProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartCleanupSlotFullAbortDirectPulseProbe(
    UsbLiter8Device &device, bool return_control);
int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartCleanupUnmaskProbe(
    UsbLiter8Device &device, bool cleanup_control);
int usbliter8RunT8027FullLowerCoordinatePostcontextWakeOneExitProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_zero);
int usbliter8RunT8027ShiftNativeLowerCanonicalReset(
    UsbLiter8Device &device, uint32_t observe_us);
int usbliter8RunT8027ShiftNativeUpperCanonicalReset(
    UsbLiter8Device &device, uint32_t observe_us);
int usbliter8RunT8027ShiftNativeUpperFullContextCanonicalReset(
    UsbLiter8Device &device, uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerFullContextCanonicalReset(
    UsbLiter8Device &device, uint32_t observe_us);
int usbliter8RunT8027ShiftNativeRuntimeFullContextCanonicalReset(
    UsbLiter8Device &device, uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerFastNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerEventFastNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerEventDeferredFastNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerEventLinkedDeferredFastNormalized(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027ShiftNativeLowerFast(
    UsbLiter8Device &device, uint32_t abort_sof_phase_us,
    uint32_t observe_us);
int usbliter8RunT8027NativePanicRebootShiftSparseRunqueue(
    UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
    uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us,
    uint32_t abort_sof_phase_us);
int usbliter8RunT8027FullShiftSparse(UsbLiter8Device &device,
                                    uint32_t pre_us,
                                    uint32_t lr_gap_us,
                                    bool runqueue_node,
                                    uint32_t critical_depth,
                                    uint32_t abort_sof_phase_us,
                                    bool watchdog_target,
                                    bool irq_census_target,
                                    bool late_enqueue_target);
int usbliter8RunT8027NativePanicRebootPlus80(UsbLiter8Device &device,
                                             uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootOriginalSplit(UsbLiter8Device &device,
                                                    uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootSleep(UsbLiter8Device &device,
                                            uint32_t pre_us,
                                            uint32_t lr_sleep_us);
int usbliter8RunT8027NativePanicRebootDepth0(UsbLiter8Device &device,
                                             uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootDepth0Quiesce(UsbLiter8Device &device,
                                                    uint32_t pre_us,
                                                    uint32_t frames);
int usbliter8RunT8027NativePanicRebootReadyQuiesce(UsbLiter8Device &device,
                                                   uint32_t pre_us,
                                                   uint32_t frames);
int usbliter8RunT8027NativePanicRebootEventDepth0(UsbLiter8Device &device,
                                                  uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootWakeWindow(UsbLiter8Device &device,
                                                 uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootWakeWindowGic(UsbLiter8Device &device,
                                                    uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootWakeGicReady(UsbLiter8Device &device,
                                                   uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootWakeGicReadyLive(UsbLiter8Device &device,
                                                       uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootAbortStatus(UsbLiter8Device &device,
                                                  uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootLrSplit(UsbLiter8Device &device,
                                              uint32_t pre_us,
                                              uint32_t lr_part1);
int usbliter8RunT8027NativePanicRebootLrSafe(UsbLiter8Device &device,
                                             uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootLrSafeSleep(UsbLiter8Device &device,
                                                  uint32_t pre_us,
                                                  uint32_t lr_sleep_us);
int usbliter8RunT8027NativePanicRebootLrCompressed(UsbLiter8Device &device,
                                                   uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootLrCompressedSelf(
    UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootLrCompressedDeferred(
    UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootLrCompressedReset(
    UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootLrContextReset(
    UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027DartCleanupOracle(UsbLiter8Device &device, bool spin);
int usbliter8RunT8027DartCleanupPollOracle(UsbLiter8Device &device,
                                           bool spin);
int usbliter8RunT8027DartCleanupZlpOracle(UsbLiter8Device &device,
                                          bool spin);
int usbliter8RunT8027DartCleanupFullControlOracle(UsbLiter8Device &device);
int usbliter8RunT8027DartCleanupFullResetOracle(UsbLiter8Device &device);
int usbliter8RunT8027DfuDispatchProbe(UsbLiter8Device &device);
int usbliter8RunT8027DfuAbortDispatchProbe(UsbLiter8Device &device);
int usbliter8RunT8027DfuEventProbe(UsbLiter8Device &device,
                                   bool abort_request);
int usbliter8RunT8027NativePanicRebootLrContext(UsbLiter8Device &device,
                                                uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootLrContextSelf(UsbLiter8Device &device,
                                                    uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootUsbDartIrq(UsbLiter8Device &device,
                                                uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootLrContextQuiet(UsbLiter8Device &device,
                                                     uint32_t pre_us,
                                                     uint32_t quiet_us);
int usbliter8RunT8027NativePanicRebootDeferredAbort(UsbLiter8Device &device,
                                                    uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootDeferredControlAbort(
    UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootDeferredAbortStatus(
    UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027NativePanicRebootDeferredAbortReset(
    UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027FullLrContext(UsbLiter8Device &device,
                                   uint32_t pre_us);
int usbliter8RunT8027CleanupCallbackOracle(UsbLiter8Device &device,
                                           uint32_t pre_us,
                                           bool target);
int usbliter8RunT8027StallCallbackOracle(UsbLiter8Device &device,
                                         uint32_t pre_us,
                                         bool target);
int usbliter8RunT8027SparseLockrefOracle(UsbLiter8Device &device,
                                         uint32_t pre_us,
                                         bool target);
int usbliter8RunT8027SparseGetstateOracle(UsbLiter8Device &device,
                                          uint32_t pre_us,
                                          bool target);
int usbliter8RunT8027SparseGetstateDepth2Oracle(UsbLiter8Device &device,
                                                uint32_t pre_us,
                                                bool bus_reset);
int usbliter8RunT8027SparseGetstateResetTarget(UsbLiter8Device &device,
                                               uint32_t pre_us);
int usbliter8RunT8027SparseGetstateSettleDepth2(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t settle_ms);
int usbliter8RunT8027SparseGetstatePreResetDepth2(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t pre_reset_ms);
int usbliter8RunT8027SparseDescriptorOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth,
    uint32_t pre_reset_ms, uint32_t reset_count, uint32_t inter_reset_ms,
    bool intermediate_request);
int usbliter8RunT8027SparseDescriptorOriginalDepthOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027SparseDescriptorOriginalSplitOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027SparseDescriptorOriginalContextOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027SparseDescriptorFullLrOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027SparseDescriptorFullLrSplitOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027SparseDescriptorFullLrOriginalOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027SparseDescriptorFullLrMetadataSafeOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027SparseDescriptorFullLrSimdSafeOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027SparseDescriptorFullLrContextFootprintOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027SparseCallbackOracle(
        UsbLiter8Device &device, uint32_t pre_us, bool target);
int usbliter8RunT8027SparseCallbackBase0Oracle(
        UsbLiter8Device &device, uint32_t pre_us, bool target);
int usbliter8RunT8027SparseGetStatusOracle(
        UsbLiter8Device &device, uint32_t pre_us, bool target);
int usbliter8RunT8027BssGetStatusCallbackOracle(
        UsbLiter8Device &device, uint32_t pre_us, bool target);
int usbliter8RunT8027BssGetStatusCallbackContextFootprintOracle(
        UsbLiter8Device &device, uint32_t pre_us, bool target);
int usbliter8RunT8027ParserCheckpointOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t checkpoint);
int usbliter8RunT8027ParserLongPrefixOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t long_acks);
int usbliter8RunT8027ParserChecksumSafePrefixOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t long_acks);
int usbliter8RunT8027ParserChecksumSafeDelayOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t delay_us);
int usbliter8RunT8027ParserChecksumSafeOut34Oracle(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027ParserChecksumSafeData1_34Oracle(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027ParserChecksumSafeSeparator35Oracle(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027ParserChecksumSafeSeparatorLongOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t logical_setups);
int usbliter8RunT8027ParserChecksumSafeInSeparatorLongOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t logical_setups);
int usbliter8RunT8027ParserChecksumSafeOutTailOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t long_acks);
int usbliter8RunT8027ParserOutCheckpointOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t checkpoint);
int usbliter8RunT8027OutBssProbe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027InPreBssProbe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027InBssProbe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027InX22Probe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027InTriggerProbe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027InTriggerAbortInProbe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027InDepth0ExitProbe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027InConsumerProbe(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027InConsumerPlus24Probe(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027InConsumerLateAtomicProbe(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth);
int usbliter8RunT8027InConsumerCoordinateProbe(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth, int32_t bias);
int usbliter8RunT8027InTriggerOriginalLockrefProbe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027InTriggerOriginalPost37Probe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027InTriggerUpstreamProbe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027OutX22Probe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027OutTriggerProbe(
        UsbLiter8Device &device, uint32_t pre_us);
int usbliter8RunT8027SparseDescriptorFullLrSleepOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth,
    uint32_t lr_sleep_us);
int usbliter8RunT8027SparseDescriptorFullLrFineSleepOracle(
    UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth,
    uint32_t lr_sleep_us, uint32_t lr_sleep_extra_cycles);
int usbliter8RunT8027EventWakeOracle(UsbLiter8Device &device,
                                     uint32_t pre_us);
int usbliter8RunT8027EventWakeInOracle(UsbLiter8Device &device,
                                       uint32_t pre_us);
int usbliter8RunT8027EventWakeResetOracle(UsbLiter8Device &device,
                                          uint32_t pre_us);
int usbliter8RunT8027EventWakeResetGicOracle(UsbLiter8Device &device,
                                             uint32_t pre_us);
int usbliter8RunT8027LateRunqueueOracle(UsbLiter8Device &device,
                                        uint32_t pre_us,
                                        bool target_head);
int usbliter8RunT8027LateRunqueueOneshotOracle(UsbLiter8Device &device,
                                               uint32_t pre_us,
                                               bool target_head);
int usbliter8RunT8027DwcWatchdogOracle(UsbLiter8Device &device,
                                      int32_t bss_delta,
                                      bool semantic_abort_trigger = false,
                                      bool semantic_dctl_oracle = false);
int usbliter8RunT8027DfuStateReadbackOracle(UsbLiter8Device &device);
int usbliter8RunT8027DfuStatePreBssOracle(UsbLiter8Device &device);
int usbliter8RunT8027TimerWatchdogOracle(UsbLiter8Device &device);
