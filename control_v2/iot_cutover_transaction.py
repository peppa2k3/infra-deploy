"""Journalled admin-only cutover orchestration. The generic broker is unchanged."""
from infra_deploy.protocol import require

PHASES=("planned","narrowed","archived","demo_stopped","private_starting","public_starting","healthy","completed","rolling_back","rolled_back")

def transition(state,phase,save):
    require(phase in PHASES,"Invalid migration phase")
    state={**state,"phase":phase}
    save(state)
    return state

def recover(state,ops,save):
    # Never grant the old alias while the real public candidate might still run.
    state=transition(state,"rolling_back",save)
    ops.withdraw_candidate(state)
    ops.restore_demo_files(state)
    ops.start_demo(state)
    ops.verify_demo(state)
    ops.restore_policy(state)
    ops.verify_rollback(state)
    return transition(state,"rolled_back",save)

def converge(state,ops,save):
    require(state["phase"]=="planned","A partial migration requires explicit rollback")
    try:
        state=transition(state,"narrowed",save)
        ops.narrow_policy(state)
        state=transition(state,"archived",save)
        ops.archive_demo_files(state)
        state=transition(state,"demo_stopped",save)
        ops.stop_demo(state)
        state=transition(state,"private_starting",save)
        ops.prepare_private(state)
        state=transition(state,"public_starting",save)
        ops.start_public(state)
        ops.verify_public(state)
        state=transition(state,"healthy",save)
        ops.verify_commit(state)
        return transition(state,"completed",save)
    except BaseException as original:
        # Bounded stage + exception class are useful even when the raw
        # exception might contain secrets. Optional diagnostics must NEVER
        # prevent rollback.
        failed_phase=state["phase"]
        try:
            if hasattr(ops,"report_failure"): ops.report_failure(state,original)
        except BaseException:
            pass
        try: recover(state,ops,save)
        except BaseException as recovery:
            raise RuntimeError(f"Migration failed during {failed_phase}; rollback incomplete; retry explicit rollback under admin review") from recovery
        raise RuntimeError(f"Migration failed during {failed_phase}; exact prior demo restored; candidate data retained") from original
