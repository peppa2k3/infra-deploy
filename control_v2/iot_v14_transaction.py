"""Commit barrier: once public exposure is possible, never restore static auth."""
from infra_deploy.protocol import require
PHASES=("planned","staged","stopped","initialized","private_starting","private_healthy",
        "committed","public_starting","completed","rolling_back","rolled_back")
POST_COMMIT={"committed","public_starting","completed"}
def transition(s,phase,save):
    require(phase in PHASES,"Unknown v1.4 phase")
    out={**s,"phase":phase};save(out);return out
def recover(s,ops,save):
    require(s["phase"] not in POST_COMMIT,"Public exposure possible; only forward recovery")
    s=transition(s,"rolling_back",save)
    ops.restore_legacy(s)
    ops.verify_legacy(s)
    return transition(s,"rolled_back",save)
def diagnostic(s,ops,exc):
    try:
        if hasattr(ops,"report_failure"):ops.report_failure(s,exc)
    except BaseException:pass
def forward(s,ops,save):
    require(s["phase"] in POST_COMMIT,"Missing commit barrier")
    if s["phase"]=="completed":
        ops.verify_public(s);return s
    s=transition(s,"public_starting",save)
    try:
        ops.start_public(s);ops.verify_public(s)
        ops.install_reservation(s)
        return transition(s,"completed",save)
    except BaseException as exc:
        diagnostic(s,ops,exc)
        raise
def converge(s,ops,save):
    require(s["phase"]=="planned","Explicit local recovery required")
    try:
        ops.stage(s);s=transition(s,"staged",save)
        # Journal before stopping; interrupted phases remain rollback eligible.
        s=transition(s,"stopped",save);ops.stop_legacy(s)
        s=transition(s,"initialized",save);ops.initialize(s)
        s=transition(s,"private_starting",save);ops.start_private(s)
        ops.verify_private(s);s=transition(s,"private_healthy",save)
    except BaseException as exc:
        diagnostic(s,ops,exc)
        recover(s,ops,save)
        raise
    # Failure writing the barrier cannot assume it wasn't durably written.
    # Do NOT execute rollback from here.
    s=transition(s,"committed",save)
    return forward(s,ops,save)
