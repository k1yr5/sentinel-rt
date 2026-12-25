"""Stages: recon -> fingerprint -> checks -> prove -> report."""

from . import checks, fingerprint, prove, recon, report_stage

STAGE_FUNCS = {
    "recon": recon.run,
    "fingerprint": fingerprint.run,
    "checks": checks.run,
    "prove": prove.run,
    "report": report_stage.run,
}

__all__ = ["STAGE_FUNCS"]
