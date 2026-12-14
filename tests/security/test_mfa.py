"""Second factor for page sign-in (REQ-CISO-021; spec 13.5, Appendix A A-35).

AT-081 is waived in this run: REQ-CISO-021 is SHOULD here by conductor ruling
and not built (A-35). The waiver record is the ``prd-waiver`` / ``AT-081``
entry of ``security/waivers.json`` (spec 10.6) with the operator's sign-off, and
``docs/evidence/phase-2/waivers/AT-081-whole-test.md`` (QA W-A35-01). Per spec
13.2 this is the only skipped test the L suite allows; the skip message
carries the A-35 reason text.
"""

from __future__ import annotations

import pytest

A35_REASON = ("REQ-CISO-021 is not built in this run (Appendix A, A-35); PRD section 4.2"
              " waiver rule for a SHOULD-only test")

pytestmark = pytest.mark.at("AT-081")


@pytest.mark.skip(reason=A35_REASON)
def test_second_factor_required_before_approve():
    """If built: enrolment and challenge pass; sign-in without the factor cannot approve."""
