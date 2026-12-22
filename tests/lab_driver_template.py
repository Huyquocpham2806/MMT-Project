"""Fill only after Huy/Duong provide real lab observation hooks; never returns fake ACKs."""

from __future__ import annotations


class LabDriver:
    def prepare(self, kind: str, trial: str) -> str:
        # Select a test device, restore unlocked/old-policy state and target a fresh version.
        raise NotImplementedError("Need real Dashboard session and device observer")

    def click(self, kind: str, trial: str, target: str) -> None:
        # Automate #save or #lock-now on the actual Dashboard, with existing auth/CSRF.
        # Do not substitute direct POST, and do not copy secrets into evidence files.
        raise NotImplementedError("Need a real UI driver")

    def observe(self, kind: str, trial: str, target: str) -> dict:
        # HTTP receipt, cached policy and LockWorkStation() return are NOT application proof.
        # A bounded observer must confirm policy enforced / Windows session locked.
        raise NotImplementedError("Need correlated evidence from the test device")

    def close(self) -> None:
        """Release observer/browser handles; never reset a real user's workstation."""


def create_driver() -> LabDriver:
    return LabDriver()
