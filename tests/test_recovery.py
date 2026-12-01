from __future__ import annotations

import unittest

from lessonpass import archive
from lessonpass.operations import Service
from lessonpass.storage import Store

from support import DeskCase, LocalClient, NEXT_PIN, OTHER, PASSWORDS, PIN, SITE


class RecoveryProgress(DeskCase):
    def snapshot(self):
        terminal, device = self.terminal()
        member = self.activate(terminal, device)
        bystander = self.review.call("roster/create", site=SITE, name="小苗")
        self.owner.call("roster/link", site=OTHER, member_id=member["member_id"])
        other, other_device = self.terminal(OTHER)
        target = self.root / "backup.sqlite"
        archive.backup(self.lab.store, target)
        return terminal, device, member, other, other_device, target, bystander

    def restored(self, saved):
        recovered = self.root / "restored.sqlite"
        archive.restore(saved, recovered, self.lab.secrets, "fresh recovery phrase", clock=self.lab.clock)
        api = LocalClient(Service(Store(recovered, self.lab.secrets, self.lab.clock)))
        auth = api.call("staff/login", username="owner", password="fresh recovery phrase")
        owner = api.as_staff(auth["staff_session"])
        for name in ("review01", "clerk01"):
            owner.call("staff/password", username=name, password="rotated phrase for " + name)
            owner.call("staff/availability", username=name, enabled=True)
        return api, owner, recovered

    def staff_at(self, api, name):
        return api.as_staff(api.call("staff/login", username=name, password="rotated phrase for " + name)["staff_session"])

    def evidence(self, owner, site, reference, kind, effective_at, member_id=None, **extra):
        payload = {
            "site": site, "reference": reference, "lead": "owner", "kind": kind,
            "effective_at": effective_at, **extra,
        }
        if member_id is not None:
            payload["member_id"] = member_id
        return owner.call("recovery/evidence", **payload)

    def test_out_of_order_evidence_conflict_and_per_point_opening(self):
        terminal, device, member, other, other_device, saved, second = self.snapshot()
        api, owner, recovered = self.restored(saved)
        tick = self.lab.clock.tick
        boundary = tick
        owner.call("recovery/declare", site=SITE, declared_through=boundary)

        # 较早的撤销先登记，再补一份更晚的重新核实：较新的授权必须保留。
        older = self.evidence(owner, SITE, "lead-sheet-a", "eligibility_revoked", tick - 100,
                               member_id=member["member_id"], note="负责人报撤销")
        newer = self.evidence(owner, SITE, "lead-sheet-b", "eligibility_granted", tick - 50,
                               member_id=member["member_id"], note="重新核实后恢复")
        late = self.evidence(owner, SITE, "lead-sheet-c", "eligibility_revoked", tick - 150,
                             member_id=member["member_id"], note="补送的更早撤销")
        self.assertTrue(older["effect"]["applied"])
        self.assertTrue(newer["effect"]["applied"])
        self.assertFalse(late["effect"]["applied"])
        self.assertTrue(late["effect"].get("stale"))

        # 同一时段两种结论，必须先由解决记录收口。
        conflict = self.evidence(owner, SITE, "lead-sheet-d", "eligibility_revoked", tick - 40,
                                  member_id=second["member_id"])
        same_time = self.evidence(owner, SITE, "lead-sheet-e", "eligibility_granted", tick - 40,
                                   member_id=second["member_id"])
        self.assertEqual("conflict", same_time["state"])

        # 跨点挂失：只在本点发现，也要在其它已开放点阻止旧卡。
        lost = self.evidence(owner, SITE, "lead-sheet-f", "credential_lost", boundary,
                              member_id=member["member_id"], note="学员挂失卡片")
        self.assertTrue(lost["effect"]["applied"])
        again = self.evidence(owner, SITE, "lead-sheet-f", "credential_lost", boundary,
                               member_id=member["member_id"], note="学员挂失卡片")
        self.assertTrue(again["duplicate"])
        self.assertFalse(again["recorded"])

        report = owner.call("recovery/report", site=SITE)
        self.assertEqual(boundary, report["site"]["coverage_through"])
        self.assertNotIn("recovery_coverage_incomplete", report["blockers"])
        self.evidence(owner, SITE, "audit-boundary", "boundary", boundary, through=boundary)
        self.assertIn("recovery_conflicts_unresolved", report["blockers"])
        self.error("recovery_conflicts_unresolved", owner, "recovery/open", site=SITE)

        resolution = self.evidence(
            owner, SITE, "lead-sheet-g", "resolution", tick - 20,
            member_id=second["member_id"], resolves=same_time["evidence_id"],
            outcome="granted", note="负责人确认仍在册",
        )
        self.assertEqual("resolved", resolution["state"])
        report = owner.call("recovery/report", site=SITE)
        self.assertNotIn("recovery_conflicts_unresolved", report["blockers"])
        self.assertEqual([], report["doubts"])
        self.assertEqual(boundary, report["site"]["coverage_through"])
        self.assertIn(member["member_id"], [row["member_id"] for row in report["held_credentials"]])
        first_member = next(row for row in report["eligibility"] if row["member_id"] == member["member_id"])
        self.assertEqual("granted", first_member["outcome"])
        self.assertTrue(first_member["registration_enabled"])

        opened = owner.call("recovery/open", site=SITE)
        self.assertEqual("open", opened["site"]["state"])
        self.assertTrue(opened["site"]["enabled"])
        self.error("site_already_open", owner, "recovery/open", site=SITE)

        # 另一处进度更慢：声明了边界但证据不足，不能开放，设备也不能核验。
        owner.call("recovery/declare", site=OTHER, declared_through=boundary)
        partial = owner.call("recovery/report", site=OTHER)
        self.assertIn("recovery_coverage_incomplete", partial["blockers"])
        self.error("recovery_coverage_incomplete", owner, "recovery/open", site=OTHER)
        self.error("identity_unavailable", api.at_terminal(other["terminal_secret"]), "member/begin")
        self.error("site_disabled", owner, "terminals/provision", site=OTHER, label="不该部署")
        self.error("recovery_pending", owner, "sites/availability", site=OTHER, enabled=True)

        # 已开放点：旧设备与旧席位不能复活，按新的人工补发重新核验。
        self.error("identity_unavailable", api.at_terminal(terminal["terminal_secret"]), "member/begin")
        self.error("identity_unavailable",
                   api.at_terminal(terminal["terminal_secret"], device.credentials.member), "member/profile")
        new_terminal = owner.call("terminals/provision", site=SITE, label="恢复后新终端")
        fresh_device = api.at_terminal(new_terminal["terminal_secret"])
        challenge = fresh_device.call("member/begin")["challenge"]
        self.error("identity_unavailable", fresh_device, "member/login", challenge=challenge,
                   badge=member["badge"], pin=PIN)
        clerk = self.staff_at(api, "clerk01")
        reviewer = self.staff_at(api, "review01")
        request = clerk.call("permits/create", site=SITE, member_id=member["member_id"],
                             terminal_id=new_terminal["terminal_id"], kind="recovery", reason="补发新卡")
        voucher = reviewer.call("permits/approve", site=SITE, permit_id=request["permit_id"])
        fresh_device.call("member/collect", code=voucher["pickup_code"], badge=member["badge"], next_pin=NEXT_PIN)
        challenge = fresh_device.call("member/begin")["challenge"]
        login = fresh_device.call("member/login", challenge=challenge, badge=member["badge"], pin=NEXT_PIN)
        seat = api.at_terminal(new_terminal["terminal_secret"], login["member_session"])
        self.assertEqual(member["member_id"], seat.call("member/profile")["member_id"])

        # 跨点学员的旧卡在另一站同样不能恢复认证。
        self.error("identity_unavailable", api.at_terminal(other["terminal_secret"]), "member/login",
                   challenge="A" * 43, badge=member["badge"], pin=PIN)

        # 隔离进度与新授权状态可追溯：另一站仍是关闭，本点事实保持较新结论。
        sites = {row["site"]: row for row in owner.call("sites/list")["sites"]}
        self.assertEqual("open", sites[SITE]["recovery"])
        self.assertEqual("closed", sites[OTHER]["recovery"])
        log = owner.call("audit/list", site=SITE)
        actions = [event["action"] for event in log["events"]]
        self.assertIn("recovery_site_opened", actions)
        self.assertIn("recovery_evidence_recorded", actions)

    def test_restore_cannot_overwrite_and_retry_after_gap_is_clean(self):
        terminal, device, member, other, other_device, saved, second = self.snapshot()
        api, owner, recovered = self.restored(saved)
        initial = recovered.read_bytes()
        with self.assertRaises(FileExistsError):
            archive.restore(saved, recovered, self.lab.secrets, "another phrase", clock=self.lab.clock)
        self.assertEqual(initial, recovered.read_bytes())
        self.assertFalse(list(self.root.glob(".lessonpass-*")))

        owner.call("recovery/declare", site=SITE, declared_through=self.lab.clock.tick)
        self.error("recovery_coverage_incomplete", owner, "recovery/open", site=SITE)
        self.evidence(owner, SITE, "retry-boundary", "boundary", self.lab.clock.tick,
                      through=self.lab.clock.tick)
        self.assertEqual("open", owner.call("recovery/open", site=SITE)["site"]["state"])
        again = owner.call("recovery/report", site=SITE)
        self.assertEqual("open", again["site"]["state"])
        self.assertNotIn("recovery_coverage_incomplete", again["blockers"])


if __name__ == "__main__":
    unittest.main()
