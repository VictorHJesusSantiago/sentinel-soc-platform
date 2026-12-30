"""Windows Event XML parsing, classification, and safe-field retention."""

from __future__ import annotations

import unittest

from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.validation import ValidationError
from sentinel_soc.windows_event import looks_like_windows_event_xml, parse_windows_event_xml


class WindowsEventParserTests(unittest.TestCase):
    def event(self, event_id: int = 4625, data: str = "") -> str:
        return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" />
    <EventID>{event_id}</EventID>
    <Level>0</Level>
    <TimeCreated SystemTime="2026-12-10T09:30:00.000Z" />
    <EventRecordID>9001</EventRecordID>
    <Channel>Security</Channel>
    <Computer>workstation-07.example.test</Computer>
  </System>
  <EventData>{data}</EventData>
</Event>"""

    def test_event_xml_is_dispatched_to_common_event_shape(self) -> None:
        xml = self.event(data='<Data Name="TargetUserName">analyst</Data><Data Name="IpAddress">192.0.2.44</Data>')
        self.assertTrue(looks_like_windows_event_xml(xml))
        parsed = parse_connector_record(xml, "windows-source")
        self.assertEqual(parsed.source_id, "windows-source")
        self.assertEqual(parsed.event_type, "auth_failure")
        self.assertEqual(parsed.outcome, "failure")
        self.assertEqual(parsed.actor, "analyst")
        self.assertEqual(parsed.source_ip, "192.0.2.44")

    def test_successful_and_failed_logon_ids_are_classified(self) -> None:
        success = parse_windows_event_xml(self.event(4624), "s")
        failure = parse_windows_event_xml(self.event(4625), "s")
        self.assertEqual((success["event_type"], success["outcome"]), ("auth_success", "success"))
        self.assertEqual((failure["event_type"], failure["outcome"]), ("auth_failure", "failure"))
        self.assertEqual(failure["severity"], "MEDIUM")

    def test_privileged_group_and_audit_clear_events_are_high_severity(self) -> None:
        for event_id, expected in ((4672, "privilege_change"), (4728, "privilege_change"),
                                   (4732, "privilege_change"), (1102, "audit_log_cleared")):
            with self.subTest(event_id=event_id):
                parsed = parse_windows_event_xml(self.event(event_id), "s")
                self.assertEqual(parsed["event_type"], expected)
                self.assertEqual(parsed["severity"], "HIGH")

    def test_identity_creation_is_visible_as_a_high_severity_change(self) -> None:
        parsed = parse_windows_event_xml(self.event(4720), "s")
        self.assertEqual(parsed["event_type"], "identity_created")
        self.assertEqual(parsed["severity"], "HIGH")

    def test_unmapped_event_ids_use_the_system_level_severity(self) -> None:
        cases = ((1, "CRITICAL"), (2, "HIGH"), (3, "MEDIUM"), (4, "LOW"), (5, "INFO"))
        for level, severity in cases:
            xml = self.event(9999).replace("<Level>0</Level>", f"<Level>{level}</Level>")
            with self.subTest(level=level):
                self.assertEqual(parse_windows_event_xml(xml, "s")["severity"], severity)

    def test_provider_computer_channel_and_record_metadata_are_mapped(self) -> None:
        parsed = parse_windows_event_xml(self.event(), "s")
        attrs = parsed["attributes"]
        self.assertEqual(attrs["provider"], "Microsoft-Windows-Security-Auditing")
        self.assertEqual(attrs["computer"], "workstation-07.example.test")
        self.assertEqual(attrs["log_channel"], "Security")
        self.assertEqual(attrs["record_id"], 9001)
        self.assertEqual(attrs["event_id"], 4625)

    def test_account_selection_prefers_target_user_and_retains_safe_logon_fields(self) -> None:
        xml = self.event(data="""<Data Name="SubjectUserName">SYSTEM</Data>
<Data Name="TargetUserName">guest</Data><Data Name="LogonType">10</Data>
<Data Name="WorkstationName">laptop-9</Data><Data Name="Status">0xC000006D</Data>""")
        parsed = parse_windows_event_xml(xml, "s")
        self.assertEqual(parsed["actor"], "guest")
        self.assertEqual(parsed["attributes"]["logon_type"], "10")
        self.assertEqual(parsed["attributes"]["workstation"], "laptop-9")
        self.assertEqual(parsed["attributes"]["status"], "0xC000006D")

    def test_sensitive_command_line_payloads_are_not_retained(self) -> None:
        xml = self.event(data="""<Data Name="NewProcessName">C:\\Windows\\System32\\tool.exe</Data>
<Data Name="CommandLine">tool.exe --token synthetic-private</Data>""")
        parsed = parse_windows_event_xml(xml, "s")
        rendered = str(parsed)
        self.assertNotIn("CommandLine", rendered)
        self.assertNotIn("synthetic-private", rendered)
        self.assertEqual(parsed["attributes"]["process_name"], "C:\\Windows\\System32\\tool.exe")

    def test_ipv6_addresses_are_canonicalized_and_dns_labels_are_not_ips(self) -> None:
        ipv6 = parse_windows_event_xml(self.event(data='<Data Name="IpAddress">2001:0db8::3</Data>'), "s")
        host = parse_windows_event_xml(self.event(data='<Data Name="IpAddress">client.internal</Data>'), "s")
        self.assertEqual(ipv6["source_ip"], "2001:db8::3")
        self.assertIsNone(host["source_ip"])

    def test_invalid_numeric_ip_values_fail_closed(self) -> None:
        xml = self.event(data='<Data Name="IpAddress">192.0.2.999</Data>')
        with self.assertRaises(ValidationError):
            parse_windows_event_xml(xml, "s")

    def test_event_data_without_an_address_keeps_source_ip_empty(self) -> None:
        parsed = parse_windows_event_xml(self.event(data='<Data Name="TargetUserName">service</Data>'), "s")
        self.assertIsNone(parsed["source_ip"])
        self.assertEqual(parsed["actor"], "service")

    def test_missing_or_duplicate_required_system_fields_are_rejected(self) -> None:
        missing = self.event().replace("<EventID>4625</EventID>", "")
        duplicate = self.event().replace("<EventID>4625</EventID>", "<EventID>4625</EventID><EventID>4624</EventID>")
        for xml in (missing, duplicate):
            with self.subTest(xml=xml), self.assertRaises(ValidationError):
                parse_windows_event_xml(xml, "s")

    def test_duplicate_event_data_names_are_rejected_to_prevent_ambiguity(self) -> None:
        xml = self.event(data='<Data Name="TargetUserName">one</Data><Data Name="targetusername">two</Data>')
        with self.assertRaises(ValidationError):
            parse_windows_event_xml(xml, "s")

    def test_document_type_entities_and_malformed_xml_are_rejected(self) -> None:
        malicious = '<!DOCTYPE Event [<!ENTITY x "expanded">]>' + self.event()
        for xml in (malicious, "<Event><System>", "<NotEvent />"):
            with self.subTest(xml=xml), self.assertRaises(ValidationError):
                parse_windows_event_xml(xml, "s")

    def test_nested_data_elements_and_excessive_records_are_rejected(self) -> None:
        nested = self.event(data='<Data Name="TargetUserName"><Value>alice</Value></Data>')
        with self.assertRaises(ValidationError):
            parse_windows_event_xml(nested, "s")
        oversized_tree = self.event(data="".join(f'<Data Name="Field{i}">x</Data>' for i in range(70)))
        with self.assertRaises(ValidationError):
            parse_windows_event_xml(oversized_tree, "s")

    def test_size_controls_timestamps_levels_and_integer_ranges_are_validated(self) -> None:
        invalid = (
            self.event().replace("2026-12-10T09:30:00.000Z", "yesterday"),
            self.event().replace("<Level>0</Level>", "<Level>999</Level>"),
            self.event().replace("<EventRecordID>9001</EventRecordID>", "<EventRecordID>-1</EventRecordID>"),
        )
        for xml in invalid:
            with self.subTest(xml=xml), self.assertRaises(ValidationError):
                parse_windows_event_xml(xml, "s")
        with self.assertRaises(ValidationError):
            parse_windows_event_xml("<Event>" + "x" * 16_500 + "</Event>", "s")

    def test_xml_size_registration_and_namespace_signature_are_consistent(self) -> None:
        xml = self.event().replace("http://schemas.microsoft.com/win/2004/08/events/event", "example")
        self.assertTrue(looks_like_windows_event_xml(xml))
        self.assertEqual(parse_windows_event_xml(xml, "s")["attributes"]["event_id"], 4625)
        self.assertTrue(looks_like_windows_event_xml("\ufeff" + xml))
        self.assertFalse(looks_like_windows_event_xml("<Events />"))


if __name__ == "__main__":
    unittest.main()
