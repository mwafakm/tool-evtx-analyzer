import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import evtx_analyzer as ea

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "sample_data", "sample_events.json")

class TestAnalyzer(unittest.TestCase):
    def setUp(self):
        self.events = ea.load_events(SAMPLE)
        self.report = ea.analyze(self.events)

    def test_loads_all_events(self):
        self.assertEqual(len(self.events), 21)

    def test_counts(self):
        self.assertEqual(self.report["event_counts"]["4625"]["count"], 14)
        self.assertEqual(self.report["event_counts"]["1102"]["count"], 1)

    def test_brute_force_and_compromise_findings(self):
        titles = [f["title"] for f in self.report["findings"]]
        self.assertTrue(any("Brute-force burst" in t for t in titles))
        self.assertTrue(any("Successful logon after" in t for t in titles))

    def test_critical_first(self):
        self.assertEqual(self.report["findings"][0]["severity"], "critical")

    def test_xml_parsing(self):
        xml = """<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><EventID>1102</EventID><TimeCreated SystemTime="2026-10-19T02:31:00Z"/>
        <Computer>WS-LAB-01</Computer><Channel>Security</Channel></System>
        <EventData><Data Name="TargetUserName">admin</Data></EventData></Event></Events>"""
        ev = ea.parse_xml(xml)
        self.assertEqual(ev[0]["event_id"], 1102)
        self.assertEqual(ev[0]["user"], "admin")

if __name__ == "__main__":
    unittest.main()
