from pathlib import Path
import unittest
import yaml

class WorkflowTests(unittest.TestCase):
    def test_candidate_workflow_is_read_only(self):
        workflow=yaml.load(Path(".github/workflows/build-rules.yml").read_text(),Loader=yaml.BaseLoader)
        self.assertEqual(workflow["permissions"],{"contents":"read"})
        self.assertEqual(workflow["on"]["push"]["branches"],["test/shadowrocket-rules-actions"])
        self.assertNotIn("schedule",workflow["on"])
        jobs=workflow["jobs"]
        self.assertTrue(all(j.get("permissions",{"contents":"read"})=={"contents":"read"} for j in jobs.values()))
        steps=jobs["build"]["steps"]
        self.assertTrue(any("upload-artifact" in s.get("uses","") and s["with"]["path"]=="candidate/" for s in steps))
        self.assertFalse(any("git push" in s.get("run","") for s in steps))
