import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

from fastapi import HTTPException
from pydantic import ValidationError

from appsec.analytics import bucket, summarize
from appsec.analytics_api import Filters, export, scope


class AnalyticsTests(unittest.TestCase):
    def test_known_denominators_and_empty_window(self):
        start=datetime(2026,1,1,tzinfo=UTC);end=start+timedelta(days=1)
        apps=[{'id':'a','assigned':True},{'id':'b','assigned':False}]
        runs=[{'id':'run','application_id':'a','at':start.isoformat(),'results':[{'control_id':'django.hsts','decision':'pass','evidence_ref':'abc'},{'control_id':'secrets.no_findings','decision':'unknown','evidence_ref':'unavailable'}]}]
        result=summarize(apps,runs,start,end)
        self.assertEqual(result['metrics']['policy_adoption_rate']['value'],.5)
        self.assertEqual(result['metrics']['control_pass_rate']['denominator'],2)
        self.assertEqual(result['metrics']['unknown_control_rate']['value'],.5)
        self.assertEqual(result['metrics']['evidence_coverage']['value'],.5)
        self.assertIsNone(summarize([],[],start,end)['metrics']['control_pass_rate']['value'])

    def test_bucket_and_exclusive_boundary(self):
        self.assertEqual(bucket('2026-01-07T00:00:00Z','week'),'2026-01-05')
        self.assertEqual(bucket('2026-01-07T00:00:00Z','month'),'2026-01-01')
        start=datetime(2026,1,1,tzinfo=UTC);end=start+timedelta(days=1)
        r={'application_id':'a','at':end.isoformat(),'results':[{'control_id':'django.hsts','decision':'pass'}]}
        self.assertEqual(summarize([], [r],start,end)['runs'],[])

    def test_invalid_filters_scope_and_exports(self):
        with self.assertRaises(ValidationError):Filters(start='2026-01-02',end='2026-01-01')
        with patch('appsec.analytics_api.access',side_effect=HTTPException(403)),self.assertRaises(HTTPException):scope(MagicMock(),'outsider','20000000-0000-0000-0000-000000000001')
        value={'metrics':{'total_applications':{'value':2,'numerator':2,'denominator':None}}}
        self.assertEqual(export(value,'json'),value)
        self.assertIn(b'total_applications,2,2,',export(value,'csv').body)
        self.assertTrue(export(value,'pdf').body.startswith(b'%PDF'))
