SELECT case_id FROM events
WHERE json_extract_string(doc, '$.source') = 'gcp-audit'
  AND json_extract_string(doc, '$.event_class') = 'admin_activity'
  AND json_extract_string(doc, '$.action') = 'google.iam.admin.v1.CreateServiceAccountKey'
  AND json_extract_string(doc, '$.result') = 'success'
ORDER BY case_id;
