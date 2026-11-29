SELECT case_id FROM events
WHERE json_extract_string(doc, '$.source') = 'azure-activity'
  AND json_extract_string(doc, '$.event_class') = 'role_assignment'
  AND json_extract_string(doc, '$.result') = 'success'
  AND json_extract(doc, '$.pim_eligible') = false
ORDER BY case_id;
