SELECT case_id FROM events
WHERE json_extract_string(doc, '$.source') = 'aws-cloudtrail'
  AND json_extract_string(doc, '$.service') = 'iam.amazonaws.com'
  AND json_extract_string(doc, '$.action') = 'CreateAccessKey'
  AND json_extract_string(doc, '$.result') = 'success'
ORDER BY case_id;
