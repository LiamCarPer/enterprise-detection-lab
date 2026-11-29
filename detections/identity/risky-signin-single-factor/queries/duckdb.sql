SELECT case_id FROM events
WHERE json_extract_string(doc, '$.source') = 'entra-signin'
  AND json_extract_string(doc, '$.result') = 'success'
  AND json_extract_string(doc, '$.risk_level') IN ('medium', 'high')
  AND json_extract_string(doc, '$.auth_requirement') = 'singleFactorAuthentication'
  AND json_extract(doc, '$.is_interactive') = true
ORDER BY case_id;
