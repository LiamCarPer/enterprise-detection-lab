SELECT case_id FROM events
WHERE json_extract_string(doc, '$.source') = 'entra-audit'
  AND json_extract_string(doc, '$.action') = 'Add owner to service principal'
  AND json_extract_string(doc, '$.result') = 'success'
  AND json_extract_string(doc, '$.resource.type') = 'ServicePrincipal'
ORDER BY case_id;
