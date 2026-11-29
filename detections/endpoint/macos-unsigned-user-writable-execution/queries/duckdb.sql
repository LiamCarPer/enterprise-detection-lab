SELECT case_id FROM events
WHERE json_extract_string(doc, '$.source') = 'macos-endpoint'
  AND json_extract_string(doc, '$.event_class') = 'process_exec'
  AND json_extract(doc, '$.process.code_signed') = false
  AND json_extract_string(doc, '$.process.path') LIKE '/Users/%/Library/Caches/%'
ORDER BY case_id;
