SELECT case_id FROM events
WHERE json_extract_string(doc, '$.source') = 'sysmon'
  AND json_extract(doc, '$.event_code') = 1
  AND json_extract_string(doc, '$.process.name') IN ('powershell.exe', 'pwsh.exe')
  AND LOWER(json_extract_string(doc, '$.process.command_line')) LIKE '%encodedcommand%'
  AND (json_extract_string(doc, '$.process.parent_name') IS NULL
       OR json_extract_string(doc, '$.process.parent_name') NOT IN ('powershell.exe', 'pwsh.exe', 'corpmgmt.exe'))
ORDER BY case_id;
