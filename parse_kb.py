import os
import xml.etree.ElementTree as ET
import json


BASE_DIR = os.getcwd()
PART1_DIR = os.path.join(BASE_DIR, 'public', 'detecciones_partes', 'part_1')
KB_XML = os.path.join(PART1_DIR, 'kb_noviembre.xml')
OUT_JSON = os.path.join(PART1_DIR, 'kb_noviembre_solo_qid_cvss3.json')

results = []
vuln_total = 0
vuln_vacios = 0


context = ET.iterparse(KB_XML, events=('end',))
for event, elem in context:
    if elem.tag == "VULN":
        vuln_total += 1
        qid_elem = elem.find('QID')
        title_elem = elem.find('TITLE')
        if qid_elem is not None and (qid_elem.text and qid_elem.text.strip()):
            qid = qid_elem.text.strip()
            title = title_elem.text.strip() if (title_elem is not None and title_elem.text) else 'N/A'
            cvss3_base = 'N/A'
            cvss3_temporal = 'N/A'
            cvss3_elem = elem.find('CVSS_V3')
            if cvss3_elem is not None:
                base_elem = cvss3_elem.find('BASE')
                temporal_elem = cvss3_elem.find('TEMPORAL')
                if base_elem is not None and base_elem.text:
                    cvss3_base = base_elem.text.strip()
                if temporal_elem is not None and temporal_elem.text:
                    cvss3_temporal = temporal_elem.text.strip()
            results.append({
                'QID': qid,
                'TITLE': title,
                'CVSS3_Base': cvss3_base,
                'CVSS3_Temporal': cvss3_temporal
            })
        else:
            vuln_vacios += 1

        elem.clear()

print(f"Total <VULN> procesados: {vuln_total}")
print(f"<VULN> vacíos o sin QID: {vuln_vacios}")
print(f"Registros útiles con QID: {len(results)}")
with open(OUT_JSON, "w", encoding="utf-8") as f:
    json.dump(results, f, ensure_ascii=False, indent=2)
print(f"✅ JSON generado en: {OUT_JSON}")
