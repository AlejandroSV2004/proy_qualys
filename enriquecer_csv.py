import os
import csv
import json


DETECCIONES_DIR = os.path.join(os.getcwd(), 'public', 'detecciones_partes', 'part_1')
CSV_IN_PATH = os.path.join(DETECCIONES_DIR, 'vulnerabilidades_noviembre_unificado.csv')
CSV_OUT_PATH = os.path.join(DETECCIONES_DIR, 'vulnerabilidades_noviembre_unificado_enriquecido.csv')
KB_JSON_PATH = os.path.join(DETECCIONES_DIR, 'kb_noviembre.json')


def load_kb_json(path):
    with open(path, 'r', encoding='utf-8') as f:
        kb = json.load(f)
    kb_map = {}
    for item in kb:
        qid = str(item.get('QID', '')).strip()
        kb_map[qid] = item
    return kb_map

def enriquecer_csv():
    kb_map = load_kb_json(KB_JSON_PATH)

    with open(CSV_IN_PATH, 'r', encoding='utf-8') as fin, open(CSV_OUT_PATH, 'w', encoding='utf-8', newline='') as fout:
        reader = csv.reader(fin)
        writer = csv.writer(fout)
        
        headers = next(reader)

        if 'Title_KB' not in headers:
            headers += ['Title_KB', 'CVSS3_Base', 'CVSS3_Temporal']
        writer.writerow(headers)
        
        qid_idx = headers.index('QID') if 'QID' in headers else 6
        
        for row in reader:
            qid = str(row[qid_idx]).strip()
            kb_entry = kb_map.get(qid, {})

            title_kb = kb_entry.get('TITLE', 'N/A')
            cvss3_base = kb_entry.get('CVSS_V3', {}).get('BASE', 'N/A') if isinstance(kb_entry.get('CVSS_V3'), dict) else 'N/A'
            cvss3_temp = kb_entry.get('CVSS_V3', {}).get('TEMPORAL', 'N/A') if isinstance(kb_entry.get('CVSS_V3'), dict) else 'N/A'

            row += [title_kb, cvss3_base, cvss3_temp]
            writer.writerow(row)
    print(f"✅ CSV enriquecido generado en: {CSV_OUT_PATH}")

if __name__ == "__main__":
    enriquecer_csv()
