import os
import glob
import json
import csv
from datetime import datetime

DETECCIONES_DIR = os.path.join(os.getcwd(), 'public', 'detecciones_partes', 'part_1')
ACTIVOS_FILE = os.path.join(DETECCIONES_DIR, 'activos_por_grupo.json')
KB_JSON = os.path.join(DETECCIONES_DIR, 'kb_noviembre_solo_qid_cvss3.json')
OUT_CSV_FINAL = os.path.join(DETECCIONES_DIR, 'vulnerabilidades_noviembre_unificado.csv')
START_DATE = datetime(2025, 11, 1)

headers = [
    'Mes',
    'Tipo de Activo',
    'Host IP',
    'DNS',
    'Hostname',
    'OS',
    'QID',
    'Title',
    'Severity',
    'Exploitable_Detalle',
    'Riesgo Qualys',
    'QDS Score',
    'FIRST_FOUND_DATETIME',
    'LAST_FOUND_DATETIME',
    'LAST_TEST_DATETIME',
    'LAST_UPDATE_DATETIME',
    'CVSS3_Base',
    'CVSS3_Temporal'
]

def load_kb_json(path):
    kb_map = {}
    with open(path, 'r', encoding='utf-8') as f:
        kb = json.load(f)
        print(f"[DEPURACIÓN] Se cargaron {len(kb)} entradas en la KB.")
        for item in kb:
            qid = str(item.get('QID', '')).strip()
            kb_map[qid] = {
                'TITLE': item.get('TITLE', 'N/A'),
                'CVSS3_Base': item.get('CVSS3_Base', 'N/A'),
                'CVSS3_Temporal': item.get('CVSS3_Temporal', 'N/A')
            }
    print(f"[DEPURACIÓN] KB final contiene {len(kb_map)} QID únicos")
    return kb_map

def is_november_or_later(det):
    for field in [
        "FIRST_FOUND_DATETIME", "LAST_FOUND_DATETIME",
        "LAST_TEST_DATETIME", "LAST_UPDATE_DATETIME"
    ]:
        date_str = det.get(field)
        try:
            if date_str:
                dt = datetime.strptime(date_str[:10], "%Y-%m-%d")
                if dt >= START_DATE:
                    return True
        except Exception:
            continue
    return False

def format_datetime(val):
    if not val or not isinstance(val, str):
        return 'N/A'
    try:
        dt = datetime.strptime(val[:19], '%Y-%m-%dT%H:%M:%S')
        return dt.strftime('%d/%m/%y;%H:%M:%S')
    except Exception:
        return val

def load_activo_por_grupo(path):
    if not os.path.exists(path):
        print(f"Advertencia: No existe {path}, todas las IPs serán N/A en 'Tipo de Activo'")
        return {}
    with open(path, "r", encoding="utf-8") as f:
        activos = json.load(f)
    ip_to_grupo = {}
    for item in activos:
        ip = item.get("IP")
        grupo = item.get("Grupo")
        if ip is not None:
            ip_to_grupo[ip] = grupo if grupo is not None else 'N/A'
    return ip_to_grupo

def main():
    print(f"Buscando todos los JSON generados...")

    kb_map = load_kb_json(KB_JSON)
    ip_to_grupo = load_activo_por_grupo(ACTIVOS_FILE)
    file_rows = []
    qids_no_encontrados = set()

    for file in glob.glob(os.path.join(DETECCIONES_DIR, "detecciones_lote*.json")):
        print(f"Procesando: {file}")
        with open(file, "r", encoding="utf-8") as f:
            detecciones = json.load(f)

        if isinstance(detecciones, dict):
            if 'detecciones' in detecciones:
                detecciones = detecciones['detecciones']
            else:
                print(f"Advertencia: El archivo {file} no contiene la clave 'detecciones'.")
                continue

        if not isinstance(detecciones, list) or len(detecciones) == 0:
            print(f"Advertencia: El archivo {file} está vacío o no es una lista de dicts.")
            continue

        for det in detecciones:
            if isinstance(det, dict) and is_november_or_later(det):
                qds = det.get('QDS', {})
                if isinstance(qds, dict):
                    riesgo_qualys = qds.get('@severity', 'N/A')
                    qds_score = qds.get('#text', 'N/A')
                elif isinstance(qds, str):
                    riesgo_qualys = 'N/A'
                    qds_score = qds
                else:
                    riesgo_qualys = 'N/A'
                    qds_score = 'N/A'

                host_ip = det.get('Host IP', 'N/A')
                qid = str(det.get('QID', 'N/A')).strip()

                kb_info = kb_map.get(qid, {})
                title_kb = kb_info.get('TITLE', det.get('Title', 'N/A'))
                cvss3_base_kb = kb_info.get('CVSS3_Base', 'N/A')
                cvss3_temporal_kb = kb_info.get('CVSS3_Temporal', 'N/A')

                print(f"[DEPURACIÓN] QID procesado: {qid}")
                if kb_info:
                    print(f"[DEPURACIÓN]   TITLE: {title_kb}")
                    print(f"[DEPURACIÓN]   CVSS3_Base: {cvss3_base_kb}")
                    print(f"[DEPURACIÓN]   CVSS3_Temporal: {cvss3_temporal_kb}")
                else:
                    print(f"[DEPURACIÓN]   QID {qid} no encontrado en KB")
                    qids_no_encontrados.add(qid)

                row = [
                    "Noviembre 2025",
                    ip_to_grupo.get(host_ip, 'N/A'),
                    host_ip,
                    det.get('DNS', 'N/A'),
                    det.get('Hostname', 'N/A'),
                    det.get('OS', 'N/A'),
                    qid,
                    title_kb,
                    det.get('Severity', 'N/A'),
                    det.get('Exploitable_Detalle', 'N/A'),
                    riesgo_qualys,
                    qds_score,
                    format_datetime(det.get('FIRST_FOUND_DATETIME', 'N/A')),
                    format_datetime(det.get('LAST_FOUND_DATETIME', 'N/A')),
                    format_datetime(det.get('LAST_TEST_DATETIME', 'N/A')),
                    format_datetime(det.get('LAST_UPDATE_DATETIME', 'N/A')),
                    cvss3_base_kb,
                    cvss3_temporal_kb
                ]

                file_rows.append(row)

    print(f"💾 Escribiendo CSV final: {OUT_CSV_FINAL} ({len(file_rows)} filas)")
    with open(OUT_CSV_FINAL, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        for fila in file_rows:
            writer.writerow(fila)

    print(f"✅ CSV maestro generado en: {OUT_CSV_FINAL}")
    if qids_no_encontrados:
        print(f"[DEPURACIÓN] QIDs que NO se encontraron en KB: {sorted(list(qids_no_encontrados))}")

if __name__ == "__main__":
    main()
