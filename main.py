import os
import requests
import xmltodict
import json
from dotenv import load_dotenv
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def download_and_process(url, part_dir, part_num, session, auth):
    print(f"\n📥 Descargando parte {part_num}: {url}")
    resp = session.get(url, auth=auth, verify=False, timeout=600, headers={'X-Requested-With': 'Python'})
    resp.raise_for_status()
    out_xml = os.path.join(part_dir, f"detecciones_lote{part_num}.xml")
    with open(out_xml, "wb") as f:
        f.write(resp.content)
    with open(out_xml, "r", encoding="utf-8") as f:
        xml = f.read()
    det_dict = xmltodict.parse(xml)
    hosts = det_dict.get('HOST_LIST_VM_DETECTION_OUTPUT', {}) \
                    .get('RESPONSE', {}) \
                    .get('HOST_LIST', {}) \
                    .get('HOST', [])

    if isinstance(hosts, dict):
        hosts = [hosts]

    results = []
    for host in hosts:
        detections = host.get('DETECTION_LIST', {}).get('DETECTION', [])
        if isinstance(detections, dict):
            detections = [detections]
        for det in detections:
            results.append({
                'host_manual_ip': '',
                'Host IP': host.get('IP',''),
                'DNS': host.get('DNS',''),
                'Hostname': host.get('NETBIOS', host.get('DNS','')),
                'OS': host.get('OS',''),
                'Asset ID': host.get('ASSET_ID',''),
                'QID': det.get('QID'),
                'Title': det.get('TITLE', 'N/A'),
                'QDS': det.get('QDS', 'N/A'),
                'QDS_FACTORS': det.get('QDS_FACTORS', 'N/A'),
                'Severity': det.get('SEVERITY', 'N/A'),
                'Exploitable_Detalle': det.get('EXPLOITABILITY', 'N/A'),
                'FIRST_FOUND_DATETIME': det.get('FIRST_FOUND_DATETIME', ''),
                'LAST_FOUND_DATETIME': det.get('LAST_FOUND_DATETIME', ''),
                'LAST_TEST_DATETIME': det.get('LAST_TEST_DATETIME', ''),
                'LAST_UPDATE_DATETIME': det.get('LAST_UPDATE_DATETIME', ''),
                'Status': det.get('STATUS', 'N/A')
            })
    out_json = os.path.join(part_dir, f"detecciones_lote{part_num}.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    print(f"✅ Guardado: {out_json} ({len(results)} detecciones en parte)")

    warning = det_dict.get('HOST_LIST_VM_DETECTION_OUTPUT', {}) \
                      .get('RESPONSE', {}) \
                      .get('WARNING')
    next_url = None
    if warning and isinstance(warning, dict):
        next_url = warning.get('URL', None)
    return next_url

def main():
    load_dotenv()
    QUALYS_USER = os.getenv('QUALYS_USER')
    QUALYS_PASS = os.getenv('QUALYS_PASS')
    API_BASE = os.getenv('QUALYS_API_URL', 'https://qualysapi.qualys.com').rstrip('/')
    BASE_DIR = os.path.join(os.getcwd(), 'public', 'detecciones_partes')
    os.makedirs(BASE_DIR, exist_ok=True)

    session = requests.Session()
    part = 1
    params = {
        "action": "list",
        "status": "New,Active,Re-Opened,Fixed",
        "truncation_limit": "500",
        "show_qds": "1",
        "show_qds_factors": "1"
    }
    url = f"{API_BASE}/api/2.0/fo/asset/host/vm/detection/"
    print(f"Iniciando descarga paginada.")
    total_detections = 0

    while url:
        part_dir = os.path.join(BASE_DIR, f'part_{part}')
        os.makedirs(part_dir, exist_ok=True)
        this_url = url if part > 1 else url + "?" + "&".join(f"{k}={v}" for k,v in params.items())
        url = download_and_process(this_url, part_dir, part, session, (QUALYS_USER, QUALYS_PASS))
        part += 1

    print(f"\n🟢 Proceso terminado. Todas las partes descargadas en subcarpetas.")

if __name__ == "__main__":
    main()
