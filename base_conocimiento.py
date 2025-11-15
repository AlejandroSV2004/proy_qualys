import os
import requests
from dotenv import load_dotenv

load_dotenv()

QUALYS_USER = os.getenv('QUALYS_USER')
QUALYS_PASS = os.getenv('QUALYS_PASS')
QUALYS_API_URL = os.getenv('QUALYS_API_URL', 'https://qualysapi.qualys.com')

API_ENDPOINT = f"{QUALYS_API_URL.rstrip('/')}/api/2.0/fo/knowledge_base/vuln/"
PARAMS = {
    'action': 'list',
    'details': 'All',
}

OUTPUT_PATH = os.path.join(
    'public', 'detecciones_partes', 'part_1', 'kb_noviembre.xml'
)

def main():
    print("🟢 Descargando base de conocimiento de Qualys (noviembre 2025)...")
    response = requests.post(
        API_ENDPOINT,
        headers={'X-Requested-With': 'curl'},
        data=PARAMS,
        auth=(QUALYS_USER, QUALYS_PASS),
        verify=False,
        timeout=600
    )
    response.raise_for_status()

    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    with open(OUTPUT_PATH, 'wb') as f:
        f.write(response.content)
    print(f"✅ Archivo guardado en: {OUTPUT_PATH}")

if __name__ == "__main__":
    main()
