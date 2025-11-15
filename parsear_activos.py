import os
import json


BASE_DIR = os.path.join(os.getcwd(), 'public', 'detecciones_partes', 'part_1')
IN_FILE = os.path.join(BASE_DIR, 'base.txt')
OUT_FILE = os.path.join(BASE_DIR, 'activos_por_grupo.json')

def main():
    if not os.path.exists(IN_FILE):
        print(f"❌ Archivo no encontrado: {IN_FILE}")
        return

    print(f"📄 Leyendo activos/grupos desde: {IN_FILE}")

    activos = []

    with open(IN_FILE, 'r', encoding='utf-8') as f:
        for linea in f:
            linea = linea.strip()
            if not linea or linea.startswith("#"):
                continue
            partes = linea.split('\t')
            if len(partes) < 2:
                continue
            ip = partes[1].strip()
            grupo = partes[0].strip()
            activos.append({'IP': ip, 'Grupo': grupo})

    print(f"✅ Activos parseados: {len(activos)}")
    with open(OUT_FILE, 'w', encoding='utf-8') as f:
        json.dump(activos, f, ensure_ascii=False, indent=2)
    print(f"💾 Datos guardados como JSON en: {OUT_FILE}")

if __name__ == "__main__":
    main()
