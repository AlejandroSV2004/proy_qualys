import xml.etree.ElementTree as ET

xml_path = 'public/detecciones_partes/part_1/kb_noviembre.xml'

def get_unique_tags(xml_file):
    tree = ET.parse(xml_file)
    root = tree.getroot()
    tags = set()

    for elem in root.iter():
        tags.add(elem.tag)

    return tags

if __name__ == "__main__":
    unique_tags = get_unique_tags(xml_path)
    print("Etiquetas únicas encontradas en el XML:")
    for tag in sorted(unique_tags):
        print(tag)
