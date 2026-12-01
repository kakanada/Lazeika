# Сверка двух снимков интерфейса: размеры и положение ключевых элементов.
# Нужна, чтобы сравнивать админку с клиентом без глаз: берём одинаковые по
# смыслу элементы (верхняя панель, кнопки, карточки) и печатаем их габариты.
import sys
import xml.etree.ElementTree as ET


def nodes(path):
    try:
        tree = ET.parse(path)
    except Exception as e:  # noqa: BLE001
        print(f"{path}: ERR {e}")
        return []
    out = []
    for n in tree.iter("node"):
        b = n.get("bounds", "")
        if b not in ("", "[0,0][0,0]"):
            out.append(
                {
                    "cls": n.get("class", "").split(".")[-1],
                    "text": n.get("text", ""),
                    "desc": n.get("content-desc", ""),
                    "bounds": b,
                }
            )
    return out


def size(b):
    import re

    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", b)
    if not m:
        return (0, 0)
    return (int(m.group(3)) - int(m.group(1)), int(m.group(4)) - int(m.group(2)))


def report(path):
    print("=====", path)
    items = nodes(path)
    buttons = [i for i in items if i["cls"] in ("Button", "MaterialButton")]
    print(f"  кнопок: {len(buttons)}")
    for i in buttons[:12]:
        w, h = size(i["bounds"])
        print(f"    {w:4}x{h:3}  {i['text'] or i['desc']!r}")
    others = [i for i in items if i["cls"] not in ("Button", "MaterialButton")]
    heights = sorted({size(i["bounds"])[1] for i in others if size(i["bounds"])[1] > 0})
    print(f"  высоты текстовых блоков: {heights[:12]}")


if __name__ == "__main__":
    for p in sys.argv[1:]:
        report(p)
