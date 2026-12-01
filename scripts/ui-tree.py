# Печатает дерево элементов из снимка uiautomator: класс, границы, текст.
# Нужно, чтобы сверять экраны двух приложений без глаз.
import sys
import xml.etree.ElementTree as ET


def dump(path, only_text=True):
    try:
        tree = ET.parse(path)
    except Exception as e:  # noqa: BLE001
        print(path, "ERR", e)
        return
    print("=====", path)
    for node in tree.iter("node"):
        text = node.get("text", "")
        desc = node.get("content-desc", "")
        if only_text and not text and not desc:
            continue
        cls = node.get("class", "").split(".")[-1]
        bounds = node.get("bounds", "")
        print(f"  {cls:16} {bounds:28} text={text!r} desc={desc!r}")


if __name__ == "__main__":
    for p in sys.argv[1:]:
        dump(p)
