# Разбор снимка экрана: основные цвета и их доли. Помогает сверять палитру
# двух приложений без глаз: фон, карточки, акцент.
import sys
from collections import Counter
from PIL import Image


def main(path, top=12):
    im = Image.open(path).convert("RGB")
    w, h = im.size
    px = im.load()
    cnt = Counter()
    step = 2
    for y in range(0, h, step):
        for x in range(0, w, step):
            cnt[px[x, y]] += 1
    total = sum(cnt.values())
    print(f"{path}  {w}x{h}")
    for color, n in cnt.most_common(top):
        print("  #%02x%02x%02x  %5.1f%%" % (color[0], color[1], color[2], 100.0 * n / total))


if __name__ == "__main__":
    for p in sys.argv[1:]:
        main(p)
