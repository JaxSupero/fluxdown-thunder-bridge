#!/usr/bin/env python3
import os
import struct
import zlib


def png(width, height):
    rows = []
    for y in range(height):
        row = bytearray([0])
        for x in range(width):
            # Rounded-corner navy tile.
            margin = int(width * 0.08)
            radius = int(width * 0.14)
            cx = min(max(x, margin + radius), width - margin - radius - 1)
            cy = min(max(y, margin + radius), height - margin - radius - 1)
            inside = (x - cx) ** 2 + (y - cy) ** 2 <= radius ** 2
            if not inside:
                row.extend((0, 0, 0, 0))
                continue
            color = (24, 53, 105, 255)
            # Down arrow and tray.
            shaft_x = abs(x - width // 2) <= width * 0.055
            shaft = width * 0.27 <= y <= width * 0.58 and shaft_x
            head = width * 0.38 <= y <= width * 0.66 and abs(x - width // 2) <= (y - width * 0.30) * 0.70
            tray = width * 0.66 <= y <= width * 0.73 and width * 0.25 <= x <= width * 0.75
            tray_hole = width * 0.66 <= y <= width * 0.70 and width * 0.43 <= x <= width * 0.57
            if shaft or head or (tray and not tray_hole):
                color = (235, 246, 255, 255)
            # Small green dot signals the FluxDown hand-off.
            dot = (x - width * 0.72) ** 2 + (y - width * 0.28) ** 2 <= (width * 0.055) ** 2
            if dot:
                color = (77, 220, 145, 255)
            row.extend(color)
        rows.append(bytes(row))
    raw = b''.join(rows)

    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)

    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>2I5B', width, height, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')


root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for size, names in [(64, ['ICON.PNG', 'app/ui/images/icon_64.png']), (256, ['ICON_256.PNG', 'app/ui/images/icon_256.png'])]:
    data = png(size, size)
    for name in names:
        target = os.path.join(root, name)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, 'wb') as f:
            f.write(data)
